//! Building, signing, verifying and opening envelopes.

use crate::aead::{open_in_place, random_nonce, seal_in_place};
use crate::keys::{AdminSigner, HostKeyPair, Recipient, fingerprint};
use crate::padding;
use crate::wrap::{random_dek, unwrap_dek, wrap_dek};
use bv_proto::canonical::to_cbor;
use bv_proto::{
    BUCKETS, Envelope, Error, Header, MAX_RECIPIENTS, MLKEM768_CT_LEN, NONCE_LEN, PAD_PREFIX,
    RecipientSlot, Result, RevokeRequest, SigBody, SignedRevokeRequest, TAG_LEN, WRAPPED_DEK_LEN,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const ENV_SIG_DOMAIN: &[u8] = b"blindvault-env-sig-v1";
const REVOKE_SIG_DOMAIN: &[u8] = b"blindvault-revoke-sig-v1";

/// Inputs for [`seal`].
#[derive(Debug)]
pub struct SealParams<'a> {
    /// Opaque secret id.
    pub secret_id: [u8; 32],
    /// Version (must be strictly greater than any prior version; starts at 1).
    pub version: u64,
    /// Revocation epoch.
    pub epoch: u64,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds; 0 = no expiry.
    pub expires_at: u64,
    /// Hosts that may read this version.
    pub recipients: &'a [Recipient],
    /// The secret itself (at most 65532 bytes).
    pub plaintext: &'a [u8],
}

/// Message the admin signature covers: domain prefix then canonical CBOR of [`SigBody`].
fn envelope_signing_message(env: &Envelope) -> Result<Vec<u8>> {
    let body = SigBody {
        header: &env.header,
        recipient_slots: &env.recipient_slots,
        payload_nonce: env.payload_nonce,
        ciphertext_sha256: Sha256::digest(&env.ciphertext).into(),
    };
    let mut msg = ENV_SIG_DOMAIN.to_vec();
    msg.extend_from_slice(&to_cbor(&body)?);
    Ok(msg)
}

/// Sort slots canonically and (re)compute `admin_sig`. Used by [`seal`] and by tests and
/// tools that modify an envelope and must re-sign it.
///
/// # Errors
/// [`Error::Encoding`] on serialization failure.
pub fn sign_envelope(env: &mut Envelope, signer: &AdminSigner) -> Result<()> {
    env.recipient_slots.sort_by_key(|s| s.host_id);
    env.admin_sig = signer.sign(&envelope_signing_message(env)?);
    Ok(())
}

/// Encrypt `plaintext` once under a fresh DEK, wrap the DEK for every recipient, and sign.
///
/// # Errors
/// [`Error::PayloadTooLarge`], [`Error::InvalidKey`] (bad recipient key, duplicate or
/// missing recipients), or RNG/encoding failures.
pub fn seal(params: &SealParams<'_>, signer: &AdminSigner) -> Result<Envelope> {
    if params.recipients.is_empty() || params.recipients.len() > MAX_RECIPIENTS {
        return Err(Error::InvalidKey("recipient count must be 1..=64"));
    }
    let mut ids: Vec<[u8; 32]> = params.recipients.iter().map(|r| r.host_id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::InvalidKey("duplicate recipient host id"));
    }
    if params.version == 0 {
        return Err(Error::InvalidEnvelope("version must start at 1"));
    }

    // Pad into a fixed bucket, then encrypt in place (the padded buffer is zeroized on
    // drop; after encryption it already holds only ciphertext).
    let mut padded = padding::pad(params.plaintext)?;
    let bucket = u32::try_from(padded.len()).map_err(|_| Error::PayloadTooLarge)?;
    debug_assert!(BUCKETS.contains(&bucket));

    let header = Header {
        secret_id: params.secret_id,
        version: params.version,
        epoch: params.epoch,
        created_at: params.created_at,
        expires_at: params.expires_at,
        bucket_size: bucket,
        created_by: signer.fingerprint(),
    };
    let aad = to_cbor(&header)?;

    let dek = random_dek()?;
    let payload_nonce = random_nonce()?;
    let tag = seal_in_place(&dek, &payload_nonce, &aad, &mut padded)?;
    let mut ciphertext = Vec::with_capacity(padded.len() + TAG_LEN);
    ciphertext.extend_from_slice(&padded);
    ciphertext.extend_from_slice(&tag);

    let mut slots = Vec::with_capacity(params.recipients.len());
    for r in params.recipients {
        slots.push(wrap_dek(&dek, r, &header, &aad)?);
    }
    // `dek` and `padded` are `Zeroizing` and are wiped as they drop at the end of scope.

    let mut env = Envelope {
        header,
        recipient_slots: slots,
        payload_nonce,
        ciphertext,
        admin_sig: [0; 64],
    };
    sign_envelope(&mut env, signer)?;
    Ok(env)
}

/// An envelope whose structure and admin signature have been verified against pinned
/// admin keys. Only this type can be opened, so decryption can never run on an
/// unauthenticated envelope.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedEnvelope<'a>(&'a Envelope);

impl<'a> VerifiedEnvelope<'a> {
    /// The verified envelope.
    #[must_use]
    pub fn envelope(&self) -> &'a Envelope {
        self.0
    }
}

/// Structural checks that do not need a key (sizes, ordering, counts).
///
/// # Errors
/// [`Error::InvalidEnvelope`].
pub fn check_structure(env: &Envelope) -> Result<()> {
    let h = &env.header;
    if !BUCKETS.contains(&h.bucket_size) {
        return Err(Error::InvalidEnvelope("bucket size not allowed"));
    }
    if env.ciphertext.len() != h.bucket_size as usize + TAG_LEN {
        return Err(Error::InvalidEnvelope(
            "ciphertext length does not match bucket",
        ));
    }
    if h.version == 0 {
        return Err(Error::InvalidEnvelope("version must start at 1"));
    }
    let n = env.recipient_slots.len();
    if n == 0 || n > MAX_RECIPIENTS {
        return Err(Error::InvalidEnvelope("recipient count out of range"));
    }
    for s in &env.recipient_slots {
        if s.kem_ct.len() != MLKEM768_CT_LEN || s.wrapped_dek.len() != WRAPPED_DEK_LEN {
            return Err(Error::InvalidEnvelope(
                "recipient slot has wrong field length",
            ));
        }
    }
    if !env
        .recipient_slots
        .windows(2)
        .all(|w| w[0].host_id < w[1].host_id)
    {
        return Err(Error::InvalidEnvelope(
            "recipient slots not strictly sorted by host id",
        ));
    }
    Ok(())
}

/// Verify structure and the admin signature against `pinned` admin public keys.
///
/// # Errors
/// [`Error::InvalidEnvelope`], [`Error::UnknownSigner`] (`created_by` matches no pinned
/// key), or [`Error::BadSignature`].
pub fn verify_envelope<'a>(
    env: &'a Envelope,
    pinned: &[VerifyingKey],
) -> Result<VerifiedEnvelope<'a>> {
    check_structure(env)?;
    let key = pinned
        .iter()
        .find(|k| fingerprint(k) == env.header.created_by)
        .ok_or(Error::UnknownSigner)?;
    let sig = Signature::from_bytes(&env.admin_sig);
    key.verify_strict(&envelope_signing_message(env)?, &sig)
        .map_err(|_| Error::BadSignature)?;
    Ok(VerifiedEnvelope(env))
}

/// `Ok` unless `expires_at` is nonzero and `now >= expires_at`.
///
/// # Errors
/// [`Error::Expired`].
pub fn check_not_expired(header: &Header, now: u64) -> Result<()> {
    if header.expires_at != 0 && now >= header.expires_at {
        return Err(Error::Expired);
    }
    Ok(())
}

/// Decrypt into a caller-provided buffer (use a `bv_mem::LockedBuffer`'s storage so
/// plaintext never reaches swap). Returns the plaintext range inside `out`.
///
/// `out` must be at least `header.bucket_size` bytes. On any failure the used part of
/// `out` is zeroized.
///
/// # Errors
/// [`Error::NotRecipient`], [`Error::DecryptionFailed`], [`Error::InvalidPadding`],
/// [`Error::InvalidEnvelope`] (buffer too small).
pub fn open_into(
    env: VerifiedEnvelope<'_>,
    keys: &HostKeyPair,
    out: &mut [u8],
) -> Result<std::ops::Range<usize>> {
    let env = env.0;
    let bucket = env.header.bucket_size as usize;
    if out.len() < bucket {
        return Err(Error::InvalidEnvelope("output buffer smaller than bucket"));
    }
    let slot = find_slot(env, &keys.host_id())?;
    let aad = to_cbor(&env.header)?;
    let dek = unwrap_dek(slot, keys, &env.header, &aad)?;

    let (ct, tag) = env.ciphertext.split_at(bucket);
    let tag: [u8; TAG_LEN] = tag
        .try_into()
        .map_err(|_| Error::InvalidEnvelope("bad tag length"))?;
    let dst = &mut out[..bucket];
    dst.copy_from_slice(ct);
    if let Err(e) = open_in_place(&dek, &env.payload_nonce, &aad, dst, &tag) {
        dst.zeroize();
        return Err(e);
    }
    match padding::unpad_len(dst) {
        Ok(len) => Ok(PAD_PREFIX..PAD_PREFIX + len),
        Err(e) => {
            dst.zeroize();
            Err(e)
        }
    }
}

/// Convenience: decrypt to a zeroizing `Vec` (admin tooling, tests). The agent uses
/// [`open_into`] with locked memory instead.
///
/// # Errors
/// Same as [`open_into`].
pub fn open_to_vec(
    env: VerifiedEnvelope<'_>,
    keys: &HostKeyPair,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; env.0.header.bucket_size as usize]);
    let range = open_into(env, keys, &mut buf)?;
    Ok(zeroize::Zeroizing::new(buf[range].to_vec()))
}

fn find_slot<'a>(env: &'a Envelope, host_id: &[u8; 32]) -> Result<&'a RecipientSlot> {
    env.recipient_slots
        .binary_search_by(|s| s.host_id.cmp(host_id))
        .map(|i| &env.recipient_slots[i])
        .map_err(|_| Error::NotRecipient)
}

/// Whether `env` has a slot for `host_id`.
#[must_use]
pub fn has_recipient(env: &Envelope, host_id: &[u8; 32]) -> bool {
    find_slot(env, host_id).is_ok()
}

/// Sign a revoke request: `Ed25519("blindvault-revoke-sig-v1" || canonical_cbor(req))`.
///
/// # Errors
/// [`Error::Encoding`].
pub fn sign_revoke(req: RevokeRequest, signer: &AdminSigner) -> Result<SignedRevokeRequest> {
    let mut msg = REVOKE_SIG_DOMAIN.to_vec();
    msg.extend_from_slice(&to_cbor(&req)?);
    let signature = signer.sign(&msg);
    Ok(SignedRevokeRequest {
        request: req,
        signature,
    })
}

/// Verify a signed revoke request against pinned admin keys.
///
/// # Errors
/// [`Error::UnknownSigner`] or [`Error::BadSignature`].
pub fn verify_revoke(signed: &SignedRevokeRequest, pinned: &[VerifyingKey]) -> Result<()> {
    let key = pinned
        .iter()
        .find(|k| fingerprint(k) == signed.request.signer)
        .ok_or(Error::UnknownSigner)?;
    let mut msg = REVOKE_SIG_DOMAIN.to_vec();
    msg.extend_from_slice(&to_cbor(&signed.request)?);
    key.verify_strict(&msg, &Signature::from_bytes(&signed.signature))
        .map_err(|_| Error::BadSignature)
}

/// The nonce length, re-exported for tests that tamper with it.
pub const PAYLOAD_NONCE_LEN: usize = NONCE_LEN;
