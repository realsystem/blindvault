//! Hybrid DEK wrapping: ephemeral-static X25519 ECDH **plus** ML-KEM-768, combined with
//! HKDF-SHA256, then XChaCha20-Poly1305. An attacker must break both X25519 and
//! ML-KEM-768 to recover a DEK.

use crate::aead::{open_in_place, random_bytes, random_nonce, seal_in_place};
use crate::keys::{HostKeyPair, Recipient};
use bv_proto::{Error, Header, MLKEM768_CT_LEN, RecipientSlot, Result, TAG_LEN, WRAPPED_DEK_LEN};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, Encapsulate, MlKem768};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

/// HKDF salt, fixed by the format.
const KEK_SALT: &[u8] = b"blindvault-kek-v1";

/// `KEK = HKDF-SHA256(ikm = ss_ecdh || ss_pq, salt, info = host_id || secret_id ||
/// version_le || epoch_le)`.
fn derive_kek(
    ss_ecdh: &[u8; 32],
    ss_pq: &[u8; 32],
    host_id: &[u8; 32],
    header: &Header,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_ecdh);
    ikm[32..].copy_from_slice(ss_pq);

    let mut info = Vec::with_capacity(32 + 32 + 8 + 8);
    info.extend_from_slice(host_id);
    info.extend_from_slice(&header.secret_id);
    info.extend_from_slice(&header.version.to_le_bytes());
    info.extend_from_slice(&header.epoch.to_le_bytes());

    let mut kek = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(KEK_SALT), &*ikm)
        .expand(&info, &mut *kek)
        .map_err(|_| Error::Encoding("hkdf expand".into()))?;
    Ok(kek)
}

/// Wrap `dek` for one recipient. `aad` is `canonical_cbor(header)`.
pub(crate) fn wrap_dek(
    dek: &[u8; 32],
    recipient: &Recipient,
    header: &Header,
    aad: &[u8],
) -> Result<RecipientSlot> {
    let ek = recipient.encapsulation_key()?;

    // X25519: fresh ephemeral key per slot.
    let eph = EphemeralSecret::random();
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let ss_ecdh = eph.diffie_hellman(&PublicKey::from(recipient.x25519_pub));
    if !ss_ecdh.was_contributory() {
        return Err(Error::InvalidKey(
            "host X25519 public key is a low-order point",
        ));
    }

    // ML-KEM-768 encapsulation.
    let (kem_ct, mut ss_pq) = ek.encapsulate();
    let mut pq = Zeroizing::new([0u8; 32]);
    pq.copy_from_slice(ss_pq.as_slice());
    ss_pq.as_mut_slice().zeroize();

    let kek = derive_kek(ss_ecdh.as_bytes(), &pq, &recipient.host_id, header)?;
    // `ss_ecdh` (x25519-dalek `zeroize` feature), `pq`, and `kek` zeroize on drop.

    let wrap_nonce = random_nonce()?;
    let mut buf = Zeroizing::new(*dek);
    let tag = seal_in_place(&kek, &wrap_nonce, aad, &mut *buf)?;
    let mut wrapped = Vec::with_capacity(WRAPPED_DEK_LEN);
    wrapped.extend_from_slice(&*buf);
    wrapped.extend_from_slice(&tag);

    Ok(RecipientSlot {
        host_id: recipient.host_id,
        eph_x25519_pub: eph_pub,
        kem_ct: kem_ct.as_slice().to_vec(),
        wrap_nonce,
        wrapped_dek: wrapped,
    })
}

/// Unwrap the DEK from `slot` with this host's keys.
pub(crate) fn unwrap_dek(
    slot: &RecipientSlot,
    keys: &HostKeyPair,
    header: &Header,
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if slot.kem_ct.len() != MLKEM768_CT_LEN || slot.wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(Error::InvalidEnvelope(
            "recipient slot has wrong field length",
        ));
    }
    let ss_ecdh = keys
        .x25519()
        .diffie_hellman(&PublicKey::from(slot.eph_x25519_pub));
    if !ss_ecdh.was_contributory() {
        return Err(Error::DecryptionFailed);
    }
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(slot.kem_ct.as_slice())
        .map_err(|_| Error::InvalidEnvelope("bad ML-KEM ciphertext length"))?;
    let mut ss_pq = keys.mlkem().decapsulate(&ct);
    let mut pq = Zeroizing::new([0u8; 32]);
    pq.copy_from_slice(ss_pq.as_slice());
    ss_pq.as_mut_slice().zeroize();

    let kek = derive_kek(ss_ecdh.as_bytes(), &pq, &keys.host_id(), header)?;

    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&slot.wrapped_dek[..32]);
    let tag: [u8; TAG_LEN] = slot.wrapped_dek[32..]
        .try_into()
        .map_err(|_| Error::InvalidEnvelope("bad wrapped DEK length"))?;
    if let Err(e) = open_in_place(&kek, &slot.wrap_nonce, aad, &mut *dek, &tag) {
        dek.zeroize();
        return Err(e);
    }
    Ok(dek)
}

/// Generate a random 32-byte DEK.
pub(crate) fn random_dek() -> Result<Zeroizing<[u8; 32]>> {
    let mut dek = Zeroizing::new([0u8; 32]);
    random_bytes(&mut *dek)?;
    Ok(dek)
}
