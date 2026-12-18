//! Wire structs. Field order is part of the format: canonical CBOR here means
//! "struct fields in declaration order, definite lengths, shortest-form integers,
//! byte strings for all binary data", and every decoder re-encodes and compares
//! (see [`crate::canonical`]).

use crate::bytes;
use serde::{Deserialize, Serialize};

/// Allowed padded-payload bucket sizes, ascending.
pub const BUCKETS: [u32; 3] = [4096, 16384, 65536];
/// Length of the little-endian plaintext length prefix inside a bucket.
pub const PAD_PREFIX: usize = 4;
/// Largest plaintext that fits the largest bucket.
pub const MAX_PLAINTEXT: usize = 65536 - PAD_PREFIX;
/// Poly1305 tag length appended to every AEAD ciphertext.
pub const TAG_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Wrapped DEK length: 32-byte key + 16-byte tag.
pub const WRAPPED_DEK_LEN: usize = 32 + TAG_LEN;
/// Most recipients one envelope may carry (bounds server input).
pub const MAX_RECIPIENTS: usize = 64;
/// Largest envelope the server accepts or a client decodes.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// Authenticated (AAD) metadata of one secret version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Opaque 32-byte identifier; never a human-readable path.
    #[serde(with = "bytes::fixed")]
    pub secret_id: [u8; 32],
    /// Strictly increasing per `secret_id`, starting at 1.
    pub version: u64,
    /// Revocation epoch; bumped when a host is removed on rewrap.
    pub epoch: u64,
    /// Unix seconds, UTC.
    pub created_at: u64,
    /// Unix seconds, UTC; `0` means no expiry.
    pub expires_at: u64,
    /// One of [`BUCKETS`].
    pub bucket_size: u32,
    /// SHA-256 fingerprint of the signing admin's Ed25519 public key.
    #[serde(with = "bytes::fixed")]
    pub created_by: [u8; 32],
}

/// The DEK wrapped to one host with hybrid X25519 + ML-KEM-768.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientSlot {
    /// Opaque 32-byte host identifier.
    #[serde(with = "bytes::fixed")]
    pub host_id: [u8; 32],
    /// Sender's ephemeral X25519 public key.
    #[serde(with = "bytes::fixed")]
    pub eph_x25519_pub: [u8; 32],
    /// ML-KEM-768 ciphertext ([`MLKEM768_CT_LEN`] bytes).
    #[serde(with = "bytes::vec")]
    pub kem_ct: Vec<u8>,
    /// Nonce for the DEK wrap.
    #[serde(with = "bytes::fixed")]
    pub wrap_nonce: [u8; NONCE_LEN],
    /// AEAD-wrapped DEK ([`WRAPPED_DEK_LEN`] bytes).
    #[serde(with = "bytes::vec")]
    pub wrapped_dek: Vec<u8>,
}

/// One signed, encrypted secret version. This exact CBOR is what the server stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Authenticated metadata.
    pub header: Header,
    /// Recipient slots, strictly ascending by `host_id`.
    pub recipient_slots: Vec<RecipientSlot>,
    /// Nonce for the payload AEAD.
    #[serde(with = "bytes::fixed")]
    pub payload_nonce: [u8; NONCE_LEN],
    /// `bucket_size + 16` bytes of XChaCha20-Poly1305 output.
    #[serde(with = "bytes::vec")]
    pub ciphertext: Vec<u8>,
    /// Ed25519 signature over [`SigBody`] (domain-separated).
    #[serde(with = "bytes::fixed")]
    pub admin_sig: [u8; 64],
}

/// The exact structure the admin signature covers (after the domain prefix).
#[derive(Debug, Clone, Serialize)]
pub struct SigBody<'a> {
    /// Header.
    pub header: &'a Header,
    /// Recipient slots (already sorted).
    pub recipient_slots: &'a [RecipientSlot],
    /// Payload nonce.
    #[serde(with = "bytes::fixed")]
    pub payload_nonce: [u8; NONCE_LEN],
    /// SHA-256 of the ciphertext.
    #[serde(with = "bytes::fixed")]
    pub ciphertext_sha256: [u8; 32],
}

/// A request to revoke a client certificate and/or a host id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeRequest {
    /// Normalized lowercase hex certificate serial (no colons, no leading zeros).
    pub cert_serial: Option<String>,
    /// 64-character lowercase hex host id.
    pub host_id: Option<String>,
    /// Free-text reason for the audit trail.
    pub reason: String,
    /// Unix seconds when the admin signed it (server rejects stale requests).
    pub timestamp: u64,
    /// SHA-256 fingerprint of the signing admin's Ed25519 public key.
    #[serde(with = "bytes::fixed")]
    pub signer: [u8; 32],
}

/// [`RevokeRequest`] plus the admin signature over its canonical CBOR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRevokeRequest {
    /// The request.
    pub request: RevokeRequest,
    /// Ed25519 signature over `"blindvault-revoke-sig-v1" || canonical_cbor(request)`.
    #[serde(with = "bytes::fixed")]
    pub signature: [u8; 64],
}

/// One row of the SHA-256 hash-chained audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Row id, consecutive from 1.
    pub id: u64,
    /// `entry_hash` of the previous row (32 zero bytes for id 1).
    #[serde(with = "bytes::fixed")]
    pub prev_hash: [u8; 32],
    /// Hash over this row's fields and `prev_hash`.
    #[serde(with = "bytes::fixed")]
    pub entry_hash: [u8; 32],
    /// Unix seconds.
    pub timestamp: u64,
    /// Certificate fingerprint or host CN.
    pub actor: String,
    /// `GET_SECRET`, `PUT_SECRET`, `REVOKE`, or `ACCESS_DENIED`.
    pub action: String,
    /// Opaque secret id (hex) or revoked subject.
    pub target_id: String,
    /// `OK`, `DENIED`, `NOT_FOUND`, or `CONFLICT`.
    pub status: String,
}

/// A page of audit entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    /// Entries in ascending id order.
    pub entries: Vec<AuditEntry>,
    /// `true` if more entries exist after the last one returned.
    pub has_more: bool,
}
