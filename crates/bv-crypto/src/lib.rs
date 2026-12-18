//! # bv-crypto
//!
//! Composes audited RustCrypto/dalek crates; **no custom primitives, no obfuscation**:
//!
//! * hybrid KEM: X25519 (`x25519-dalek`) + ML-KEM-768 (`ml-kem`), HKDF-SHA256 combiner
//! * payload and DEK wrap: XChaCha20-Poly1305, 192-bit random nonces from the OS RNG
//! * signatures: Ed25519 (`ed25519-dalek`, `verify_strict`)
//! * passphrase-protected admin key at rest: Argon2id
//! * metadata privacy: opaque ids and fixed-size padding buckets ([`padding`])
//!
//! Note: the `ml-kem` crate documents itself as not independently audited.
#![forbid(unsafe_code)]

pub mod adminfile;
pub mod aead;
pub mod audit;
pub mod envelope;
pub mod keys;
pub mod padding;
pub mod provider;
mod wrap;

pub use envelope::{
    SealParams, VerifiedEnvelope, check_not_expired, check_structure, has_recipient, open_into,
    open_to_vec, seal, sign_envelope, sign_revoke, verify_envelope, verify_revoke,
};
pub use keys::{
    AdminSigner, HostKeyPair, Recipient, derive_secret_id, fingerprint, host_id_from_label,
    parse_host_id,
};
pub use provider::{FileKeyProvider, KeyProvider};

#[cfg(test)]
mod tests;
