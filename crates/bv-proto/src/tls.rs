//! Shared rustls configuration for blindvault: **TLS 1.3 only**.
//!
//! Built explicitly from the `ring` provider's building blocks rather than the
//! deprecated `ring::default_provider()`, so the allowed suites are visible here.
//!
//! # Known limitation
//! The `ring` provider has no post-quantum TLS key exchange, so the *channel* is
//! classical (X25519 / P-256). Secret confidentiality does **not** depend on it: payloads
//! are protected end-to-end by the hybrid X25519 + ML-KEM-768 envelope, which the server
//! cannot open. TLS here provides peer authentication (mTLS), integrity and metadata
//! protection on the wire.

use rustls::crypto::{CryptoProvider, ring};
use std::sync::Arc;

/// The TLS 1.3-only crypto provider used by both server and clients.
///
/// The single `allow(deprecated)` is deliberate and scoped to this function: rustls
/// deprecated `ring::default_provider()` only because it lacks post-quantum groups (see
/// the module docs), and it is the only public way to obtain ring's signature-verification
/// table and RNG. Cipher suites and key-exchange groups are overridden explicitly below.
#[must_use]
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![ring::kx_group::X25519, ring::kx_group::SECP256R1],
        ..ring::default_provider()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_is_tls13_only() {
        let p = provider();
        assert_eq!(p.cipher_suites.len(), 3);
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
        );
        // TLS 1.2 is not merely disabled: rustls is built without its `tls12` feature, so
        // `rustls::version::TLS12` does not exist in this build. TLS 1.3 must work.
        assert!(
            rustls::ClientConfig::builder_with_provider(p)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .is_ok()
        );
    }
}
