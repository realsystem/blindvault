//! Peer identity extracted from the (already chain-validated) client certificate.

use bv_proto::{hex32, normalize_serial};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

/// Who is on the other end of an mTLS connection.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    /// Normalised certificate serial (lower-case hex, no leading zeros).
    pub serial: String,
    /// SHA-256 of the DER certificate.
    pub fingerprint: [u8; 32],
    /// `Some` if the certificate CN is a 64-hex host id.
    pub host_id: Option<[u8; 32]>,
}

/// Request extension: `None` when the client presented no certificate.
#[derive(Debug, Clone)]
pub struct Peer(pub Option<PeerIdentity>);

impl PeerIdentity {
    /// Parse a DER certificate. The chain was already verified by rustls; this only
    /// extracts identifiers.
    #[must_use]
    pub fn from_der(der: &[u8]) -> Option<Self> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let serial = normalize_serial(&hex::encode(cert.raw_serial()))?;
        let host_id = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .and_then(|cn| hex32(cn).ok());
        Some(Self {
            serial,
            fingerprint: Sha256::digest(der).into(),
            host_id,
        })
    }

    /// Stable audit label: `host:<id>` for host certificates, else `cert:<fingerprint>`.
    #[must_use]
    pub fn actor(&self) -> String {
        match self.host_id {
            Some(h) => format!("host:{}", hex::encode(h)),
            None => format!("cert:{}", hex::encode(self.fingerprint)),
        }
    }
}
