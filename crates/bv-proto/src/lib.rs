//! # bv-proto: blindvault wire format
//!
//! Canonical CBOR structs ([`types`]), shared [`Error`], small identifier helpers,
//! safe file helpers ([`fsutil`]), and (feature `client`) a TLS 1.3 mTLS HTTP client.
#![forbid(unsafe_code)]

#[cfg(not(unix))]
compile_error!("blindvault supports Linux and macOS only");

pub mod bytes;
pub mod canonical;
pub mod error;
pub mod fsutil;
pub mod types;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "tls")]
pub mod expiry;
#[cfg(feature = "tls")]
pub mod tls;

pub use error::{Error, Result};
pub use types::*;

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in seconds.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Parse exactly 64 hex characters into 32 bytes.
///
/// # Errors
/// [`Error::InvalidKey`] if the input is not 64 hex characters.
pub fn hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s.trim()).map_err(|_| Error::InvalidKey("expected 64 hex characters"))?;
    v.try_into()
        .map_err(|_| Error::InvalidKey("expected 64 hex characters"))
}

/// Normalize a certificate serial: strip `:`/whitespace, lowercase, drop leading zeros.
/// Returns `None` if the input is empty or not hex.
#[must_use]
pub fn normalize_serial(s: &str) -> Option<String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = cleaned.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_normalization() {
        assert_eq!(normalize_serial("00:AB:cd").as_deref(), Some("abcd"));
        assert_eq!(normalize_serial("0000").as_deref(), Some("0"));
        assert_eq!(normalize_serial("xyz"), None);
        assert_eq!(normalize_serial(""), None);
    }

    #[test]
    fn hex32_strict() {
        assert!(hex32(&"ab".repeat(32)).is_ok());
        assert!(hex32(&"ab".repeat(31)).is_err());
        assert!(hex32("zz").is_err());
    }
}
