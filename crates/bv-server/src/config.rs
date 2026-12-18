//! `server.toml` parsing and validation.

use bv_proto::hex32;
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

fn default_skew() -> u64 {
    300
}
fn default_max_conns() -> usize {
    256
}

/// Server configuration (`server.toml`). Unknown keys are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address to listen on, e.g. `0.0.0.0:8443`.
    pub listen: SocketAddr,
    /// SQLite database path.
    pub db_path: PathBuf,
    /// Server certificate chain (PEM).
    pub tls_cert: PathBuf,
    /// Server private key (PEM, mode 0600/0400).
    pub tls_key: PathBuf,
    /// CA that issues client (host + admin) certificates (PEM).
    pub client_ca: PathBuf,
    /// SHA-256 fingerprints (hex, of the DER certificate) allowed to call `/v1/admin/*`.
    pub admin_cert_fingerprints: Vec<String>,
    /// Pinned admin Ed25519 public keys (hex, 32 bytes) that may sign envelopes/revocations.
    pub admin_ed25519_pubkeys: Vec<String>,
    /// Reject revoke requests whose timestamp differs from server time by more than this.
    #[serde(default = "default_skew")]
    pub revoke_max_skew_secs: u64,
    /// Maximum concurrent connections.
    #[serde(default = "default_max_conns")]
    pub max_connections: usize,
}

/// Parsed, validated security material derived from [`ServerConfig`].
#[derive(Debug, Clone)]
pub struct Pinned {
    /// Allowed admin certificate fingerprints.
    pub admin_cert_fps: HashSet<[u8; 32]>,
    /// Pinned admin signing keys.
    pub admin_keys: Vec<VerifyingKey>,
}

impl ServerConfig {
    /// Read and parse a TOML file.
    ///
    /// # Errors
    /// I/O or TOML errors, as text.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Validate and parse the pinned fingerprints and keys.
    ///
    /// # Errors
    /// Empty or malformed pins, or `max_connections == 0`.
    pub fn pinned(&self) -> Result<Pinned, String> {
        if self.admin_cert_fingerprints.is_empty() {
            return Err("admin_cert_fingerprints must not be empty".into());
        }
        if self.admin_ed25519_pubkeys.is_empty() {
            return Err("admin_ed25519_pubkeys must not be empty".into());
        }
        if self.max_connections == 0 {
            return Err("max_connections must be > 0".into());
        }
        let admin_cert_fps = self
            .admin_cert_fingerprints
            .iter()
            .map(|s| hex32(s).map_err(|_| format!("bad admin cert fingerprint: {s}")))
            .collect::<Result<_, _>>()?;
        let admin_keys = self
            .admin_ed25519_pubkeys
            .iter()
            .map(|s| {
                let raw = hex32(s).map_err(|_| format!("bad admin pubkey: {s}"))?;
                VerifyingKey::from_bytes(&raw).map_err(|_| format!("invalid ed25519 key: {s}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Pinned {
            admin_cert_fps,
            admin_keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        format!(
            r#"listen="127.0.0.1:8443"
db_path="/tmp/x.db"
tls_cert="a"
tls_key="b"
client_ca="c"
admin_cert_fingerprints=["{}"]
admin_ed25519_pubkeys=["{}"]
"#,
            "ab".repeat(32),
            hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                    .verifying_key()
                    .to_bytes()
            )
        )
    }

    #[test]
    fn parses_and_validates() {
        let c: ServerConfig = toml::from_str(&base()).unwrap();
        assert_eq!(c.revoke_max_skew_secs, 300);
        let p = c.pinned().unwrap();
        assert_eq!(p.admin_keys.len(), 1);
        assert_eq!(p.admin_cert_fps.len(), 1);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_pins() {
        assert!(toml::from_str::<ServerConfig>(&format!("{}\nbogus=1", base())).is_err());
        let mut c: ServerConfig = toml::from_str(&base()).unwrap();
        c.admin_cert_fingerprints = vec!["zz".into()];
        assert!(c.pinned().is_err());
        c.admin_cert_fingerprints.clear();
        assert!(c.pinned().is_err());
    }
}
