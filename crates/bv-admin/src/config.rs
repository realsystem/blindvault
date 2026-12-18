//! `admin.toml` and `hosts.toml` parsing.

use bv_crypto::{Recipient, parse_host_id};
use bv_proto::{fsutil::read_private_file, hex32};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Admin CLI configuration. Unknown keys are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// `https://` URL of bv-server.
    pub server_url: String,
    /// CA that signed the server certificate.
    pub ca_cert: PathBuf,
    /// Admin mTLS client certificate (its SHA-256 must be pinned in server.toml).
    pub client_cert: PathBuf,
    /// Admin mTLS client key (mode 0600/0400).
    pub client_key: PathBuf,
    /// Admin Ed25519 signing key file (mode 0600/0400).
    pub admin_key: Option<PathBuf>,
    /// File holding the secret-id salt (mode 0600/0400); needed to use secret *names*.
    pub id_salt_file: Option<PathBuf>,
    /// Pinned admin public keys (hex) used to verify envelopes in `get` / `rewrap`.
    #[serde(default)]
    pub admin_pubkeys: Vec<String>,
}

impl AdminConfig {
    /// Read and parse a TOML file.
    ///
    /// # Errors
    /// I/O or TOML errors, as text.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The pinned admin verifying keys.
    ///
    /// # Errors
    /// Malformed keys, or none configured.
    pub fn pinned_keys(&self) -> Result<Vec<VerifyingKey>, String> {
        if self.admin_pubkeys.is_empty() {
            return Err("admin_pubkeys is empty in the config; cannot verify envelopes".into());
        }
        self.admin_pubkeys
            .iter()
            .map(|s| {
                let raw = hex32(s).map_err(|_| format!("bad admin pubkey: {s}"))?;
                VerifyingKey::from_bytes(&raw).map_err(|_| format!("invalid ed25519 key: {s}"))
            })
            .collect()
    }

    /// The secret-id salt.
    ///
    /// # Errors
    /// Missing config entry or unreadable/loose file.
    pub fn id_salt(&self) -> Result<Vec<u8>, String> {
        let p = self
            .id_salt_file
            .as_ref()
            .ok_or("id_salt_file is not set; pass a 64-hex secret id instead of a name")?;
        let raw = read_private_file(p).map_err(|e| format!("id_salt_file: {e}"))?;
        Ok(raw.to_vec())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostEntry {
    host_id: String,
    x25519_pub: String,
    mlkem768_pub: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostsFile {
    #[serde(default)]
    host: Vec<HostEntry>,
}

/// Parse a `hosts.toml` recipient directory, validating every public key.
///
/// ```toml
/// [[host]]
/// host_id = "<64 hex>"
/// x25519_pub = "<64 hex>"
/// mlkem768_pub = "<2368 hex>"
/// ```
///
/// # Errors
/// Malformed TOML/hex, invalid keys, or duplicate host ids.
pub fn load_hosts(path: &Path) -> Result<Vec<Recipient>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_hosts(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// [`load_hosts`] on in-memory text.
///
/// # Errors
/// See [`load_hosts`].
pub fn parse_hosts(text: &str) -> Result<Vec<Recipient>, String> {
    let file: HostsFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut out: Vec<Recipient> = Vec::new();
    for h in file.host {
        let r = Recipient {
            host_id: parse_host_id(&h.host_id),
            x25519_pub: hex32(&h.x25519_pub)
                .map_err(|_| format!("host {}: bad x25519_pub", h.host_id))?,
            mlkem768_pub: hex::decode(&h.mlkem768_pub)
                .map_err(|_| format!("host {}: bad mlkem768_pub", h.host_id))?,
        };
        r.validate()
            .map_err(|e| format!("host {}: {e}", h.host_id))?;
        if out.iter().any(|o| o.host_id == r.host_id) {
            return Err(format!("duplicate host_id {}", h.host_id));
        }
        out.push(r);
    }
    Ok(out)
}

/// Render one recipient as a `[[host]]` TOML block.
#[must_use]
pub fn recipient_toml(r: &Recipient) -> String {
    format!(
        "[[host]]\nhost_id = \"{}\"\nx25519_pub = \"{}\"\nmlkem768_pub = \"{}\"\n",
        hex::encode(r.host_id),
        hex::encode(r.x25519_pub),
        hex::encode(&r.mlkem768_pub)
    )
}
