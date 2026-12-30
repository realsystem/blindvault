//! `agent.toml` parsing and validation.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn t() -> bool {
    true
}
fn default_out() -> PathBuf {
    PathBuf::from("/run/secrets")
}
fn default_poll() -> u64 {
    300
}
fn default_jitter() -> u64 {
    60
}
fn default_backoff_base() -> u64 {
    5
}
fn default_backoff_max() -> u64 {
    900
}
fn default_mode() -> u32 {
    0o400
}

/// Agent configuration. Unknown keys are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// `https://` URL of bv-server.
    pub server_url: String,
    /// `https://` URLs of standby servers, tried in order when `server_url` is unreachable.
    /// They get no extra trust: every answer passes the same checks as the primary's.
    #[serde(default)]
    pub fallback_urls: Vec<String>,
    /// CA that signed the server certificate.
    pub ca_cert: PathBuf,
    /// This host's mTLS client certificate (CN = `host_id` hex).
    pub client_cert: PathBuf,
    /// This host's mTLS client key (mode 0600/0400).
    pub client_key: PathBuf,
    /// This host's id: 64 hex characters, or a label (hashed). Must match the key bundle.
    pub host_id: String,
    /// Host private key bundle (mode 0600/0400).
    pub host_privkey_path: PathBuf,
    /// Pinned admin Ed25519 public keys (hex).
    pub admin_pubkeys: Vec<String>,
    /// Where secrets are rendered.
    #[serde(default = "default_out")]
    pub output_dir: PathBuf,
    /// Refuse to render unless `output_dir` is on tmpfs/ramfs.
    #[serde(default = "t")]
    pub require_tmpfs: bool,
    /// Rollback-protection state. Keep it on **persistent** storage.
    pub state_file: PathBuf,
    /// Seconds between polls.
    #[serde(default = "default_poll")]
    pub poll_interval_secs: u64,
    /// Up to this many extra random seconds are added to every wait.
    #[serde(default = "default_jitter")]
    pub jitter_secs: u64,
    /// First retry delay after the server is unreachable (doubles each failure).
    #[serde(default = "default_backoff_base")]
    pub backoff_base_secs: u64,
    /// Cap on the retry delay.
    #[serde(default = "default_backoff_max")]
    pub backoff_max_secs: u64,
    /// If set, each poll also requests this id at a random position and ignores the answer.
    /// Point it at a real decoy secret addressed to this host: the empty 404 for a nonexistent
    /// id is much smaller than an envelope, so a network observer could tell them apart.
    pub dummy_secret_id: Option<String>,
    /// Permissions of rendered files: `0o400` (default) or `0o440`.
    #[serde(default = "default_mode")]
    pub file_mode: u32,
    /// secret id (64 hex) -> file name inside `output_dir`.
    pub secrets: BTreeMap<String, String>,
}

/// A local file name that cannot escape `output_dir` or hide.
fn valid_filename(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl AgentConfig {
    /// Read, parse and validate a TOML file.
    ///
    /// # Errors
    /// I/O, TOML or validation errors, as text.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let cfg: Self = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        cfg.validate()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(cfg)
    }

    /// Check every field that can be checked without touching the filesystem.
    ///
    /// # Errors
    /// A description of the first problem found.
    pub fn validate(&self) -> Result<(), String> {
        if !self.server_url.starts_with("https://") {
            return Err("server_url must start with https://".into());
        }
        if !self.fallback_urls.iter().all(|u| u.starts_with("https://")) {
            return Err("fallback_urls must start with https://".into());
        }
        if self.admin_pubkeys.is_empty() {
            return Err("admin_pubkeys must not be empty".into());
        }
        if self.secrets.is_empty() {
            return Err("secrets must list at least one secret".into());
        }
        if self.poll_interval_secs == 0
            || self.backoff_base_secs == 0
            || self.backoff_max_secs < self.backoff_base_secs
        {
            return Err("poll_interval_secs and backoff_base_secs must be > 0, backoff_max_secs >= backoff_base_secs".into());
        }
        if !matches!(self.file_mode, 0o400 | 0o440) {
            return Err("file_mode must be 0o400 or 0o440".into());
        }
        let mut names = std::collections::HashSet::new();
        for (id, name) in &self.secrets {
            if id.len() != 64
                || bv_proto::hex32(id).is_err()
                || id.bytes().any(|b| b.is_ascii_uppercase())
            {
                return Err(format!(
                    "secret id {id:?} must be 64 lower-case hex characters"
                ));
            }
            if !valid_filename(name) {
                return Err(format!(
                    "file name {name:?} is not allowed (plain names only: [A-Za-z0-9._-], no leading dot)"
                ));
            }
            if !names.insert(name) {
                return Err(format!("file name {name:?} is used twice"));
            }
        }
        if let Some(d) = &self.dummy_secret_id {
            if bv_proto::hex32(d).is_err() {
                return Err("dummy_secret_id must be 64 hex characters".into());
            }
            if self.secrets.contains_key(&d.to_ascii_lowercase()) {
                return Err("dummy_secret_id must not be a real secret".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        format!(
            r#"server_url = "https://vault.lan:8443"
ca_cert = "ca.pem"
client_cert = "c.pem"
client_key = "k.pem"
host_id = "web-1"
host_privkey_path = "h.key"
admin_pubkeys = ["{}"]
state_file = "/var/lib/blindvault/state"
[secrets]
"{}" = "db-password"
"#,
            "ab".repeat(32),
            "11".repeat(32)
        )
    }

    fn parse(s: &str) -> Result<AgentConfig, String> {
        let c: AgentConfig = toml::from_str(s).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    #[test]
    fn defaults() {
        let c = parse(&base()).unwrap();
        assert_eq!(c.output_dir, PathBuf::from("/run/secrets"));
        assert!(c.require_tmpfs);
        assert_eq!(c.file_mode, 0o400);
    }

    #[test]
    fn rejections() {
        assert!(parse(&base().replace("https://", "http://")).is_err());
        assert!(parse(&format!("fallback_urls = [\"http://b\"]\n{}", base())).is_err());
        assert!(parse(&format!("fallback_urls = [\"https://b\"]\n{}", base())).is_ok());
        assert!(
            parse(&format!(
                "{}\nbogus = 1",
                base().replace("[secrets]", "bogus2 = 1\n[secrets]")
            ))
            .is_err()
        );
        assert!(parse(&base().replace("\"db-password\"", "\"../etc/passwd\"")).is_err());
        assert!(parse(&base().replace("\"db-password\"", "\".hidden\"")).is_err());
        assert!(parse(&base().replace("\"db-password\"", "\"a/b\"")).is_err());
        assert!(parse(&base().replace(&"11".repeat(32), "short")).is_err());
        assert!(parse(&base().replace(&"11".repeat(32), &"AA".repeat(32))).is_err());
        assert!(parse(&format!("file_mode = 420\n{}", base())).is_err());
        let dummy_is_real = format!("dummy_secret_id = \"{}\"\n{}", "11".repeat(32), base());
        assert!(parse(&dummy_is_real).is_err());
        assert!(
            parse(&format!(
                "dummy_secret_id = \"{}\"\n{}",
                "22".repeat(32),
                base()
            ))
            .is_ok()
        );
    }
}
