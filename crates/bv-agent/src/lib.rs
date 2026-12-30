//! # bv-agent
//!
//! Runs on each host. Every poll it fetches the latest envelope for each configured
//! secret from the (untrusted) server and then, **locally**:
//!
//! 1. verifies the admin signature against pinned keys,
//! 2. checks the envelope is for the requested secret (anti mix-up),
//! 3. rejects version/epoch rollback and expired envelopes,
//! 4. decrypts inside `mlock`ed memory, and
//! 5. atomically renders the plaintext to tmpfs (`0400`, `O_EXCL|O_NOFOLLOW`, `fsync`, rename).
//!
//! If the server is unreachable the previously rendered files are left untouched and the
//! agent retries with jittered exponential backoff.
#![forbid(unsafe_code)]

pub mod config;
pub mod state;

use bv_crypto::{
    FileKeyProvider, HostKeyPair, KeyProvider, check_not_expired, open_into, parse_host_id,
    verify_envelope,
};
use bv_mem::LockedBuffer;
use bv_proto::canonical::from_cbor;
use bv_proto::client::{MtlsClient, Response};
use bv_proto::expiry::CertExpiry;
use bv_proto::fsutil::atomic_write;
use bv_proto::{Envelope, hex32, now_unix};
use config::AgentConfig;
use ed25519_dalek::VerifyingKey;
use state::State;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

/// What happened to one secret during a poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A new version was decrypted and written.
    Updated {
        /// The version now on disk.
        version: u64,
    },
    /// Same version already rendered; nothing written.
    Unchanged,
    /// The server answered 403/404 (not provisioned, revoked, or not a recipient).
    Unavailable(u16),
    /// Network failure or 5xx. Existing files are untouched.
    Unreachable(String),
    /// The response failed verification (bad signature, rollback, expired, wrong id, ...).
    /// Existing files are untouched.
    Rejected(String),
}

/// Result of one poll over all secrets.
#[derive(Debug, Default)]
pub struct TickReport {
    /// `(file name, outcome)` per real secret, in the order they were fetched.
    pub results: Vec<(String, Outcome)>,
}

impl TickReport {
    /// Whether any request failed at the network level.
    #[must_use]
    pub fn unreachable(&self) -> bool {
        self.results
            .iter()
            .any(|(_, o)| matches!(o, Outcome::Unreachable(_)))
    }

    /// Whether every secret is rendered and current.
    #[must_use]
    pub fn all_ok(&self) -> bool {
        self.results
            .iter()
            .all(|(_, o)| matches!(o, Outcome::Updated { .. } | Outcome::Unchanged))
    }

    fn log(&self, output_dir: &Path) {
        for (file, o) in &self.results {
            let note = file_note(output_dir, file);
            match o {
                Outcome::Updated { version } => tracing::info!(file, version, "secret updated"),
                Outcome::Unchanged => tracing::debug!(file, "secret unchanged"),
                Outcome::Unavailable(c) => {
                    tracing::warn!(
                        file,
                        status = c,
                        "server has no secret for this host; {note}"
                    )
                }
                Outcome::Unreachable(e) => {
                    tracing::warn!(file, error = %e, "server unreachable; {note}")
                }
                Outcome::Rejected(e) => {
                    tracing::error!(file, error = %e, "response rejected; {note}")
                }
            }
        }
    }
}

/// What a failed fetch means for consumers: after a reboot there is no earlier file to keep.
fn file_note(output_dir: &Path, file: &str) -> &'static str {
    if std::fs::symlink_metadata(output_dir.join(file)).is_ok() {
        "keeping existing file"
    } else {
        "no file has been rendered yet"
    }
}

/// How often expiring certificates are reported.
const EXPIRY_CHECK_SECS: u64 = 86_400;

/// Is `p` on tmpfs or ramfs?
#[cfg(target_os = "linux")]
fn is_memory_fs(p: &Path) -> Result<bool, String> {
    use nix::sys::statfs::{TMPFS_MAGIC, statfs};
    /// `RAMFS_MAGIC` from linux/magic.h; nix has no constant for it.
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    let t = statfs(p)
        .map_err(|e| format!("statfs {}: {e}", p.display()))?
        .filesystem_type();
    // Mask to 32 bits: the field is a signed long on some targets.
    Ok(t == TMPFS_MAGIC || (t.0 as u64) & 0xffff_ffff == RAMFS_MAGIC)
}

#[cfg(not(target_os = "linux"))]
fn is_memory_fs(_p: &Path) -> Result<bool, String> {
    Ok(false)
}

fn check_output_dir(cfg: &AgentConfig) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = &cfg.output_dir;
    let meta =
        std::fs::symlink_metadata(dir).map_err(|e| format!("output_dir {}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "output_dir {} is not a directory (or is a symlink)",
            dir.display()
        ));
    }
    if meta.permissions().mode() & 0o002 != 0 {
        return Err(format!("output_dir {} is world-writable", dir.display()));
    }
    if cfg.require_tmpfs && !is_memory_fs(dir)? {
        return Err(format!(
            "output_dir {} is not tmpfs/ramfs; refusing to write secrets to disk (set require_tmpfs=false only if you accept that)",
            dir.display()
        ));
    }
    Ok(())
}

/// Delay ceiling after `failures` consecutive failed polls: `base * 2^(failures-1)`, capped.
#[must_use]
pub fn backoff_ceiling(failures: u32, base: u64, max: u64) -> u64 {
    let shift = failures.saturating_sub(1).min(32);
    base.saturating_mul(1u64 << shift).min(max)
}

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    // A failing OS RNG is unrecoverable for jitter only; fall back to no jitter.
    if getrandom::fill(&mut b).is_err() {
        return 0;
    }
    u64::from_le_bytes(b)
}

fn rand_up_to(max: u64) -> u64 {
    if max == u64::MAX {
        rand_u64()
    } else {
        rand_u64() % (max + 1)
    }
}

/// The host agent.
pub struct Agent {
    cfg: AgentConfig,
    /// The primary, then the standbys in order.
    clients: Vec<MtlsClient>,
    /// Index into `clients` of the server that answered last. Each poll starts at the primary.
    active: usize,
    certs: [CertExpiry; 2],
    keys: HostKeyPair,
    pinned: Vec<VerifyingKey>,
    state: State,
    secrets: Vec<([u8; 32], String, String)>, // (id, id_hex, file name)
    /// Version this process itself wrote, per secret. The state file alone cannot prove that
    /// the file on disk is current (a crash may fall between the two writes), so each secret
    /// is rendered once per process start.
    rendered: HashMap<[u8; 32], u64>,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("secrets", &self.secrets.len())
            .finish_non_exhaustive()
    }
}

enum Target {
    Real(usize),
    Dummy,
}

impl Agent {
    /// Validate the configuration and key material and build an agent.
    ///
    /// # Errors
    /// Invalid configuration, loose key permissions, a key bundle that does not match
    /// `host_id`, an unsuitable output directory, or a corrupt state file.
    pub fn new(cfg: AgentConfig) -> Result<Self, String> {
        cfg.validate()?;
        check_output_dir(&cfg)?;
        let keys = FileKeyProvider::new(&cfg.host_privkey_path)
            .load_host_keys()
            .map_err(|e| format!("host_privkey_path: {e}"))?;
        if keys.host_id() != parse_host_id(&cfg.host_id) {
            return Err("host_id does not match the key bundle at host_privkey_path".into());
        }
        let pinned = cfg
            .admin_pubkeys
            .iter()
            .map(|s| {
                let raw = hex32(s).map_err(|_| format!("bad admin pubkey: {s}"))?;
                VerifyingKey::from_bytes(&raw).map_err(|_| format!("invalid ed25519 key: {s}"))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let clients = std::iter::once(&cfg.server_url)
            .chain(&cfg.fallback_urls)
            .map(|url| {
                MtlsClient::new(url, &cfg.ca_cert, &cfg.client_cert, &cfg.client_key)
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        let certs = [
            CertExpiry::load("client_cert", &cfg.client_cert).map_err(|e| e.to_string())?,
            CertExpiry::load("ca_cert", &cfg.ca_cert).map_err(|e| e.to_string())?,
        ];
        let state = State::load(&cfg.state_file)?;
        let secrets = cfg
            .secrets
            .iter()
            .map(|(id, file)| {
                Ok((
                    hex32(id).map_err(|e| e.to_string())?,
                    id.clone(),
                    file.clone(),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            cfg,
            clients,
            active: 0,
            certs,
            keys,
            pinned,
            state,
            secrets,
            rendered: HashMap::new(),
        })
    }

    /// Log a warning for each certificate that has expired or soon will.
    pub fn warn_expiring(&self) {
        for w in self.certs.iter().filter_map(|c| c.warning(now_unix())) {
            tracing::warn!("{w}");
        }
    }

    /// Fetch every configured secret once (plus the optional dummy request), in random order.
    pub async fn poll_once(&mut self) -> TickReport {
        let mut order: Vec<Target> = (0..self.secrets.len()).map(Target::Real).collect();
        if self.cfg.dummy_secret_id.is_some() {
            order.push(Target::Dummy);
        }
        for i in (1..order.len()).rev() {
            order.swap(i, usize::try_from(rand_up_to(i as u64)).unwrap_or(0));
        }
        let mut report = TickReport::default();
        self.active = 0;
        for t in order {
            match t {
                Target::Dummy => {
                    if let Some(d) = &self.cfg.dummy_secret_id {
                        let path = format!("/v1/secrets/{}", d.to_ascii_lowercase());
                        // Result deliberately ignored: this request exists only to look like a fetch.
                        let _ = self.fetch(&path).await;
                    }
                }
                Target::Real(i) => {
                    let (id, id_hex, file) = self.secrets[i].clone();
                    let outcome = self.sync_one(&id, &id_hex, &file).await;
                    report.results.push((file, outcome));
                }
            }
        }
        report
    }

    /// GET from the active server, moving on to the next one while the answer is a network error
    /// or a 5xx. The rest of the poll stays with the server that answered, so a dead primary
    /// costs one timeout per poll and not one per secret. A 403 or 404 is an answer, not a
    /// failure: a standby must not be able to override a revocation.
    async fn fetch(&mut self, path: &str) -> Result<Response, String> {
        let mut errors = Vec::new();
        for i in self.active..self.clients.len() {
            let error = match self.clients[i].get(path).await {
                Ok(r) if r.status < 500 => {
                    if i != self.active {
                        tracing::warn!(standby = i, "primary server failed; using a standby");
                        self.active = i;
                    }
                    return Ok(r);
                }
                Ok(r) => format!("server status {}", r.status),
                Err(e) => e.to_string(),
            };
            errors.push(error);
        }
        Err(errors.join("; standby: "))
    }

    async fn sync_one(&mut self, id: &[u8; 32], id_hex: &str, file: &str) -> Outcome {
        let resp = match self.fetch(&format!("/v1/secrets/{id_hex}")).await {
            Ok(r) => r,
            Err(e) => return Outcome::Unreachable(e),
        };
        match resp.status {
            200 => {}
            c @ (403 | 404) => return Outcome::Unavailable(c),
            c => return Outcome::Rejected(format!("unexpected server status {c}")),
        }
        let rej = |m: &str| Outcome::Rejected(m.to_string());
        let Ok(env) = from_cbor::<Envelope>(&resp.body) else {
            return rej("malformed or non-canonical envelope");
        };
        let Ok(verified) = verify_envelope(&env, &self.pinned) else {
            return rej("envelope failed admin signature / structure verification");
        };
        if &env.header.secret_id != id {
            return rej("server returned a different secret than requested");
        }
        let last = self.state.get(id_hex);
        if let Some((last_v, last_e)) = last {
            if env.header.version < last_v {
                return Outcome::Rejected(format!(
                    "rollback: server offered version {} < last seen {last_v}",
                    env.header.version
                ));
            }
            if env.header.epoch < last_e {
                return Outcome::Rejected(format!(
                    "rollback: server offered epoch {} < last seen {last_e}",
                    env.header.epoch
                ));
            }
        }
        let target = self.cfg.output_dir.join(file);
        if self.rendered.get(id) == Some(&env.header.version)
            && std::fs::symlink_metadata(&target).is_ok()
        {
            return Outcome::Unchanged;
        }
        if check_not_expired(&env.header, now_unix()).is_err() {
            return rej("envelope has expired");
        }
        let mut buf = match LockedBuffer::new(env.header.bucket_size as usize) {
            Ok(b) => b,
            Err(e) => return Outcome::Rejected(format!("cannot lock memory for decryption: {e}")),
        };
        let cap = buf.as_mut_capacity();
        let range = match open_into(verified, &self.keys, cap) {
            Ok(r) => r,
            Err(e) => return Outcome::Rejected(format!("decryption failed: {e}")),
        };
        // State first: if rollback protection cannot be persisted, nothing is rendered.
        if last != Some((env.header.version, env.header.epoch))
            && let Err(e) = self
                .state
                .record(id_hex, env.header.version, env.header.epoch)
        {
            return Outcome::Rejected(format!("cannot save rollback state: {e}"));
        }
        if let Err(e) = atomic_write(&target, &cap[range], self.cfg.file_mode) {
            return Outcome::Rejected(format!("cannot write {}: {e}", target.display()));
        }
        drop(buf); // zeroize + munlock
        self.rendered.insert(*id, env.header.version);
        Outcome::Updated {
            version: env.header.version,
        }
    }

    /// Poll forever until `shutdown` completes.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        let mut failures: u32 = 0;
        let mut expiry_checked: Option<u64> = None;
        loop {
            let now = now_unix();
            if expiry_checked.is_none_or(|t| now.abs_diff(t) >= EXPIRY_CHECK_SECS) {
                self.warn_expiring();
                expiry_checked = Some(now);
            }
            let report = tokio::select! {
                r = self.poll_once() => r,
                () = &mut shutdown => { tracing::info!("shutting down"); return; }
            };
            report.log(&self.cfg.output_dir);
            let delay = if report.unreachable() {
                failures = failures.saturating_add(1);
                let ceil = backoff_ceiling(
                    failures,
                    self.cfg.backoff_base_secs,
                    self.cfg.backoff_max_secs,
                );
                ceil / 2 + rand_up_to(ceil / 2)
            } else {
                failures = 0;
                self.cfg
                    .poll_interval_secs
                    .saturating_add(rand_up_to(self.cfg.jitter_secs))
            };
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(delay.max(1))) => {}
                () = &mut shutdown => { tracing::info!("shutting down"); return; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let c = |f| backoff_ceiling(f, 5, 900);
        assert_eq!([c(1), c(2), c(3), c(4)], [5, 10, 20, 40]);
        assert_eq!(c(8), 640);
        assert_eq!(c(9), 900);
        assert_eq!(c(1000), 900);
        assert_eq!(backoff_ceiling(0, 5, 900), 5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_fs_detection() {
        assert!(!is_memory_fs(Path::new("/proc")).unwrap());
        if Path::new("/dev/shm").is_dir() {
            assert!(is_memory_fs(Path::new("/dev/shm")).unwrap());
        }
    }

    #[test]
    fn file_note_tells_a_kept_file_from_a_missing_one() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(file_note(d.path(), "s"), "no file has been rendered yet");
        std::fs::write(d.path().join("s"), b"x").unwrap();
        assert_eq!(file_note(d.path(), "s"), "keeping existing file");
    }

    #[test]
    fn jitter_stays_in_range() {
        for _ in 0..200 {
            assert!(rand_up_to(3) <= 3);
        }
        assert_eq!(rand_up_to(0), 0);
    }
}
