//! Admin operations. Each takes explicit inputs (no hidden globals) so they can be driven
//! by the CLI or by in-process integration tests.

use crate::config::recipient_toml;
use bv_crypto::adminfile::{KdfCost, admin_key_is_encrypted, decode_admin_key, encode_admin_key};
use bv_crypto::audit::verify_chain;
use bv_crypto::{
    AdminSigner, FileKeyProvider, HostKeyPair, KeyProvider, Recipient, SealParams,
    check_not_expired, derive_secret_id, open_to_vec, parse_host_id, seal, sign_revoke,
    verify_envelope,
};
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::client::MtlsClient;
use bv_proto::fsutil::{atomic_write, read_private_file, write_new_private};
use bv_proto::{AuditPage, Envelope, MAX_PLAINTEXT, RevokeRequest, hex32, now_unix};
use ed25519_dalek::VerifyingKey;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ------------------------------------------------------------------ inputs

/// Resolve `--secret-id`: 64 hex characters are used as-is, anything else is a *name*
/// hashed with the configured salt.
///
/// # Errors
/// The salt is needed for a name but unavailable.
pub fn resolve_secret_id(
    arg: &str,
    salt: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<[u8; 32], String> {
    match hex32(arg) {
        Ok(id) => Ok(id),
        Err(_) => Ok(derive_secret_id(arg, &salt()?)),
    }
}

/// Parse `90`, `90s`, `15m`, `12h`, `30d` into seconds.
///
/// # Errors
/// Anything else.
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (num, mult) = match t.chars().last() {
        Some('s') => (&t[..t.len() - 1], 1),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('h') => (&t[..t.len() - 1], 3600),
        Some('d') => (&t[..t.len() - 1], 86_400),
        Some(c) if c.is_ascii_digit() => (t, 1),
        _ => {
            return Err(format!(
                "bad duration {text:?} (use e.g. 3600, 90m, 12h, 30d)"
            ));
        }
    };
    let n: u64 = num.parse().map_err(|_| format!("bad duration {text:?}"))?;
    n.checked_mul(mult)
        .ok_or_else(|| "duration overflows".to_string())
}

/// Read plaintext from `r`, refusing anything that cannot fit the largest bucket.
///
/// # Errors
/// I/O error or input larger than [`MAX_PLAINTEXT`].
pub fn read_limited(r: impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    // Sized up front: a growing Vec would leave unzeroized copies of the secret on the heap.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT + 64));
    r.take(MAX_PLAINTEXT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(s)?;
    if buf.len() > MAX_PLAINTEXT {
        return Err(format!("secret larger than {MAX_PLAINTEXT} bytes"));
    }
    Ok(buf)
}

/// Read plaintext from `path`, or stdin when `None`.
///
/// # Errors
/// See [`read_limited`].
pub fn read_plaintext(path: Option<&Path>) -> Result<Zeroizing<Vec<u8>>, String> {
    match path {
        Some(p) => {
            read_limited(std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?)
        }
        None => read_limited(std::io::stdin().lock()),
    }
}

// -------------------------------------------------------------------- keys

/// Fail before creating anything if any output exists, so a collision on the second file does
/// not leave a stray private key behind. (`O_EXCL` still guards the actual writes.)
fn refuse_existing(paths: &[&Path]) -> Result<(), String> {
    match paths.iter().find(|p| p.symlink_metadata().is_ok()) {
        Some(p) => Err(format!("{} already exists", p.display())),
        None => Ok(()),
    }
}

/// Result of [`init_admin`].
#[derive(Debug)]
pub struct InitOut {
    /// Hex Ed25519 public key (goes in `admin_ed25519_pubkeys` / `admin_pubkeys`).
    pub pubkey_hex: String,
    /// Hex SHA-256 fingerprint of the public key (the envelope `created_by`).
    pub fingerprint_hex: String,
}

/// Create the admin signing key (0600, never overwriting) and a random secret-id salt.
///
/// # Errors
/// Refuses to overwrite existing files.
pub fn init_admin(
    out: &Path,
    salt_out: &Path,
    passphrase: Option<&[u8]>,
    cost: KdfCost,
) -> Result<InitOut, String> {
    refuse_existing(&[out, salt_out])?;
    let signer = AdminSigner::generate().map_err(s)?;
    let bytes = encode_admin_key(&signer, passphrase, cost).map_err(s)?;
    write_new_private(out, &bytes, 0o600).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut salt = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *salt).map_err(s)?;
    write_new_private(salt_out, &*salt, 0o600)
        .map_err(|e| format!("{}: {e}", salt_out.display()))?;
    Ok(InitOut {
        pubkey_hex: hex::encode(signer.verifying_key().to_bytes()),
        fingerprint_hex: hex::encode(signer.fingerprint()),
    })
}

/// Whether an admin key file needs a passphrase.
///
/// # Errors
/// Unreadable or loose file.
pub fn admin_key_needs_passphrase(path: &Path) -> Result<bool, String> {
    let data = read_private_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    admin_key_is_encrypted(&data).map_err(s)
}

/// Load the admin signing key.
///
/// # Errors
/// Loose permissions, wrong passphrase, or a corrupt file.
pub fn load_admin_key(path: &Path, passphrase: Option<&[u8]>) -> Result<AdminSigner, String> {
    let data = read_private_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    decode_admin_key(&data, passphrase).map_err(s)
}

/// Result of [`host_keygen`].
#[derive(Debug)]
pub struct HostKeygenOut {
    /// 64-hex host id; the host's client certificate CN must equal this.
    pub host_id_hex: String,
    /// `[[host]]` block to add to `hosts.toml`.
    pub toml: String,
}

/// Generate a host key pair: private bundle at `out` (0600), public block at `pub_out`.
///
/// # Errors
/// Refuses to overwrite existing files.
pub fn host_keygen(host_id: &str, out: &Path, pub_out: &Path) -> Result<HostKeygenOut, String> {
    refuse_existing(&[out, pub_out])?;
    let id = parse_host_id(host_id);
    let pair = HostKeyPair::generate(id).map_err(s)?;
    let private = pair.to_private_bytes().map_err(s)?;
    write_new_private(out, &private, 0o600).map_err(|e| format!("{}: {e}", out.display()))?;
    let toml = recipient_toml(&pair.recipient());
    write_new_private(pub_out, toml.as_bytes(), 0o644)
        .map_err(|e| format!("{}: {e}", pub_out.display()))?;
    Ok(HostKeygenOut {
        host_id_hex: hex::encode(id),
        toml,
    })
}

/// Load a host private bundle (must be 0600/0400).
///
/// # Errors
/// Loose permissions or a corrupt file.
pub fn load_host_key(path: &Path) -> Result<HostKeyPair, String> {
    FileKeyProvider::new(path).load_host_keys().map_err(s)
}

// ----------------------------------------------------------------- network

fn secret_path(prefix: &str, id: &[u8; 32]) -> String {
    format!("{prefix}{}", hex::encode(id))
}

/// Parameters for [`put`].
#[derive(Debug)]
pub struct PutParams<'a> {
    /// Target secret.
    pub secret_id: [u8; 32],
    /// Must exceed every version the server already holds.
    pub version: u64,
    /// Key-rotation epoch; never decreases.
    pub epoch: u64,
    /// Lifetime in seconds from now, if any.
    pub expires_in: Option<u64>,
    /// Hosts that may read this version.
    pub recipients: &'a [Recipient],
    /// The secret value.
    pub plaintext: &'a [u8],
}

fn upload(client_resp: u16, version: u64) -> Result<(), String> {
    match client_resp {
        204 | 200 => Ok(()),
        409 => Err(format!(
            "conflict: the server already has version >= {version} (or a newer epoch). If an earlier run may have succeeded, the value is probably stored already: check with `bv-admin get` before publishing it again with a higher --version"
        )),
        403 => Err("denied: this certificate is not an admin, or the signing key is not pinned in server.toml".into()),
        400 => Err("rejected as malformed".into()),
        c => Err(format!("unexpected server status {c}")),
    }
}

/// Seal and upload one secret version.
///
/// # Errors
/// Encryption failures, transport errors, or a refusal by the server.
pub async fn put(
    client: &MtlsClient,
    signer: &AdminSigner,
    p: &PutParams<'_>,
) -> Result<(), String> {
    if p.version == 0 {
        return Err("version must be >= 1".into());
    }
    let now = now_unix();
    let env = seal(
        &SealParams {
            secret_id: p.secret_id,
            version: p.version,
            epoch: p.epoch,
            created_at: now,
            expires_at: p.expires_in.map_or(0, |d| now.saturating_add(d)),
            recipients: p.recipients,
            plaintext: p.plaintext,
        },
        signer,
    )
    .map_err(s)?;
    let body = to_cbor(&env).map_err(s)?;
    let resp = client
        .put(&secret_path("/v1/admin/secrets/", &p.secret_id), body)
        .await
        .map_err(s)?;
    upload(resp.status, p.version)
}

async fn fetch_envelope(client: &MtlsClient, id: &[u8; 32]) -> Result<Envelope, String> {
    let resp = client
        .get(&secret_path("/v1/secrets/", id))
        .await
        .map_err(s)?;
    match resp.status {
        200 => from_cbor(&resp.body).map_err(s),
        403 | 404 => Err(
            "not found or not permitted (the certificate must belong to a recipient host)".into(),
        ),
        c => Err(format!("unexpected server status {c}")),
    }
}

/// Fetch, verify and decrypt the latest version as a recipient host.
///
/// # Errors
/// Transport, signature, id-mismatch, expiry or decryption failures.
pub async fn get(
    client: &MtlsClient,
    pinned: &[VerifyingKey],
    host: &HostKeyPair,
    id: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let env = fetch_envelope(client, id).await?;
    let verified = verify_envelope(&env, pinned).map_err(s)?;
    if &env.header.secret_id != id {
        return Err("server returned a different secret than requested".into());
    }
    check_not_expired(&env.header, now_unix()).map_err(s)?;
    open_to_vec(verified, host).map_err(s)
}

/// What [`rewrap`] produced.
#[derive(Debug)]
pub struct RewrapOut {
    /// New version number.
    pub version: u64,
    /// New epoch.
    pub epoch: u64,
    /// Final recipient host ids.
    pub recipients: Vec<[u8; 32]>,
}

/// Parameters for [`rewrap`].
#[derive(Debug)]
pub struct RewrapParams<'a> {
    /// Target secret.
    pub secret_id: [u8; 32],
    /// A current recipient's keys, used to decrypt the latest version.
    pub host: &'a HostKeyPair,
    /// Pinned admin keys used to verify the version being replaced.
    pub pinned: &'a [VerifyingKey],
    /// Every known host's public keys (the `hosts.toml` directory).
    pub directory: &'a [Recipient],
    /// Hosts to add.
    pub add: &'a [[u8; 32]],
    /// Hosts to remove.
    pub remove: &'a [[u8; 32]],
}

/// Change the recipient set. The server is blind, so this fetches the latest version,
/// decrypts it with `p.host` (a current recipient), and uploads a **new version with a fresh
/// DEK** and `epoch + 1`. The admin certificate's CN must be `p.host`'s id.
///
/// Removing a host does not un-leak what it already read: rotate the real secret too.
///
/// # Errors
/// Anything [`get`] or [`put`] can fail with, an unknown host in `add`/`remove`, or an
/// empty result set.
pub async fn rewrap(
    client: &MtlsClient,
    signer: &AdminSigner,
    p: &RewrapParams<'_>,
) -> Result<RewrapOut, String> {
    let (id, host, pinned, directory, add, remove) =
        (&p.secret_id, p.host, p.pinned, p.directory, p.add, p.remove);
    let env = fetch_envelope(client, id).await?;
    let verified = verify_envelope(&env, pinned).map_err(s)?;
    if &env.header.secret_id != id {
        return Err("server returned a different secret than requested".into());
    }
    // The new version keeps the old expiry, so every agent would refuse it.
    check_not_expired(&env.header, now_unix())
        .map_err(|e| format!("{e}; upload a new value with `put` instead"))?;
    let plaintext = open_to_vec(verified, host).map_err(s)?;

    let mut ids: Vec<[u8; 32]> = env.recipient_slots.iter().map(|x| x.host_id).collect();
    for r in remove {
        if !ids.contains(r) {
            return Err(format!("{} is not a current recipient", hex::encode(r)));
        }
    }
    for a in add {
        if !ids.contains(a) {
            ids.push(*a);
        }
    }
    ids.retain(|i| !remove.contains(i));
    if ids.is_empty() {
        return Err("refusing to remove every recipient".into());
    }
    let recipients: Vec<Recipient> = ids
        .iter()
        .map(|i| {
            directory
                .iter()
                .find(|r| &r.host_id == i)
                .cloned()
                .ok_or_else(|| format!("host {} is not in the recipients file", hex::encode(i)))
        })
        .collect::<Result<_, _>>()?;

    let version = env
        .header
        .version
        .checked_add(1)
        .ok_or("version overflow")?;
    let epoch = env.header.epoch.checked_add(1).ok_or("epoch overflow")?;
    let new_env = seal(
        &SealParams {
            secret_id: *id,
            version,
            epoch,
            created_at: now_unix(),
            expires_at: env.header.expires_at,
            recipients: &recipients,
            plaintext: &plaintext,
        },
        signer,
    )
    .map_err(s)?;
    let body = to_cbor(&new_env).map_err(s)?;
    let resp = client
        .put(&secret_path("/v1/admin/secrets/", id), body)
        .await
        .map_err(s)?;
    upload(resp.status, version)?;
    Ok(RewrapOut {
        version,
        epoch,
        recipients: ids,
    })
}

/// Sign and submit a revocation.
///
/// # Errors
/// Transport errors or a refusal by the server.
pub async fn revoke(
    client: &MtlsClient,
    signer: &AdminSigner,
    cert_serial: Option<String>,
    host_id: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    if cert_serial.is_none() && host_id.is_none() {
        return Err("give a certificate serial or a host id".into());
    }
    let req = RevokeRequest {
        cert_serial,
        host_id: host_id.map(|h| hex::encode(parse_host_id(h))),
        reason: reason.to_string(),
        timestamp: now_unix(),
        signer: signer.fingerprint(),
    };
    let body = to_cbor(&sign_revoke(req, signer).map_err(s)?).map_err(s)?;
    let resp = client.post("/v1/admin/revoke", body).await.map_err(s)?;
    match resp.status {
        204 | 200 => Ok(()),
        400 => Err("rejected: malformed request or clock skew too large".into()),
        403 => Err("denied: not an admin certificate, or the signing key is not pinned".into()),
        c => Err(format!("unexpected server status {c}")),
    }
}

/// Outcome of a successful [`verify_audit`].
#[derive(Debug, PartialEq, Eq)]
pub struct AuditReport {
    /// Entries added since the checkpoint (every entry when there was none).
    pub checked: u64,
    /// Id of the newest entry.
    pub last_id: u64,
    /// Hash of the newest entry.
    pub head: [u8; 32],
    /// Whether a checkpoint anchored the run (detects tail truncation and full rewrites).
    pub anchored: bool,
}

fn read_checkpoint(path: &Path) -> Result<Option<(u64, [u8; 32])>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut it = text.split_whitespace();
    let id = it.next().and_then(|x| x.parse().ok());
    let head = it.next().and_then(|x| hex32(x).ok());
    match (id, head) {
        (Some(id), Some(head)) => Ok(Some((id, head))),
        _ => Err(format!("{}: corrupt checkpoint", path.display())),
    }
}

/// Download the audit log and verify its hash chain.
///
/// The whole chain is always verified from genesis, which catches modified, deleted and
/// reordered rows but **not** truncation of the newest rows or a complete consistent rewrite.
/// With a checkpoint (`last_id head`, written after each successful run) the entry it names
/// must also still exist with the same hash, which catches those two as well.
///
/// # Errors
/// Transport errors or any chain violation.
pub async fn verify_audit(
    client: &MtlsClient,
    checkpoint: Option<&Path>,
) -> Result<AuditReport, String> {
    let cp = checkpoint.map(read_checkpoint).transpose()?.flatten();
    let (mut last_id, mut head) = (0u64, [0u8; 32]);
    // Page by page, so memory use does not grow with the log. `verify_chain` insists on
    // consecutive ids, so a server cannot make this loop over the same page.
    loop {
        let resp = client
            .get(&format!("/v1/admin/audit?after_id={last_id}&limit=500"))
            .await
            .map_err(s)?;
        if resp.status != 200 {
            return Err(format!("audit request failed with status {}", resp.status));
        }
        let page: AuditPage = from_cbor(&resp.body).map_err(s)?;
        if page.entries.is_empty() {
            break;
        }
        // Compare the anchor before the links after it, for the more specific message.
        if let Some((id, want)) = cp
            && page
                .entries
                .iter()
                .any(|e| e.id == id && e.entry_hash != want)
        {
            return Err("checkpoint entry was altered (log rewritten?)".into());
        }
        (head, last_id) = verify_chain(&page.entries, last_id + 1, head)
            .map_err(|e| format!("audit chain broken: {e}"))?;
        if !page.has_more {
            break;
        }
    }
    let cp_id = cp.map_or(0, |(id, _)| id);
    if last_id < cp_id {
        return Err("audit log is shorter than the checkpoint (truncated?)".into());
    }
    if let Some(path) = checkpoint {
        atomic_write(
            path,
            format!("{last_id} {}\n", hex::encode(head)).as_bytes(),
            0o600,
        )
        .map_err(s)?;
    }
    Ok(AuditReport {
        checked: last_id - cp_id,
        last_id,
        head,
        anchored: cp.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_hosts;
    use std::os::unix::fs::PermissionsExt;

    fn cheap() -> KdfCost {
        KdfCost {
            m_kib: 8,
            t_cost: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert_eq!(parse_duration("30d").unwrap(), 2_592_000);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("x").is_err());
        assert!(parse_duration("-5").is_err());
        assert!(parse_duration("99999999999999999999d").is_err());
    }

    #[test]
    fn plaintext_size_cap() {
        assert_eq!(read_limited(&[7u8; 10][..]).unwrap().len(), 10);
        assert!(read_limited(&vec![0u8; MAX_PLAINTEXT][..]).is_ok());
        assert!(read_limited(&vec![0u8; MAX_PLAINTEXT + 1][..]).is_err());
    }

    #[test]
    fn secret_id_forms() {
        let hexid = "ab".repeat(32);
        assert_eq!(
            resolve_secret_id(&hexid, || Err("no".into())).unwrap(),
            [0xab; 32]
        );
        assert!(resolve_secret_id("db-password", || Err("no salt".into())).is_err());
        let a = resolve_secret_id("db-password", || Ok(b"s".to_vec())).unwrap();
        assert_eq!(a, derive_secret_id("db-password", b"s"));
    }

    #[test]
    fn init_admin_and_host_keygen_files() {
        let dir = tempfile::tempdir().unwrap();
        let (k, salt) = (dir.path().join("admin.key"), dir.path().join("admin.salt"));
        let out = init_admin(&k, &salt, Some(b"pw"), cheap()).unwrap();
        assert_eq!(out.pubkey_hex.len(), 64);
        for p in [&k, &salt] {
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(admin_key_needs_passphrase(&k).unwrap());
        assert!(load_admin_key(&k, None).is_err());
        assert!(load_admin_key(&k, Some(b"bad")).is_err());
        let signer = load_admin_key(&k, Some(b"pw")).unwrap();
        assert_eq!(hex::encode(signer.fingerprint()), out.fingerprint_hex);
        // Never overwrites.
        assert!(init_admin(&k, &dir.path().join("other.salt"), None, cheap()).is_err());

        let (hk, hp) = (dir.path().join("h.key"), dir.path().join("h.pub"));
        let g = host_keygen("web-1", &hk, &hp).unwrap();
        assert_eq!(g.host_id_hex.len(), 64);
        assert_eq!(
            std::fs::metadata(&hk).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let dir_recipients = parse_hosts(&std::fs::read_to_string(&hp).unwrap()).unwrap();
        assert_eq!(dir_recipients.len(), 1);
        let loaded = load_host_key(&hk).unwrap();
        assert_eq!(loaded.recipient(), dir_recipients[0]);
        // Loose private key is refused.
        std::fs::set_permissions(&hk, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_host_key(&hk).is_err());
    }

    #[test]
    fn hosts_file_rejects_bad_input() {
        let dir = tempfile::tempdir().unwrap();
        let g = host_keygen("a", &dir.path().join("a.key"), &dir.path().join("a.pub")).unwrap();
        let two = format!("{}\n{}", g.toml, g.toml);
        assert!(parse_hosts(&two).unwrap_err().contains("duplicate"));
        assert!(parse_hosts(&g.toml.replace("x25519_pub = \"", "x25519_pub = \"00")).is_err());
        assert!(parse_hosts("[[host]]\nhost_id=\"a\"").is_err());
        assert!(parse_hosts("").unwrap().is_empty());
    }
}
