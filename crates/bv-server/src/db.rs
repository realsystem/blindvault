//! SQLite persistence: ciphertext envelopes, revocations and the hash-chained audit log.
//!
//! The database only ever contains ciphertext and public metadata. A single connection
//! behind a mutex serialises all writers, which keeps the audit chain linear.

use bv_crypto::audit::entry_hash;
use bv_proto::{AuditEntry, Header};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Schema, exactly as specified.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS envelopes (
  secret_id BLOB,
  version INTEGER,
  epoch INTEGER,
  expires_at INTEGER,
  bucket_size INTEGER,
  envelope BLOB,
  created_at INTEGER,
  PRIMARY KEY (secret_id, version)
);
CREATE TABLE IF NOT EXISTS revocations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cert_serial TEXT,
  host_id TEXT,
  reason TEXT NOT NULL,
  revoked_by TEXT NOT NULL,
  revoked_at INTEGER NOT NULL,
  signature BLOB NOT NULL,
  CHECK (cert_serial IS NOT NULL OR host_id IS NOT NULL)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  prev_hash BLOB NOT NULL,
  entry_hash BLOB NOT NULL,
  timestamp INTEGER,
  actor TEXT,
  action TEXT,   -- GET_SECRET | PUT_SECRET | REVOKE | ACCESS_DENIED
  target_id TEXT,
  status TEXT    -- OK | DENIED | NOT_FOUND | CONFLICT
);
";

/// Shared database handle.
#[derive(Debug, Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

/// Saturating `u64 -> i64` for SQLite integers.
#[must_use]
pub fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl Db {
    /// Open (creating if needed) the database and apply pragmas and schema.
    ///
    /// # Errors
    /// SQLite errors, as text.
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;",
        )
        .map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Run a blocking database closure off the async executor.
    ///
    /// # Errors
    /// SQLite, mutex-poisoning or join errors, as text.
    pub async fn run<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| "database mutex poisoned".to_string())?;
            f(&mut guard).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Append one entry to the audit chain on `conn` (call inside the caller's transaction
/// when atomicity with a data write matters).
///
/// # Errors
/// SQLite errors.
pub fn append_audit(
    conn: &Connection,
    ts: u64,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
) -> rusqlite::Result<()> {
    let prev: [u8; 32] = conn
        .query_row(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0u8; 32]);
    let h = entry_hash(&prev, ts, actor, action, target, status);
    conn.execute(
        "INSERT INTO audit_log (prev_hash, entry_hash, timestamp, actor, action, target_id, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            prev.as_slice(),
            h.as_slice(),
            to_i64(ts),
            actor,
            action,
            target,
            status
        ],
    )?;
    Ok(())
}

/// Latest envelope blob for a secret, if any.
///
/// # Errors
/// SQLite errors.
pub fn latest_envelope(conn: &Connection, id: &[u8; 32]) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT envelope FROM envelopes WHERE secret_id = ?1 ORDER BY version DESC LIMIT 1",
        [id.as_slice()],
        |r| r.get(0),
    )
    .optional()
}

/// Result of [`put_envelope`].
#[derive(Debug, PartialEq, Eq)]
pub enum PutOutcome {
    /// Stored.
    Stored,
    /// Version not greater than the existing maximum, or epoch went backwards.
    Conflict,
}

/// Store a new envelope version and audit it, atomically. A rejected version is audited
/// as `CONFLICT`.
///
/// # Errors
/// SQLite errors.
pub fn put_envelope(
    conn: &mut Connection,
    header: &Header,
    blob: &[u8],
    now: u64,
    actor: &str,
) -> rusqlite::Result<PutOutcome> {
    let tx = conn.transaction()?;
    let latest: Option<(i64, i64)> = tx
        .query_row(
            "SELECT version, epoch FROM envelopes WHERE secret_id = ?1 ORDER BY version DESC LIMIT 1",
            [header.secret_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let target = hex::encode(header.secret_id);
    let conflict =
        latest.is_some_and(|(v, e)| to_u64(v) >= header.version || to_u64(e) > header.epoch);
    if conflict {
        append_audit(&tx, now, actor, "PUT_SECRET", &target, "CONFLICT")?;
        tx.commit()?;
        return Ok(PutOutcome::Conflict);
    }
    tx.execute(
        "INSERT INTO envelopes (secret_id, version, epoch, expires_at, bucket_size, envelope, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            header.secret_id.as_slice(),
            to_i64(header.version),
            to_i64(header.epoch),
            to_i64(header.expires_at),
            i64::from(header.bucket_size),
            blob,
            to_i64(now)
        ],
    )?;
    append_audit(&tx, now, actor, "PUT_SECRET", &target, "OK")?;
    tx.commit()?;
    Ok(PutOutcome::Stored)
}

/// Load every revocation as `(cert_serial, host_id)`.
///
/// # Errors
/// SQLite errors.
pub fn load_revocations(
    conn: &Connection,
) -> rusqlite::Result<Vec<(Option<String>, Option<String>)>> {
    let mut stmt = conn.prepare("SELECT cert_serial, host_id FROM revocations")?;
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// A revocation to persist.
#[derive(Debug)]
pub struct NewRevocation {
    /// Normalised certificate serial.
    pub cert_serial: Option<String>,
    /// Lower-case hex host id.
    pub host_id: Option<String>,
    /// Free-text reason.
    pub reason: String,
    /// Hex fingerprint of the signing admin key.
    pub revoked_by: String,
    /// Admin signature over the request.
    pub signature: [u8; 64],
}

/// Persist a revocation and audit it, atomically.
///
/// # Errors
/// SQLite errors.
pub fn insert_revocation(
    conn: &mut Connection,
    rev: &NewRevocation,
    now: u64,
    actor: &str,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO revocations (cert_serial, host_id, reason, revoked_by, revoked_at, signature)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            rev.cert_serial,
            rev.host_id,
            rev.reason,
            rev.revoked_by,
            to_i64(now),
            rev.signature.as_slice()
        ],
    )?;
    // A request may revoke both; the audit row must then name both.
    let target = [
        rev.cert_serial.as_deref().map(|s| format!("serial:{s}")),
        rev.host_id.as_deref().map(|h| format!("host:{h}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    append_audit(&tx, now, actor, "REVOKE", &target, "OK")?;
    tx.commit()
}

/// A page of audit entries with `id > after_id`, plus whether more remain.
///
/// # Errors
/// SQLite errors.
pub fn audit_page(
    conn: &Connection,
    after_id: u64,
    limit: u64,
) -> rusqlite::Result<(Vec<AuditEntry>, bool)> {
    let mut stmt = conn.prepare(
        "SELECT id, prev_hash, entry_hash, timestamp, actor, action, target_id, status
         FROM audit_log WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![to_i64(after_id), to_i64(limit + 1)], |r| {
        let prev: Vec<u8> = r.get(1)?;
        let hash: Vec<u8> = r.get(2)?;
        Ok(AuditEntry {
            id: to_u64(r.get(0)?),
            prev_hash: prev.try_into().unwrap_or([0; 32]),
            entry_hash: hash.try_into().unwrap_or([0; 32]),
            timestamp: to_u64(r.get::<_, Option<i64>>(3)?.unwrap_or(0)),
            actor: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            action: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            target_id: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            status: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        })
    })?;
    let mut entries: Vec<AuditEntry> = rows.collect::<Result<_, _>>()?;
    let has_more = u64::try_from(entries.len()).unwrap_or(u64::MAX) > limit;
    entries.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok((entries, has_more))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bv_crypto::audit::verify_chain;

    fn header(version: u64, epoch: u64) -> Header {
        Header {
            secret_id: [1; 32],
            version,
            epoch,
            created_at: 0,
            expires_at: 0,
            bucket_size: 4096,
            created_by: [2; 32],
        }
    }

    #[test]
    fn put_enforces_monotonic_version_and_epoch_and_chains_audit() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let mut c = db.conn.lock().unwrap();
        assert_eq!(
            put_envelope(&mut c, &header(1, 1), b"a", 10, "t").unwrap(),
            PutOutcome::Stored
        );
        assert_eq!(
            put_envelope(&mut c, &header(1, 1), b"b", 11, "t").unwrap(),
            PutOutcome::Conflict
        );
        assert_eq!(
            put_envelope(&mut c, &header(0, 1), b"b", 12, "t").unwrap(),
            PutOutcome::Conflict
        );
        assert_eq!(
            put_envelope(&mut c, &header(2, 0), b"b", 13, "t").unwrap(),
            PutOutcome::Conflict
        );
        assert_eq!(
            put_envelope(&mut c, &header(2, 1), b"c", 14, "t").unwrap(),
            PutOutcome::Stored
        );
        assert_eq!(latest_envelope(&c, &[1; 32]).unwrap().unwrap(), b"c");
        assert!(latest_envelope(&c, &[9; 32]).unwrap().is_none());

        let (entries, more) = audit_page(&c, 0, 100).unwrap();
        assert!(!more);
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[0].prev_hash, [0; 32],
            "genesis prev_hash is 32 zero bytes"
        );
        verify_chain(&entries, 1, [0; 32]).unwrap();
        let (page, more) = audit_page(&c, 1, 2).unwrap();
        assert!(more);
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].id, 2);
    }

    #[test]
    fn revocation_check_constraint() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let mut c = db.conn.lock().unwrap();
        let none = NewRevocation {
            cert_serial: None,
            host_id: None,
            reason: "x".into(),
            revoked_by: "y".into(),
            signature: [0; 64],
        };
        assert!(insert_revocation(&mut c, &none, 1, "a").is_err());
        let ok = NewRevocation {
            cert_serial: Some("ab".into()),
            ..none
        };
        insert_revocation(&mut c, &ok, 1, "a").unwrap();
        assert_eq!(
            load_revocations(&c).unwrap(),
            vec![(Some("ab".to_string()), None)]
        );
    }
}
