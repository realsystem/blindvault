//! SHA-256 hash-chained audit log: hashing and independent verification.
//!
//! Each entry's hash covers the previous entry's hash, so modifying, deleting, or
//! reordering any row breaks every later link. The chain alone cannot stop someone with
//! write access to the database from rewriting the *entire* chain consistently; that is
//! why `bv-admin verify-audit` supports a local checkpoint (last verified id + hash)
//! that detects truncation and rewrites between runs.

use bv_proto::AuditEntry;
use sha2::{Digest, Sha256};
use std::fmt;

const DOMAIN: &[u8] = b"bv-audit-v1";

/// `SHA-256("bv-audit-v1" || prev_hash || ts_le || len‖actor || len‖action || len‖target
/// || len‖status)`. Fields are length-prefixed (u32 LE) so field boundaries are
/// unambiguous (`("ab","c")` and `("a","bc")` hash differently).
#[must_use]
pub fn entry_hash(
    prev_hash: &[u8; 32],
    timestamp: u64,
    actor: &str,
    action: &str,
    target_id: &str,
    status: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(prev_hash);
    h.update(timestamp.to_le_bytes());
    for s in [actor, action, target_id, status] {
        h.update(u32::try_from(s.len()).unwrap_or(u32::MAX).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.finalize().into()
}

/// Why a chain failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// Ids are not consecutive (a row was deleted, inserted, or reordered).
    Gap {
        /// The id that should have come next.
        expected: u64,
        /// The id found instead.
        found: u64,
    },
    /// `prev_hash` does not equal the previous row's `entry_hash`.
    PrevMismatch {
        /// Row id where the link is broken.
        id: u64,
    },
    /// Stored `entry_hash` does not match the recomputed hash (row modified).
    HashMismatch {
        /// Row id that was modified.
        id: u64,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gap { expected, found } => {
                write!(f, "audit gap: expected id {expected}, found {found}")
            }
            Self::PrevMismatch { id } => write!(f, "audit chain broken at id {id} (prev_hash)"),
            Self::HashMismatch { id } => write!(f, "audit entry {id} was modified (entry_hash)"),
        }
    }
}

impl std::error::Error for AuditError {}

/// Verify `entries` continue a chain whose next id is `start_id` and whose previous hash
/// is `start_prev` (`1` and 32 zero bytes for the genesis row).
///
/// Returns `(head_hash, last_id)`; for an empty slice, `(start_prev, start_id - 1)`.
///
/// # Errors
/// [`AuditError`] identifying the first bad row.
pub fn verify_chain(
    entries: &[AuditEntry],
    start_id: u64,
    start_prev: [u8; 32],
) -> Result<([u8; 32], u64), AuditError> {
    let mut expected_id = start_id;
    let mut prev = start_prev;
    for e in entries {
        if e.id != expected_id {
            return Err(AuditError::Gap {
                expected: expected_id,
                found: e.id,
            });
        }
        if e.prev_hash != prev {
            return Err(AuditError::PrevMismatch { id: e.id });
        }
        let want = entry_hash(
            &e.prev_hash,
            e.timestamp,
            &e.actor,
            &e.action,
            &e.target_id,
            &e.status,
        );
        if e.entry_hash != want {
            return Err(AuditError::HashMismatch { id: e.id });
        }
        prev = e.entry_hash;
        expected_id += 1;
    }
    Ok((prev, expected_id - 1))
}
