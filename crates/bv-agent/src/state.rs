//! Rollback-protection state: the highest `(version, epoch)` ever rendered per secret.
//!
//! Format: one line per secret, `<64-hex id> <version> <epoch>`. A corrupt file is an
//! error (the agent refuses to start) rather than silently resetting protection.

use bv_proto::fsutil::atomic_write;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Persistent last-seen versions.
#[derive(Debug)]
pub struct State {
    path: PathBuf,
    seen: BTreeMap<String, (u64, u64)>,
}

impl State {
    /// Load `path`, or start empty if it does not exist.
    ///
    /// # Errors
    /// Unreadable or malformed file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let seen = match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            path: path.to_path_buf(),
            seen,
        })
    }

    fn parse(text: &str) -> Result<BTreeMap<String, (u64, u64)>, String> {
        let mut out = BTreeMap::new();
        for (n, line) in text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
        {
            let mut f = line.split_whitespace();
            let (Some(id), Some(v), Some(e), None) = (f.next(), f.next(), f.next(), f.next())
            else {
                return Err(format!("line {}: expected `<id> <version> <epoch>`", n + 1));
            };
            let (Ok(v), Ok(e)) = (v.parse(), e.parse()) else {
                return Err(format!("line {}: bad number", n + 1));
            };
            if bv_proto::hex32(id).is_err() {
                return Err(format!("line {}: bad id", n + 1));
            }
            out.insert(id.to_string(), (v, e));
        }
        Ok(out)
    }

    /// Last `(version, epoch)` rendered for `id_hex`.
    #[must_use]
    pub fn get(&self, id_hex: &str) -> Option<(u64, u64)> {
        self.seen.get(id_hex).copied()
    }

    /// Record and durably persist a newly rendered version.
    ///
    /// # Errors
    /// I/O errors; the in-memory value is only updated after the write succeeds.
    pub fn record(&mut self, id_hex: &str, version: u64, epoch: u64) -> Result<(), String> {
        let mut next = self.seen.clone();
        next.insert(id_hex.to_string(), (version, epoch));
        let mut text = String::new();
        for (id, (v, e)) in &next {
            text.push_str(&format!("{id} {v} {e}\n"));
        }
        atomic_write(&self.path, text.as_bytes(), 0o600)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.seen = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state");
        let id = "ab".repeat(32);
        let mut s = State::load(&p).unwrap();
        assert_eq!(s.get(&id), None);
        s.record(&id, 3, 1).unwrap();
        assert_eq!(State::load(&p).unwrap().get(&id), Some((3, 1)));
        std::fs::write(&p, "garbage\n").unwrap();
        assert!(State::load(&p).is_err());
        std::fs::write(&p, format!("{id} x 1\n")).unwrap();
        assert!(State::load(&p).is_err());
    }
}
