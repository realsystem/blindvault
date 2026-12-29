//! Small, safe (no `unsafe`) file helpers for key files and rendered secrets.
//!
//! Unix only. `O_NOFOLLOW` is applied to every open so a planted symlink cannot
//! redirect a read of a key or a write of a secret.

use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Open `path` read-only without following symlinks.
fn open_nofollow(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}

/// Require a regular file with no group/other permission bits.
///
/// # Errors
/// [`Error::InsecurePermissions`] if the file is not a regular file or its mode has
/// any bit in `0o077` set.
pub fn check_private(meta: &std::fs::Metadata, path: &Path) -> Result<()> {
    if !meta.is_file() {
        return Err(Error::InsecurePermissions(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Error::InsecurePermissions(format!(
            "{} has mode {mode:04o}; group/world access is not allowed (use 0600 or 0400)",
            path.display()
        )));
    }
    Ok(())
}

/// Read a private key/credential file, refusing symlinks and group/world-accessible
/// files. The permission check uses `fstat` on the opened handle (no TOCTOU).
///
/// # Errors
/// [`Error::Io`] or [`Error::InsecurePermissions`].
pub fn read_private_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = open_nofollow(path)?;
    let meta = f.metadata()?;
    check_private(&meta, path)?;
    // Sized up front: a growing Vec would leave unzeroized copies of the key on the heap.
    let cap = usize::try_from(meta.len()).unwrap_or(0).min(1 << 20) + 64;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Create a NEW file with exactly `mode` (independent of the umask), failing if it already
/// exists (`O_EXCL`), without following symlinks. Data is `fsync`ed before returning.
///
/// # Errors
/// [`Error::Io`] (including `AlreadyExists`).
pub fn write_new_private(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // `open` applies the umask; a 0440 file under UMask=0077 would silently become 0400.
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Atomically replace `target` with `data`: write a fresh `0`-collision temp file in
/// the same directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, `mode`), `fsync`, `rename`, then
/// `fsync` the directory so the rename itself survives a power loss.
/// Readers see either the old file or the complete new one, never a partial write.
///
/// # Errors
/// [`Error::Io`]. On failure the temp file is removed.
pub fn atomic_write(target: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| Error::Encoding("target has no file name".into()))?
        .to_string_lossy();
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| Error::Encoding(format!("rng: {e}")))?;
    let tmp: PathBuf = dir.join(format!(".{name}.{}.tmp", hex::encode(rnd)));
    if let Err(e) = write_new_private(&tmp, data, mode) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_group_readable_and_symlink() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            read_private_file(&p),
            Err(Error::InsecurePermissions(_))
        ));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&**read_private_file(&p).unwrap(), b"x");
        let l = d.path().join("link");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert!(read_private_file(&l).is_err());
    }

    #[test]
    fn atomic_write_replaces_with_mode() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s");
        atomic_write(&p, b"one", 0o400).unwrap();
        atomic_write(&p, b"two", 0o400).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o400);
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_new_refuses_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("n");
        write_new_private(&p, b"a", 0o600).unwrap();
        assert!(write_new_private(&p, b"b", 0o600).is_err());
    }

    /// The systemd units set `UMask=0077`; `file_mode = 0o440` must still give the group read
    /// access. The umask is process-wide, so the check runs in a child process.
    #[test]
    fn mode_is_exact_regardless_of_umask() {
        const CHILD: &str = "BV_TEST_UMASK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("s");
            atomic_write(&p, b"x", 0o440).unwrap();
            assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o440);
            return;
        }
        let out = std::process::Command::new("sh")
            .args(["-c", "umask 077; exec \"$0\" --exact \"$1\""])
            .arg(std::env::current_exe().unwrap())
            .arg("fsutil::tests::mode_is_exact_regardless_of_umask")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(text.contains("1 passed"), "child ran no test: {text}");
    }
}
