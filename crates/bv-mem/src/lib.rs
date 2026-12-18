//! # bv-mem: isolated memory hardening
//!
//! This is the **only** blindvault crate that may contain `unsafe` code. Every other
//! crate carries `#![forbid(unsafe_code)]`. The unsafe surface here is two libc calls
//! (`prctl`, `mlock`/`munlock`), each wrapped in a safe function with its invariants
//! documented next to the `unsafe` block.
//!
//! * **Linux:** the protections are real. [`disable_core_dumps`] calls
//!   `prctl(PR_SET_DUMPABLE, 0)`, and [`LockedBuffer`] `mlock`s its pages so plaintext
//!   is never written to swap.
//! * **Everything else (macOS dev builds):** safe no-ops. The API is identical,
//!   [`LockedBuffer::is_locked`] reports `false`, and nothing fails.
//!
//! ## Known limits (read before relying on this)
//!
//! * `mlock` works on whole pages and does not nest: `munlock` on one buffer also
//!   unlocks any *other* locked buffer that shares a page with it. The agent decrypts
//!   one secret at a time, so this does not bite it, but do not hold many small
//!   `LockedBuffer`s at once and expect each to stay locked after another is dropped.
//! * `PR_SET_DUMPABLE=0` stops core dumps and blocks `ptrace` attach by non-root
//!   users. It does not stop root from reading `/proc/<pid>/mem`.
//! * Only the bytes stored inside a `LockedBuffer` are locked. Short-lived key
//!   material elsewhere (32-byte DEKs on the stack) is zeroized on drop but not locked.

use std::fmt;
use zeroize::Zeroize;

/// A failed memory-hardening syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemError {
    /// Which operation failed (`"prctl"`, `"mlock"`).
    pub op: &'static str,
    /// The OS `errno` (0 when unknown).
    pub errno: i32,
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} failed: {}",
            self.op,
            std::io::Error::from_raw_os_error(self.errno)
        )?;
        // EPERM and ENOMEM are how Linux reports an exhausted RLIMIT_MEMLOCK.
        if self.op == "mlock" && (self.errno == libc::EPERM || self.errno == libc::ENOMEM) {
            write!(
                f,
                "; RLIMIT_MEMLOCK is probably too low (systemd: LimitMEMLOCK=, docker: --ulimit memlock=)"
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for MemError {}

/// Disable core dumps and non-root `ptrace` for this process.
///
/// Linux: `prctl(PR_SET_DUMPABLE, 0)`. Other platforms: no-op returning `Ok(())`.
pub fn disable_core_dumps() -> Result<(), MemError> {
    imp::disable_core_dumps()
}

/// A fixed-capacity byte buffer whose pages are `mlock`ed for its whole lifetime and
/// zeroized before being unlocked and freed.
///
/// The capacity is fixed at construction so the allocation can never move (a `Vec`
/// that reallocates would leave an unlocked, unzeroized copy behind).
pub struct LockedBuffer {
    buf: Box<[u8]>,
    len: usize,
    locked: bool,
}

impl LockedBuffer {
    /// Allocate `capacity` zeroed bytes and lock them in RAM.
    ///
    /// # Errors
    /// Returns [`MemError`] if `mlock` fails (typically `RLIMIT_MEMLOCK` too low;
    /// see `LimitMEMLOCK=` in the systemd unit). On non-Linux this never fails.
    pub fn new(capacity: usize) -> Result<Self, MemError> {
        let mut buf = vec![0u8; capacity].into_boxed_slice();
        let locked = match imp::lock(&buf) {
            Ok(l) => l,
            Err(e) => {
                buf.zeroize();
                return Err(e);
            }
        };
        Ok(Self {
            buf,
            len: 0,
            locked,
        })
    }

    /// Total capacity in bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Number of valid bytes (see [`LockedBuffer::set_len`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` when no bytes are marked valid.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` if the pages are really locked (always `false` off Linux).
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// The valid bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The whole backing storage, for filling in place.
    pub fn as_mut_capacity(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Mark the first `len` bytes as valid.
    ///
    /// # Panics
    /// Panics if `len > capacity`.
    pub fn set_len(&mut self, len: usize) {
        assert!(len <= self.buf.len(), "set_len beyond capacity");
        self.len = len;
    }
}

impl fmt::Debug for LockedBuffer {
    // Never print contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBuffer")
            .field("capacity", &self.buf.len())
            .field("locked", &self.locked)
            .finish_non_exhaustive()
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        // Zeroize FIRST (while still locked), then unlock, then the Box frees.
        self.buf.zeroize();
        self.len = 0;
        if self.locked {
            imp::unlock(&self.buf);
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::MemError;

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    pub(super) fn disable_core_dumps() -> Result<(), MemError> {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only integer arguments,
        // dereferences no pointers, and only changes this process's own dumpable flag.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(MemError {
                op: "prctl",
                errno: errno(),
            })
        }
    }

    pub(super) fn lock(buf: &[u8]) -> Result<bool, MemError> {
        if buf.is_empty() {
            return Ok(false);
        }
        // SAFETY: `buf` is a live allocation of exactly `buf.len()` bytes, so the
        // range [ptr, ptr+len) is valid mapped memory. `mlock` does not read or write
        // through the pointer; it only pins the pages.
        let rc = unsafe { libc::mlock(buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if rc == 0 {
            Ok(true)
        } else {
            Err(MemError {
                op: "mlock",
                errno: errno(),
            })
        }
    }

    pub(super) fn unlock(buf: &[u8]) {
        // SAFETY: same range as the earlier successful `mlock`; the allocation is
        // still alive (the Box is dropped after this call). A failure here is
        // harmless (the pages are freed immediately after), so it is ignored.
        let _ = unsafe { libc::munlock(buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::MemError;

    // Safe no-ops so macOS developer builds compile and run. NOT a protection.
    pub(super) fn disable_core_dumps() -> Result<(), MemError> {
        Ok(())
    }
    pub(super) fn lock(_buf: &[u8]) -> Result<bool, MemError> {
        Ok(false)
    }
    pub(super) fn unlock(_buf: &[u8]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlock_error_explains_the_rlimit() {
        let e = MemError {
            op: "mlock",
            errno: libc::ENOMEM,
        };
        let m = e.to_string();
        assert!(
            m.contains("mlock failed") && m.contains("RLIMIT_MEMLOCK"),
            "{m}"
        );
        let other = MemError {
            op: "prctl",
            errno: libc::EINVAL,
        };
        assert!(!other.to_string().contains("RLIMIT_MEMLOCK"));
    }

    #[test]
    fn buffer_roundtrip_and_len() {
        let mut b = LockedBuffer::new(64).expect("allocate");
        b.as_mut_capacity()[..5].copy_from_slice(b"hello");
        b.set_len(5);
        assert_eq!(b.as_slice(), b"hello");
        assert_eq!(b.capacity(), 64);
        assert!(!b.is_empty());
    }

    #[test]
    fn zero_capacity_ok() {
        let b = LockedBuffer::new(0).expect("allocate");
        assert!(b.is_empty());
        assert!(!b.is_locked());
    }

    #[test]
    #[should_panic(expected = "beyond capacity")]
    fn set_len_checked() {
        let mut b = LockedBuffer::new(4).expect("allocate");
        b.set_len(5);
    }

    #[test]
    fn debug_never_prints_contents() {
        let mut b = LockedBuffer::new(8).expect("allocate");
        b.as_mut_capacity().copy_from_slice(b"SECRET!!");
        b.set_len(8);
        assert!(!format!("{b:?}").contains("SECRET"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_really_locks_and_reports_it() {
        // Fails loudly if RLIMIT_MEMLOCK is too small for 64 KiB, which is exactly
        // the misconfiguration the agent must refuse to run with.
        let b = LockedBuffer::new(64 * 1024).expect("mlock 64 KiB (check RLIMIT_MEMLOCK)");
        assert!(b.is_locked());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_disable_core_dumps_clears_dumpable_flag() {
        disable_core_dumps().expect("prctl");
        // SAFETY: PR_GET_DUMPABLE takes only integer arguments and has no side effects.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_is_noop() {
        disable_core_dumps().expect("noop");
        let b = LockedBuffer::new(16).expect("allocate");
        assert!(!b.is_locked());
    }
}
