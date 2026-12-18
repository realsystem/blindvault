//! Where a host's private keys come from.
//!
//! [`KeyProvider`] is the single seam between `bv-agent` and key storage. The agent only
//! ever calls [`KeyProvider::load_host_keys`], so adding hardware-backed storage later
//! changes no agent logic.
//!
//! ## Future: TPM 2.0 / systemd-creds
//!
//! A `TpmKeyProvider` would implement this trait by unsealing the private bundle
//! (the same CBOR produced by [`HostKeyPair::to_private_bytes`]) from a TPM 2.0 sealed
//! object (`tss-esapi`, PCR-bound) or from a `systemd-creds` credential
//! (`LoadCredentialEncrypted=`), then calling [`HostKeyPair::from_private_bytes`].
//! Nothing outside this module needs to change. It is deliberately **not** implemented
//! here: no stub pretends to provide hardware protection it does not have.

use crate::keys::HostKeyPair;
use bv_proto::Result;
use bv_proto::fsutil::read_private_file;
use std::path::PathBuf;

/// Source of a host's private key material.
pub trait KeyProvider: Send + Sync {
    /// Load the host key pair.
    ///
    /// # Errors
    /// Any failure to locate, authorize, or parse the keys. Implementations must refuse
    /// rather than fall back to weaker storage.
    fn load_host_keys(&self) -> Result<HostKeyPair>;
}

/// Keys in a file that is a regular file (not a symlink) with mode `0600` or `0400`.
/// Files readable by group or others are refused.
#[derive(Debug, Clone)]
pub struct FileKeyProvider {
    path: PathBuf,
}

impl FileKeyProvider {
    /// Provider for the private bundle at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl KeyProvider for FileKeyProvider {
    fn load_host_keys(&self) -> Result<HostKeyPair> {
        let bytes = read_private_file(&self.path)?;
        HostKeyPair::from_private_bytes(&bytes)
    }
}
