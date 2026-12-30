use std::fmt;

/// Every error the blindvault crates return. Messages never contain secret material.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Plaintext does not fit the largest (64 KiB) bucket after the 4-byte length frame.
    PayloadTooLarge,
    /// Padded buffer is not a valid bucket frame (wrong size, bad length, nonzero pad).
    InvalidPadding,
    /// CBOR encode/decode failure or a size/shape limit was exceeded.
    Encoding(String),
    /// Input decoded, but re-encoding it does not reproduce the same bytes.
    NonCanonical,
    /// Structurally invalid envelope (message says which rule).
    InvalidEnvelope(&'static str),
    /// Ed25519 signature did not verify.
    BadSignature,
    /// Signature is by a key that is not in the pinned admin key list.
    UnknownSigner,
    /// The envelope has no recipient slot for this host.
    NotRecipient,
    /// AEAD authentication failed (wrong key, or any tampering). Deliberately vague.
    DecryptionFailed,
    /// `expires_at` has passed.
    Expired,
    /// Key material has the wrong length/format or failed validation.
    InvalidKey(&'static str),
    /// A private file is readable by group/others, is a symlink, or is not a regular file.
    InsecurePermissions(String),
    /// Passphrase-based key derivation or key-file decryption failed.
    Kdf,
    /// Network/TLS/HTTP transport failure (never includes response bodies).
    Transport(String),
    /// I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => f.write_str("payload too large (max 65532 bytes)"),
            Self::InvalidPadding => f.write_str("invalid padding frame"),
            Self::Encoding(m) => write!(f, "encoding error: {m}"),
            Self::NonCanonical => f.write_str("input is not canonical CBOR"),
            Self::InvalidEnvelope(m) => write!(f, "invalid envelope: {m}"),
            Self::BadSignature => f.write_str("signature verification failed"),
            Self::UnknownSigner => f.write_str("signer is not a pinned admin key"),
            Self::NotRecipient => f.write_str("no recipient slot for this host"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::Expired => f.write_str("secret has expired"),
            Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
            Self::InsecurePermissions(m) => write!(f, "insecure file: {m}"),
            Self::Kdf => f.write_str("wrong or missing passphrase, or damaged key file"),
            Self::Transport(m) => write!(f, "transport error: {m}"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, Error>;
