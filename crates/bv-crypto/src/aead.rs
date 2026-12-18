//! Thin, in-place wrappers around XChaCha20-Poly1305 (256-bit key, 192-bit nonce).

use bv_proto::{Error, NONCE_LEN, Result, TAG_LEN};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};

/// Fill `buf` from the operating system CSPRNG.
///
/// # Errors
/// [`Error::Encoding`] if the OS RNG fails (never silently weakened).
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Encoding(format!("os rng: {e}")))
}

/// Random 24-byte nonce.
///
/// # Errors
/// See [`random_bytes`].
pub fn random_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    random_bytes(&mut n)?;
    Ok(n)
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key).into())
}

/// Encrypt `buf` in place and return the detached 16-byte tag.
///
/// # Errors
/// [`Error::DecryptionFailed`]-class failure is impossible here; only length overflow.
pub fn seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    let tag = cipher(key)
        .encrypt_inout_detached(&(*nonce).into(), aad, buf.into())
        .map_err(|_| Error::Encoding("aead encrypt".into()))?;
    Ok(tag.into())
}

/// Authenticate and decrypt `buf` in place. On failure the buffer content is
/// unspecified (callers zeroize it).
///
/// # Errors
/// [`Error::DecryptionFailed`] if authentication fails.
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    cipher(key)
        .decrypt_inout_detached(&(*nonce).into(), aad, buf.into(), &(*tag).into())
        .map_err(|_| Error::DecryptionFailed)
}
