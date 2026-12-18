//! Fixed-bucket padding applied **before** encryption so ciphertext length reveals
//! only which of three size classes a secret falls in (4 KiB, 16 KiB, 64 KiB).
//!
//! Frame: `[4-byte little-endian plaintext_len][plaintext][zero bytes to bucket_size]`.

use bv_proto::{BUCKETS, Error, MAX_PLAINTEXT, PAD_PREFIX, Result};
use zeroize::Zeroizing;

/// Smallest bucket that fits `4 + plaintext_len`.
///
/// # Errors
/// [`Error::PayloadTooLarge`] if `plaintext_len > 65532`.
pub fn bucket_for(plaintext_len: usize) -> Result<usize> {
    if plaintext_len > MAX_PLAINTEXT {
        return Err(Error::PayloadTooLarge);
    }
    BUCKETS
        .iter()
        .map(|&b| b as usize)
        .find(|&b| PAD_PREFIX + plaintext_len <= b)
        .ok_or(Error::PayloadTooLarge)
}

/// Frame and zero-pad `plaintext` into its bucket. The result is zeroized on drop.
///
/// # Errors
/// [`Error::PayloadTooLarge`] if the plaintext exceeds 65532 bytes.
pub fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bucket = bucket_for(plaintext.len())?;
    let len = u32::try_from(plaintext.len()).map_err(|_| Error::PayloadTooLarge)?;
    let mut buf = Zeroizing::new(vec![0u8; bucket]);
    buf[..PAD_PREFIX].copy_from_slice(&len.to_le_bytes());
    buf[PAD_PREFIX..PAD_PREFIX + plaintext.len()].copy_from_slice(plaintext);
    Ok(buf)
}

/// Validate a padded frame and return the plaintext length; the plaintext itself is
/// `buf[4..4 + len]`.
///
/// Checks: `buf.len()` is exactly one of the allowed buckets; the declared length
/// fits; every trailing pad byte is `0x00` (checked without early exit).
///
/// # Errors
/// [`Error::InvalidPadding`] on any violation.
pub fn unpad_len(buf: &[u8]) -> Result<usize> {
    if !BUCKETS.iter().any(|&b| b as usize == buf.len()) {
        return Err(Error::InvalidPadding);
    }
    let prefix: [u8; PAD_PREFIX] = buf[..PAD_PREFIX]
        .try_into()
        .map_err(|_| Error::InvalidPadding)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len > buf.len() - PAD_PREFIX {
        return Err(Error::InvalidPadding);
    }
    // Accumulate instead of returning at the first nonzero byte.
    let nonzero = buf[PAD_PREFIX + len..].iter().fold(0u8, |acc, &b| acc | b);
    if nonzero != 0 {
        return Err(Error::InvalidPadding);
    }
    Ok(len)
}

/// Validate a padded frame and return the plaintext slice.
///
/// # Errors
/// [`Error::InvalidPadding`] on any violation.
pub fn unpad(buf: &[u8]) -> Result<&[u8]> {
    let len = unpad_len(buf)?;
    Ok(&buf[PAD_PREFIX..PAD_PREFIX + len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_select_expected_buckets() {
        for (n, want) in [
            (0, 4096),
            (1, 4096),
            (4092, 4096),
            (4093, 16384),
            (16380, 16384),
            (16381, 65536),
            (65532, 65536),
        ] {
            assert_eq!(bucket_for(n).unwrap(), want, "len {n}");
            let p = pad(&vec![0xAB; n]).unwrap();
            assert_eq!(p.len(), want);
            assert_eq!(unpad(&p).unwrap(), vec![0xAB; n].as_slice());
        }
    }

    #[test]
    fn oversized_rejected() {
        assert!(matches!(bucket_for(65533), Err(Error::PayloadTooLarge)));
        assert!(matches!(pad(&vec![1; 65533]), Err(Error::PayloadTooLarge)));
    }

    #[test]
    fn unpad_rejects_wrong_size_bad_len_and_dirty_pad() {
        // Not an allowed bucket size.
        assert!(unpad(&vec![0u8; 4095]).is_err());
        assert!(unpad(&[]).is_err());
        // Declared length too large.
        let mut b = vec![0u8; 4096];
        b[..4].copy_from_slice(&4093u32.to_le_bytes());
        assert!(unpad(&b).is_err());
        b[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unpad(&b).is_err());
        // Nonzero pad byte anywhere in the pad region.
        let mut p = pad(b"hello").unwrap().to_vec();
        for i in [9, 100, 4095] {
            let saved = p[i];
            p[i] = 1;
            assert!(unpad(&p).is_err(), "pad byte {i}");
            p[i] = saved;
        }
        assert_eq!(unpad(&p).unwrap(), b"hello");
    }
}
