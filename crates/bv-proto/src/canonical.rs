//! Canonical CBOR encode/decode.

use crate::error::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

/// Nesting limit for decoding untrusted CBOR.
const RECURSION_LIMIT: usize = 16;

/// Encode `value` as canonical CBOR (fixed struct field order, definite lengths,
/// shortest-form integers).
///
/// # Errors
/// Returns [`Error::Encoding`] if serialization fails.
pub fn to_cbor<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok(out)
}

/// Decode `bytes` and require that re-encoding the result reproduces them exactly.
///
/// The round-trip check rejects trailing bytes, indefinite lengths, non-shortest
/// integers, reordered fields, and unknown fields, so a signed object has exactly one
/// valid encoding.
///
/// # Errors
/// [`Error::Encoding`] on malformed input, [`Error::NonCanonical`] if the bytes decode
/// but are not the canonical encoding.
pub fn from_cbor<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let value: T = ciborium::de::from_reader_with_recursion_limit(bytes, RECURSION_LIMIT)
        .map_err(|e| Error::Encoding(e.to_string()))?;
    // Private key bundles pass through here too, so the comparison copy is wiped, and sized
    // up front so that it never reallocates for canonical input.
    let mut again = Zeroizing::new(Vec::with_capacity(bytes.len()));
    ciborium::into_writer(&value, &mut *again).map_err(|e| Error::Encoding(e.to_string()))?;
    if again.as_slice() != bytes {
        return Err(Error::NonCanonical);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuditEntry, Header};

    fn header() -> Header {
        Header {
            secret_id: [7; 32],
            version: 3,
            epoch: 1,
            created_at: 1_700_000_000,
            expires_at: 0,
            bucket_size: 4096,
            created_by: [9; 32],
        }
    }

    #[test]
    fn roundtrip_and_determinism() {
        let h = header();
        let a = to_cbor(&h).unwrap();
        let b = to_cbor(&h).unwrap();
        assert_eq!(a, b);
        assert_eq!(from_cbor::<Header>(&a).unwrap(), h);
    }

    #[test]
    fn byte_fields_are_byte_strings_not_int_arrays() {
        // A 32-byte array as integers would be ~33+ bytes per field; as a byte string
        // it is 2 header bytes + 32. Header has two of them plus small ints.
        assert!(to_cbor(&header()).unwrap().len() < 160);
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut a = to_cbor(&header()).unwrap();
        a.push(0);
        assert!(from_cbor::<Header>(&a).is_err());
    }

    #[test]
    fn non_shortest_integer_rejected() {
        // Encode `AuditEntry`-like value then hand-widen an integer: replace the
        // 1-byte `version` (0x03) with the 2-byte form (0x18 0x03).
        let h = header();
        let good = to_cbor(&h).unwrap();
        let key = b"version";
        let pos = good
            .windows(key.len())
            .position(|w| w == key)
            .expect("key present")
            + key.len();
        assert_eq!(good[pos], 0x03);
        let mut bad = good[..pos].to_vec();
        bad.extend_from_slice(&[0x18, 0x03]);
        bad.extend_from_slice(&good[pos + 1..]);
        // Must be rejected: either decode error or NonCanonical, never accepted.
        assert!(from_cbor::<Header>(&bad).is_err());
    }

    #[test]
    fn wrong_length_byte_string_rejected() {
        let e = AuditEntry {
            id: 1,
            prev_hash: [0; 32],
            entry_hash: [1; 32],
            timestamp: 1,
            actor: "a".into(),
            action: "b".into(),
            target_id: "c".into(),
            status: "OK".into(),
        };
        let good = to_cbor(&e).unwrap();
        // Truncate a hash by rewriting the 32-byte string header (0x58 0x20) to 31.
        let pos = good.windows(2).position(|w| w == [0x58, 0x20]).unwrap();
        let mut bad = good.clone();
        bad[pos + 1] = 0x1f;
        bad.remove(pos + 2);
        assert!(from_cbor::<AuditEntry>(&bad).is_err());
    }
}
