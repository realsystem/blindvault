//! serde helpers so byte strings are encoded as CBOR *byte strings* (major type 2)
//! instead of arrays of integers, with exact-length checking on decode.

use serde::de::{Error as DeError, Visitor};
use serde::{Deserializer, Serializer};
use std::fmt;

/// `#[serde(with = "bytes::fixed")]` for `[u8; N]`.
pub mod fixed {
    use super::{DeError, Deserializer, Serializer, Visitor, fmt};

    /// Serialize as a CBOR byte string.
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    struct V<const N: usize>;

    impl<const N: usize> Visitor<'_> for V<N> {
        type Value = [u8; N];
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a byte string of exactly {N} bytes")
        }
        fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            self.visit_bytes(&v)
        }
    }

    /// Deserialize a CBOR byte string of exactly `N` bytes.
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        d.deserialize_bytes(V::<N>)
    }
}

/// `#[serde(with = "bytes::vec")]` for `Vec<u8>`.
pub mod vec {
    use super::{Deserializer, Serializer, Visitor, fmt};
    use serde::de::Error as DeError;

    /// Serialize as a CBOR byte string.
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    struct V;

    impl Visitor<'_> for V {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a byte string")
        }
        fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            Ok(v)
        }
    }

    /// Deserialize a CBOR byte string of any length.
    ///
    /// Uses `deserialize_byte_buf`: ciborium's `deserialize_bytes` only accepts byte
    /// strings that fit its 4096-byte scratch buffer, which a 4 KiB+ ciphertext exceeds.
    /// (Indefinite-length strings decode here too, but [`crate::canonical::from_cbor`]
    /// re-encodes and rejects anything that is not the canonical definite-length form.)
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        d.deserialize_byte_buf(V)
    }
}
