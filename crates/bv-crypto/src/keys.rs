//! Key types: admin Ed25519 signer, host hybrid (X25519 + ML-KEM-768) key pair,
//! public recipient bundles, and deterministic identifiers.

use crate::aead::random_bytes;
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::{Error, MLKEM768_EK_LEN, Result, bytes};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SHA-256 fingerprint of an Ed25519 public key (what `created_by` carries).
#[must_use]
pub fn fingerprint(vk: &VerifyingKey) -> [u8; 32] {
    Sha256::digest(vk.as_bytes()).into()
}

/// Opaque secret id: `SHA-256("bv-id-v1" || u32le(len(name)) || name || salt)`.
///
/// The length prefix makes `(name, salt)` splitting unambiguous. The salt is a private
/// per-installation value (see `bv-admin init-admin`), so ids cannot be guessed from
/// names by someone who sees the server database.
#[must_use]
pub fn derive_secret_id(name: &str, salt: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"bv-id-v1");
    h.update(u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(name.as_bytes());
    h.update(salt);
    h.finalize().into()
}

/// Host id from a human label: `SHA-256("bv-host-id-v1" || label)`.
#[must_use]
pub fn host_id_from_label(label: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"bv-host-id-v1");
    h.update(label.as_bytes());
    h.finalize().into()
}

/// Accept either a 64-character hex host id (used as-is) or a label (hashed).
#[must_use]
pub fn parse_host_id(s: &str) -> [u8; 32] {
    bv_proto::hex32(s).unwrap_or_else(|_| host_id_from_label(s))
}

/// The admin's Ed25519 signing key. Zeroized on drop.
pub struct AdminSigner {
    key: SigningKey,
}

impl std::fmt::Debug for AdminSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminSigner")
            .field("fingerprint", &hex::encode(self.fingerprint()))
            .finish_non_exhaustive()
    }
}

impl AdminSigner {
    /// Generate a fresh key from the OS RNG.
    ///
    /// # Errors
    /// If the OS RNG fails.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *seed)?;
        Ok(Self::from_seed(&seed))
    }

    /// Build from a 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// The 32-byte seed (zeroized on drop).
    #[must_use]
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    /// Public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// SHA-256 fingerprint of the public key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(&self.verifying_key())
    }

    /// Sign `msg` (callers always include a domain-separation prefix).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }
}

/// A host's public recipient data (what an admin needs to wrap a DEK to it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    /// Opaque host id.
    #[serde(with = "bytes::fixed")]
    pub host_id: [u8; 32],
    /// X25519 public key.
    #[serde(with = "bytes::fixed")]
    pub x25519_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    #[serde(with = "bytes::vec")]
    pub mlkem768_pub: Vec<u8>,
}

impl Recipient {
    /// Validate lengths and that the ML-KEM key parses.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn validate(&self) -> Result<()> {
        self.encapsulation_key().map(|_| ())
    }

    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKey768> {
        if self.mlkem768_pub.len() != MLKEM768_EK_LEN {
            return Err(Error::InvalidKey("ML-KEM-768 public key has wrong length"));
        }
        let key = ml_kem::Key::<EncapsulationKey768>::try_from(self.mlkem768_pub.as_slice())
            .map_err(|_| Error::InvalidKey("ML-KEM-768 public key has wrong length"))?;
        EncapsulationKey768::new(&key)
            .map_err(|_| Error::InvalidKey("invalid ML-KEM-768 public key"))
    }
}

/// On-disk private bundle. Zeroized on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct HostPrivateBundle {
    format: u8,
    #[serde(with = "bytes::fixed")]
    host_id: [u8; 32],
    #[serde(with = "bytes::fixed")]
    x25519_secret: [u8; 32],
    #[serde(with = "bytes::fixed")]
    mlkem768_seed: [u8; 64],
}

const BUNDLE_FORMAT: u8 = 1;

/// A host's private keys (X25519 static secret + ML-KEM-768 decapsulation key).
pub struct HostKeyPair {
    host_id: [u8; 32],
    x25519: StaticSecret,
    mlkem: DecapsulationKey768,
}

impl std::fmt::Debug for HostKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKeyPair")
            .field("host_id", &hex::encode(self.host_id))
            .finish_non_exhaustive()
    }
}

impl HostKeyPair {
    /// Generate a fresh key pair for `host_id`.
    ///
    /// # Errors
    /// If the OS RNG fails.
    pub fn generate(host_id: [u8; 32]) -> Result<Self> {
        let mut x = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *x)?;
        let mut seed = Zeroizing::new([0u8; 64]);
        random_bytes(&mut *seed)?;
        Ok(Self::from_parts(host_id, &x, &seed))
    }

    fn from_parts(host_id: [u8; 32], x25519: &[u8; 32], mlkem_seed: &[u8; 64]) -> Self {
        Self {
            host_id,
            x25519: StaticSecret::from(*x25519),
            mlkem: DecapsulationKey768::from_seed((*mlkem_seed).into()),
        }
    }

    /// This host's id.
    #[must_use]
    pub fn host_id(&self) -> [u8; 32] {
        self.host_id
    }

    /// The matching public recipient bundle.
    #[must_use]
    pub fn recipient(&self) -> Recipient {
        Recipient {
            host_id: self.host_id,
            x25519_pub: PublicKey::from(&self.x25519).to_bytes(),
            mlkem768_pub: self.mlkem.encapsulation_key().to_bytes().to_vec(),
        }
    }

    pub(crate) fn x25519(&self) -> &StaticSecret {
        &self.x25519
    }

    pub(crate) fn mlkem(&self) -> &DecapsulationKey768 {
        &self.mlkem
    }

    /// Serialize the private bundle (zeroized on drop). Store with mode 0600/0400.
    ///
    /// # Errors
    /// [`Error::Encoding`].
    pub fn to_private_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let seed: [u8; 64] = self
            .mlkem
            .to_seed()
            .ok_or(Error::InvalidKey("ML-KEM key has no seed"))?
            .into();
        let bundle = HostPrivateBundle {
            format: BUNDLE_FORMAT,
            host_id: self.host_id,
            x25519_secret: self.x25519.to_bytes(),
            mlkem768_seed: seed,
        };
        Ok(Zeroizing::new(to_cbor(&bundle)?))
    }

    /// Parse a private bundle produced by [`HostKeyPair::to_private_bytes`].
    ///
    /// # Errors
    /// [`Error::Encoding`] / [`Error::InvalidKey`].
    pub fn from_private_bytes(data: &[u8]) -> Result<Self> {
        let b: HostPrivateBundle = from_cbor(data)?;
        if b.format != BUNDLE_FORMAT {
            return Err(Error::InvalidKey("unsupported host key bundle format"));
        }
        Ok(Self::from_parts(
            b.host_id,
            &b.x25519_secret,
            &b.mlkem768_seed,
        ))
    }
}
