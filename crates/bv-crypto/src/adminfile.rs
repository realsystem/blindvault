//! Admin Ed25519 key file: raw seed, or Argon2id + XChaCha20-Poly1305 encrypted at rest.

use crate::aead::{open_in_place, random_bytes, random_nonce, seal_in_place};
use crate::keys::AdminSigner;
use argon2::{Algorithm, Argon2, Params, Version};
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::{Error, NONCE_LEN, Result, TAG_LEN, bytes};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const FORMAT: u8 = 1;
const AAD: &[u8] = b"bv-admin-key-v1";

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy)]
pub struct KdfCost {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes.
    pub parallelism: u32,
}

impl Default for KdfCost {
    /// 64 MiB, 3 passes, 1 lane (above the OWASP minimum for Argon2id).
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t_cost: 3,
            parallelism: 1,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct KdfParams {
    #[serde(with = "bytes::fixed")]
    salt: [u8; 16],
    m_kib: u32,
    t_cost: u32,
    parallelism: u32,
}

#[derive(Serialize, Deserialize)]
struct AdminKeyFile {
    format: u8,
    kdf: Option<KdfParams>,
    #[serde(with = "bytes::fixed")]
    nonce: [u8; NONCE_LEN],
    #[serde(with = "bytes::vec")]
    data: Vec<u8>,
}

impl Drop for AdminKeyFile {
    /// Without a passphrase `data` is the raw signing seed.
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

fn derive_key(pass: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    // Bound attacker-controlled costs so a tampered file cannot demand absurd memory.
    if !(8..=1024 * 1024).contains(&p.m_kib)
        || !(1..=16).contains(&p.t_cost)
        || !(1..=16).contains(&p.parallelism)
    {
        return Err(Error::Kdf);
    }
    let params = Params::new(p.m_kib, p.t_cost, p.parallelism, Some(32)).map_err(|_| Error::Kdf)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, &p.salt, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}

/// Serialize `signer`. With a passphrase the seed is encrypted; without, it is stored
/// raw (the file must then be protected by mode 0600 alone).
///
/// # Errors
/// [`Error::Kdf`] / [`Error::Encoding`].
pub fn encode_admin_key(
    signer: &AdminSigner,
    passphrase: Option<&[u8]>,
    cost: KdfCost,
) -> Result<Zeroizing<Vec<u8>>> {
    let seed = signer.seed();
    let file = match passphrase {
        None => AdminKeyFile {
            format: FORMAT,
            kdf: None,
            nonce: [0; NONCE_LEN],
            data: seed.to_vec(),
        },
        Some(pass) => {
            let mut salt = [0u8; 16];
            random_bytes(&mut salt)?;
            let kdf = KdfParams {
                salt,
                m_kib: cost.m_kib,
                t_cost: cost.t_cost,
                parallelism: cost.parallelism,
            };
            let key = derive_key(pass, &kdf)?;
            let nonce = random_nonce()?;
            let mut buf = Zeroizing::new(*seed);
            let tag = seal_in_place(&key, &nonce, AAD, &mut *buf)?;
            let mut data = buf.to_vec();
            data.extend_from_slice(&tag);
            AdminKeyFile {
                format: FORMAT,
                kdf: Some(kdf),
                nonce,
                data,
            }
        }
    };
    Ok(Zeroizing::new(to_cbor(&file)?))
}

/// Whether the file needs a passphrase.
///
/// # Errors
/// [`Error::Encoding`] if the file is not a valid admin key file.
pub fn admin_key_is_encrypted(data: &[u8]) -> Result<bool> {
    Ok(from_cbor::<AdminKeyFile>(data)?.kdf.is_some())
}

/// Load an admin key file.
///
/// # Errors
/// [`Error::Kdf`] for a missing/wrong passphrase or corrupt file.
pub fn decode_admin_key(data: &[u8], passphrase: Option<&[u8]>) -> Result<AdminSigner> {
    let file: AdminKeyFile = from_cbor(data)?;
    if file.format != FORMAT {
        return Err(Error::InvalidKey("unsupported admin key file format"));
    }
    let seed: Zeroizing<[u8; 32]> = match &file.kdf {
        None => {
            let s: [u8; 32] = file
                .data
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidKey("admin key has wrong length"))?;
            Zeroizing::new(s)
        }
        Some(kdf) => {
            let pass = passphrase.ok_or(Error::Kdf)?;
            if file.data.len() != 32 + TAG_LEN {
                return Err(Error::InvalidKey("admin key has wrong length"));
            }
            let key = derive_key(pass, kdf)?;
            let mut buf = Zeroizing::new([0u8; 32]);
            buf.copy_from_slice(&file.data[..32]);
            let tag: [u8; TAG_LEN] = file.data[32..].try_into().map_err(|_| Error::Kdf)?;
            open_in_place(&key, &file.nonce, AAD, &mut *buf, &tag).map_err(|_| Error::Kdf)?;
            buf
        }
    };
    Ok(AdminSigner::from_seed(&seed))
}
