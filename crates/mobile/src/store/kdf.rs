//! Argon2id key derivation and AEAD slot wrapping for `MobileStore`.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use deadbolt_core::v2::{NONCE_LEN, aead_open, aead_seal};
use zeroize::Zeroizing;

use crate::types::{MobileError, Result};

pub(super) const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const ALG_ARGON2ID_V13: u8 = 1;
const KDF_HEADER_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
const SLOT_PASSPHRASE: u8 = 1;
const AAD_PASSPHRASE: &[u8] = b"deadbolt/v2 passphrase slot";
const AAD_BIOMETRIC: &[u8] = b"deadbolt/v2 biometric slot";

pub(crate) type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Argon2id parameters for wrapping `DeviceRoot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// RFC 9106 second profile: 64 MiB, 3 passes, 1 lane.
    pub const DEFAULT: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Fast profile for deterministic unit and integration tests.
    pub const FAST_TEST: Self = Self {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    const MAX_M_COST_KIB: u32 = 4 * Self::DEFAULT.m_cost_kib;
    const MAX_T_COST: u32 = 8 * Self::DEFAULT.t_cost;
    const MAX_P_COST: u32 = 64;
    const MAX_WORK_KIB: u64 = 8 * Self::DEFAULT.m_cost_kib as u64 * Self::DEFAULT.t_cost as u64;

    pub(super) fn argon2_params(self) -> Result<Params> {
        if self.m_cost_kib > Self::MAX_M_COST_KIB
            || self.t_cost > Self::MAX_T_COST
            || self.p_cost > Self::MAX_P_COST
            || u64::from(self.m_cost_kib) * u64::from(self.t_cost) > Self::MAX_WORK_KIB
        {
            return Err(MobileError::InvalidInput {
                message: format!("{self:?} exceeds supported Argon2id bounds"),
            });
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN)).map_err(|e| {
            MobileError::InvalidInput {
                message: e.to_string(),
            }
        })
    }
}

#[derive(Clone)]
pub(super) struct KdfHeader {
    params: KdfParams,
    salt: [u8; SALT_LEN],
}

impl KdfHeader {
    pub(super) fn generate(params: KdfParams) -> Result<Self> {
        params.argon2_params()?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|e| MobileError::Io {
            message: format!("rng: {e}"),
        })?;
        Ok(Self { params, salt })
    }

    pub(super) fn encode(&self) -> [u8; KDF_HEADER_LEN] {
        let mut out = [0u8; KDF_HEADER_LEN];
        out[0] = ALG_ARGON2ID_V13;
        out[1..5].copy_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out[5..9].copy_from_slice(&self.params.t_cost.to_le_bytes());
        out[9..13].copy_from_slice(&self.params.p_cost.to_le_bytes());
        out[13..].copy_from_slice(&self.salt);
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; KDF_HEADER_LEN] = bytes.try_into().map_err(|_| MobileError::Corrupt {
            message: "KDF header has wrong length".into(),
        })?;
        if bytes[0] != ALG_ARGON2ID_V13 {
            return Err(MobileError::Corrupt {
                message: format!("unknown KDF algorithm {}", bytes[0]),
            });
        }
        let u32_at =
            |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        let params = KdfParams {
            m_cost_kib: u32_at(1),
            t_cost: u32_at(5),
            p_cost: u32_at(9),
        };
        params.argon2_params().map_err(|e| MobileError::Corrupt {
            message: format!("stored KDF parameters rejected: {e}"),
        })?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[13..]);
        Ok(Self { params, salt })
    }

    pub(super) fn derive(&self, passphrase: &[u8]) -> Result<SecretKey> {
        let params = self.params.argon2_params()?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| MobileError::Io {
                message: "insufficient memory for Argon2id unlock".into(),
            })?;
        memory.resize(params.block_count(), Block::new());
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into_with_memory(
                passphrase,
                &self.salt,
                key.as_mut_slice(),
                memory.as_mut_slice(),
            )
            .map_err(|e| MobileError::InvalidInput {
                message: e.to_string(),
            })?;
        Ok(key)
    }
}

pub(crate) fn random_key() -> Result<SecretKey> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut_slice()).map_err(|e| MobileError::Io {
        message: format!("rng: {e}"),
    })?;
    Ok(key)
}

pub(super) fn seal_slot(key: &[u8; KEY_LEN], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let (nonce, ct) = aead_seal(key, aad, plain).map_err(|e| MobileError::Corrupt {
        message: e.to_string(),
    })?;
    Ok([nonce.as_slice(), &ct].concat())
}

fn open_slot_bytes(key: &[u8; KEY_LEN], aad: &[u8], sealed: &[u8]) -> Option<SecretKey> {
    let (nonce, ct) = sealed.split_at_checked(NONCE_LEN)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
    let plain = aead_open(key, &nonce, aad, ct).ok()?;
    let arr: [u8; KEY_LEN] = plain.as_slice().try_into().ok()?;
    Some(Zeroizing::new(arr))
}

pub(super) fn make_passphrase_slot(
    kdf: &KdfHeader,
    passphrase: &[u8],
    root: &[u8; KEY_LEN],
) -> Result<Vec<u8>> {
    let header = kdf.encode();
    let key = kdf.derive(passphrase)?;
    let sealed = seal_slot(&key, &[AAD_PASSPHRASE, &header].concat(), root)?;
    Ok([&[SLOT_PASSPHRASE][..], &header, &sealed].concat())
}

pub(super) fn open_passphrase_slot(slots: &[u8], passphrase: &[u8]) -> Result<SecretKey> {
    let (tag, rest) = slots.split_first().ok_or_else(|| MobileError::Corrupt {
        message: "missing key slot".into(),
    })?;
    if *tag != SLOT_PASSPHRASE || rest.len() < KDF_HEADER_LEN {
        return Err(MobileError::Corrupt {
            message: "unknown key slot".into(),
        });
    }
    let (header, sealed) = rest.split_at(KDF_HEADER_LEN);
    let kdf = KdfHeader::decode(header)?;
    let key = kdf.derive(passphrase)?;
    open_slot_bytes(&key, &[AAD_PASSPHRASE, &kdf.encode()].concat(), sealed)
        .ok_or(MobileError::WrongPassphrase)
}

const BIO_MAGIC: &[u8; 8] = b"DBBIO01\0";
const BIO_HEADER_LEN: usize = 8 + 4 + 4;
const AEAD_TAG_LEN: usize = 16;
const SEALED_BIO_LEN: usize = NONCE_LEN + KEY_LEN + AEAD_TAG_LEN;
const MAX_BIO_TOKEN_LEN: usize = 64 * 1024;

/// Parses a structurally complete, committed `DBBIO01` biometric slot file.
/// Returns `None` if `file` is truncated in its header or ciphertext so the
/// store can skip a torn newest file without ever falling back across AEAD
/// authentication failures on a complete committed slot.
pub(super) fn split_committed_biometric(file: &[u8]) -> Option<(&[u8], &[u8])> {
    let (hdr, payload) = file.split_at_checked(BIO_HEADER_LEN)?;
    if &hdr[..8] != BIO_MAGIC {
        return None;
    }
    let token_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let sealed_len = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if token_len == 0 || token_len > MAX_BIO_TOKEN_LEN || sealed_len != SEALED_BIO_LEN {
        return None;
    }
    if payload.len() != token_len + SEALED_BIO_LEN {
        return None;
    }
    Some(payload.split_at(token_len))
}

pub(super) fn seal_biometric_slot(
    root: &[u8; KEY_LEN],
    token: &[u8],
) -> Result<(SecretKey, Vec<u8>)> {
    if token.is_empty() || token.len() > MAX_BIO_TOKEN_LEN {
        return Err(MobileError::InvalidInput {
            message: "biometric token length is out of bounds".into(),
        });
    }
    let key = random_key()?;
    let sealed = seal_slot(&key, &[AAD_BIOMETRIC, token].concat(), root)?;
    let file = [
        BIO_MAGIC.as_slice(),
        &(token.len() as u32).to_be_bytes(),
        &(sealed.len() as u32).to_be_bytes(),
        token,
        &sealed,
    ]
    .concat();
    Ok((key, file))
}

pub(super) fn open_biometric_slot(file: &[u8], key: &[u8; KEY_LEN]) -> Result<SecretKey> {
    let (token, sealed) = split_committed_biometric(file).ok_or_else(|| MobileError::Corrupt {
        message: "biometric slot is malformed".into(),
    })?;
    open_slot_bytes(key, &[AAD_BIOMETRIC, token].concat(), sealed)
        .ok_or(MobileError::InvalidBiometric)
}
