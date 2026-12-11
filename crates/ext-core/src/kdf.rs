//! The passphrase slot that unwraps the device root: Argon2id, then an AEAD
//! seal, laid out as `deadbolt-mobile`'s so both read the same slots.

use anyhow::{Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use deadbolt_core::v2::{NONCE_LEN, aead_open, aead_seal};
use deadbolt_engine::fail;
use deadbolt_proto::daemon::ErrorCode;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const ALG_ARGON2ID_V13: u8 = 1;
const KDF_HEADER_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
const SLOT_PASSPHRASE: u8 = 1;
const AAD_PASSPHRASE: &[u8] = b"deadbolt/v2 passphrase slot";

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Argon2id parameters for wrapping the device root.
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

    /// For tests and the extension's e2e builds only.
    pub const FAST: Self = Self {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    const MAX_M_COST_KIB: u32 = 4 * Self::DEFAULT.m_cost_kib;
    const MAX_T_COST: u32 = 8 * Self::DEFAULT.t_cost;
    const MAX_P_COST: u32 = 64;

    fn argon2_params(self) -> Result<Params> {
        if self.m_cost_kib > Self::MAX_M_COST_KIB
            || self.t_cost > Self::MAX_T_COST
            || self.p_cost > Self::MAX_P_COST
        {
            bail!("{self:?} exceeds supported Argon2id bounds");
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|e| anyhow!("{e}"))
    }
}

struct KdfHeader {
    params: KdfParams,
    salt: [u8; SALT_LEN],
}

impl KdfHeader {
    fn generate(params: KdfParams) -> Result<Self> {
        params.argon2_params()?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|e| anyhow!("rng: {e}"))?;
        Ok(Self { params, salt })
    }

    fn encode(&self) -> [u8; KDF_HEADER_LEN] {
        let mut out = [0u8; KDF_HEADER_LEN];
        out[0] = ALG_ARGON2ID_V13;
        out[1..5].copy_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out[5..9].copy_from_slice(&self.params.t_cost.to_le_bytes());
        out[9..13].copy_from_slice(&self.params.p_cost.to_le_bytes());
        out[13..].copy_from_slice(&self.salt);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; KDF_HEADER_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("KDF header has wrong length"))?;
        if bytes[0] != ALG_ARGON2ID_V13 {
            bail!("unknown KDF algorithm {}", bytes[0]);
        }
        let u32_at =
            |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        let params = KdfParams {
            m_cost_kib: u32_at(1),
            t_cost: u32_at(5),
            p_cost: u32_at(9),
        };
        params.argon2_params()?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[13..]);
        Ok(Self { params, salt })
    }

    fn derive(&self, passphrase: &[u8]) -> Result<SecretKey> {
        let params = self.params.argon2_params()?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| anyhow!("not enough memory to unlock"))?;
        memory.resize(params.block_count(), Block::new());
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into_with_memory(
                passphrase,
                &self.salt,
                key.as_mut_slice(),
                memory.as_mut_slice(),
            )
            .map_err(|e| anyhow!("{e}"))?;
        Ok(key)
    }
}

pub fn random_key() -> Result<SecretKey> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut_slice()).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(key)
}

/// A new slot sealing `root` under `passphrase`.
pub fn make_passphrase_slot(
    params: KdfParams,
    passphrase: &[u8],
    root: &[u8; KEY_LEN],
) -> Result<Vec<u8>> {
    let kdf = KdfHeader::generate(params)?;
    let header = kdf.encode();
    let key = kdf.derive(passphrase)?;
    let (nonce, sealed) =
        aead_seal(&key, &[AAD_PASSPHRASE, &header].concat(), root).map_err(|e| anyhow!("{e}"))?;
    Ok([&[SLOT_PASSPHRASE][..], &header, &nonce, &sealed].concat())
}

/// The root `slots` seals under `passphrase`; `wrong_passphrase` when it
/// doesn't open.
pub fn open_passphrase_slot(slots: &[u8], passphrase: &[u8]) -> Result<SecretKey> {
    let (tag, rest) = slots
        .split_first()
        .ok_or_else(|| anyhow!("missing key slot"))?;
    if *tag != SLOT_PASSPHRASE || rest.len() < KDF_HEADER_LEN {
        bail!("unknown key slot");
    }
    let (header, sealed) = rest.split_at(KDF_HEADER_LEN);
    let kdf = KdfHeader::decode(header)?;
    let key = kdf.derive(passphrase)?;
    let wrong = || fail(ErrorCode::WrongPassphrase, "wrong passphrase");
    let (nonce, ct) = sealed.split_at_checked(NONCE_LEN).ok_or_else(wrong)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| wrong())?;
    let plain = aead_open(&key, &nonce, &[AAD_PASSPHRASE, &kdf.encode()].concat(), ct)
        .map_err(|_| wrong())?;
    let root: [u8; KEY_LEN] = plain.as_slice().try_into().map_err(|_| wrong())?;
    Ok(Zeroizing::new(root))
}
