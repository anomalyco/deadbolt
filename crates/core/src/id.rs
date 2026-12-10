use std::fmt;

use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

/// Bytes from `text`, which must be lowercase hex of exactly `N` bytes.
pub fn unhex<const N: usize>(text: &str) -> Result<[u8; N], HexError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(HexError)
}

/// Not lowercase hex of the expected length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not lowercase hex of the expected length")]
pub struct HexError;

/// Writes `bytes` as lowercase hex.
pub(crate) fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

#[expect(
    clippy::expect_used,
    reason = "OS CSPRNG failure is unrecoverable; never substitute weak randomness"
)]
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    crate::rng::fill(&mut bytes).expect("OS random number generator failed");
    bytes
}

macro_rules! bytes_type {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub(crate) [u8; $len]);

        impl $name {
            /// All-zero sentinel value.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Wraps raw bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Parses lowercase hex, exactly `$len` bytes' worth.
            pub fn from_hex(text: &str) -> Option<Self> {
                $crate::id::unhex(text).ok().map(Self)
            }

            /// The raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// True iff all bytes are zero.
            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; $len]
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                $crate::id::write_hex(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "("))?;
                $crate::id::write_hex(&self.0, f)?;
                write!(f, ")")
            }
        }
    };
}

pub(crate) use bytes_type;

bytes_type!(
    /// A device's Ed25519 signing public key (`D_sign`), or a recovery root's.
    DeviceId,
    32
);
bytes_type!(
    /// Identifies a vault; derived from its genesis `Create` op.
    VaultId,
    32
);
bytes_type!(
    /// A 32-byte digest naming a frame (its `FrameId` bytes) or a finding.
    Hash,
    32
);
bytes_type!(
    /// An Ed25519 signature.
    Signature,
    64
);
bytes_type!(
    /// Identifies an item within a vault.
    ItemId,
    16
);

impl ItemId {
    /// Permanent ID of an item created from a mobile outbox entry. Stable across drain retries.
    pub fn from_outbox(kind: &str, vault: &VaultId, entry_id: &[u8; 16]) -> ItemId {
        let mut h = blake3::Hasher::new_derive_key("deadbolt/v2 mobile outbox item id v1");
        h.update(kind.as_bytes());
        h.update(&[0]);
        h.update(vault.as_bytes());
        h.update(entry_id);
        let digest = h.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest.as_bytes()[..16]);
        ItemId::from_bytes(bytes)
    }

    /// A fresh random item id: what a new item is created under.
    pub fn random() -> Self {
        Self(random())
    }
}

/// A device's Ed25519 signing key. Zeroized on drop.
pub struct DeviceSecret(SigningKey);

impl DeviceSecret {
    /// Generates a new key from the OS random number generator.
    ///
    /// Panics if the OS random number generator fails.
    pub fn generate() -> Self {
        let bytes = Zeroizing::new(random::<32>());
        Self::from_bytes(&bytes)
    }

    /// Restores a key from its 32-byte secret.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(bytes))
    }

    /// The 32-byte secret, for encrypted storage.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The public key / device id.
    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.0.verifying_key().to_bytes())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceSecret({})", self.device_id())
    }
}
