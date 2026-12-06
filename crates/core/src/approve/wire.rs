use crate::{DeviceId, ItemId, Signature, VaultId};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! id {
    ($module:ident, $type:ident) => {
        pub(super) mod $module {
            use super::*;
            pub fn serialize<S: Serializer>(id: &$type, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&id.to_string())
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<$type, D::Error> {
                let text = String::deserialize(d)?;
                let value =
                    $type::from_hex(&text).ok_or_else(|| serde::de::Error::custom("invalid id"))?;
                if value.to_string() != text {
                    return Err(serde::de::Error::custom("noncanonical id"));
                }
                Ok(value)
            }
        }
    };
}
id!(device, DeviceId);
id!(vault, VaultId);
id!(item, ItemId);
id!(signature, Signature);

macro_rules! fixed_hex {
    ($module:ident, $len:literal) => {
        pub(super) mod $module {
            use super::*;
            pub fn serialize<S: Serializer>(bytes: &[u8; $len], s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&HEXLOWER.encode(bytes))
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; $len], D::Error> {
                let text = String::deserialize(d)?;
                crate::id::unhex::<$len>(&text)
                    .map_err(|_| serde::de::Error::custom("invalid canonical hex"))
            }
        }
    };
}
fixed_hex!(bytes16, 16);
fixed_hex!(bytes32, 32);

pub(super) mod optional_vault {
    use super::*;
    pub fn serialize<S: Serializer>(id: &Option<VaultId>, s: S) -> Result<S::Ok, S::Error> {
        id.map(|v| v.to_string()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<VaultId>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        text.map(|t| {
            let v =
                VaultId::from_hex(&t).ok_or_else(|| serde::de::Error::custom("invalid vault"))?;
            if v.to_string() != t {
                return Err(serde::de::Error::custom("noncanonical vault"));
            }
            Ok(v)
        })
        .transpose()
    }
}

pub(super) mod base64url {
    use super::*;
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&BASE64URL_NOPAD.encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        let decoded = BASE64URL_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| serde::de::Error::custom("invalid base64url"))?;
        if BASE64URL_NOPAD.encode(&decoded) != text {
            return Err(serde::de::Error::custom("noncanonical base64url"));
        }
        Ok(decoded)
    }
}
