//! Mobile export: how one pack and its [`ViewerKeyBundle`] reach a phone.
//!
//! The phone makes an X25519 key of its own (its *phone key*, kept in its
//! Keychain) and shows the public half as text. The unlocked desktop seals
//! the bundle to it, so the file can travel any way (AirDrop, Files, a
//! cable) and only that phone opens it. The pack travels as is: it is
//! already sealed under `K_pack`, as the blind remote stores it.
//!
//! ```text
//! phone key = "dbphone1" || base32(pk 32 || BLAKE3(pk)[..3])        lowercase, unpadded
//! export    = "DBMX" || version 1 || suite 1 || wrap 80 || nonce 24
//!             || AEAD(k, nonce, bundle 173, aad) || pack
//! wrap      = X25519Wrap(phone pk, info = aad, aad, k)              k: fresh per export
//! aad       = "deadbolt/v2 mobile export\0" || phone pk 32 || BLAKE3(pack) 32 || export[..6]
//! ```
//!
//! The pack's hash is in the AAD, so a pack swapped under a sealed bundle
//! fails to open; the bundle must also name that pack's `PackId` and vault.
//! The phone cannot tell which desktop sealed it: anyone who knows the
//! phone key can send it a vault. That vault can only be one they hold.

use data_encoding::BASE32_NOPAD;
use deadbolt_core::v2::{
    EpochKey, KemPublic, KemSecret, SUITE_X25519_WRAP, WRAP_LEN, aead_open, aead_seal,
    unwrap_epoch_key, wrap_epoch_key,
};
use deadbolt_pack::PackHeader;

use crate::bundle::{BUNDLE_LEN, ViewerKeyBundle};
use crate::error::{Result, ViewerError};

const MAGIC: &[u8; 4] = b"DBMX";
const VERSION: u8 = 1;
const AAD_DOMAIN: &[u8] = b"deadbolt/v2 mobile export\0";
const PREFIX_LEN: usize = 6;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const PACK_OFF: usize = PREFIX_LEN + WRAP_LEN + NONCE_LEN + BUNDLE_LEN + TAG_LEN;
const KEY_PREFIX: &str = "dbphone1";
const CHECK_LEN: usize = 3;
/// The file extension the iOS app registers for exports.
pub const EXPORT_EXTENSION: &str = "dbmobile";

/// A phone's public key as text, with a checksum against typos.
pub fn phone_key_text(public: &KemPublic) -> String {
    let check = blake3::hash(public.as_bytes());
    let mut raw = public.as_bytes().to_vec();
    raw.extend_from_slice(&check.as_bytes()[..CHECK_LEN]);
    format!(
        "{KEY_PREFIX}{}",
        BASE32_NOPAD.encode(&raw).to_ascii_lowercase()
    )
}

/// Parses [`phone_key_text`], ignoring case, spaces and dashes.
pub fn parse_phone_key(text: &str) -> Result<KemPublic> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    let body = cleaned
        .strip_prefix(KEY_PREFIX)
        .ok_or_else(|| ViewerError::invalid("a phone key starts with dbphone1"))?;
    let raw = BASE32_NOPAD
        .decode(body.to_ascii_uppercase().as_bytes())
        .map_err(|_| ViewerError::invalid("a phone key is base32"))?;
    let (key, check) = raw
        .split_first_chunk::<32>()
        .filter(|(_, check)| check.len() == CHECK_LEN)
        .ok_or_else(|| ViewerError::invalid("a phone key is 56 characters after dbphone1"))?;
    if blake3::hash(key).as_bytes()[..CHECK_LEN] != *check {
        return Err(ViewerError::invalid("the phone key has a typo"));
    }
    Ok(KemPublic::from_bytes(*key))
}

/// Eight hex digits both sides show, so the person can see the desktop
/// sealed to the phone they're holding.
pub fn phone_key_fingerprint(public: &KemPublic) -> String {
    let hash = blake3::derive_key("deadbolt/v2 phone key fingerprint", public.as_bytes());
    let hex: String = hash[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}", &hex[..4], &hex[4..])
}

fn aad(phone: &KemPublic, pack: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_DOMAIN.len() + 64 + PREFIX_LEN);
    out.extend_from_slice(AAD_DOMAIN);
    out.extend_from_slice(phone.as_bytes());
    out.extend_from_slice(blake3::hash(pack).as_bytes());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, SUITE_X25519_WRAP]);
    out
}

/// The pack's header, checked against the bundle that opens it.
fn check_pack(bundle: &ViewerKeyBundle, pack: &[u8]) -> Result<PackHeader> {
    let header =
        PackHeader::decode(pack).ok_or_else(|| ViewerError::corrupt("not a checkpoint pack"))?;
    if header.id().0 != bundle.pack_id || header.vault != bundle.vault {
        return Err(ViewerError::corrupt("the keys are for another pack"));
    }
    Ok(header)
}

/// The desktop's side: seals `bundle` to `phone` and appends the `pack` it
/// opens.
pub fn seal_export(bundle: &ViewerKeyBundle, phone: &KemPublic, pack: &[u8]) -> Result<Vec<u8>> {
    check_pack(bundle, pack)?;
    let aad = aad(phone, pack);
    let key = EpochKey::generate()?;
    let wrap = wrap_epoch_key(SUITE_X25519_WRAP, phone, &aad, &aad, &key)?;
    let (nonce, sealed) = aead_seal(key.as_bytes(), &aad, &bundle.encode())?;
    let mut out = Vec::with_capacity(PACK_OFF + pack.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, SUITE_X25519_WRAP]);
    out.extend_from_slice(&wrap);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out.extend_from_slice(pack);
    Ok(out)
}

/// An export the phone opened: the bundle, and the pack bytes it opens.
pub struct OpenedExport<'a> {
    pub bundle: ViewerKeyBundle,
    pub header: PackHeader,
    pub pack: &'a [u8],
}

/// The phone's side: opens an export with its phone key's secret.
pub fn open_export<'a>(phone: &KemSecret, export: &'a [u8]) -> Result<OpenedExport<'a>> {
    if export.len() < PACK_OFF {
        return Err(ViewerError::corrupt("not a Deadbolt mobile export"));
    }
    let (prefix, rest) = export.split_at(PREFIX_LEN);
    if prefix[..4] != *MAGIC || prefix[4] != VERSION {
        return Err(ViewerError::corrupt("not a Deadbolt mobile export"));
    }
    let (wrap, rest) = rest.split_at(WRAP_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (sealed, pack) = rest.split_at(BUNDLE_LEN + TAG_LEN);
    let wrap: &[u8; WRAP_LEN] = wrap
        .try_into()
        .map_err(|_| ViewerError::corrupt("export size"))?;
    let nonce: &[u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| ViewerError::corrupt("export size"))?;
    let aad = aad(&phone.public_key(), pack);
    let key = unwrap_epoch_key(prefix[5], phone, &aad, &aad, wrap)?;
    let plain = aead_open(key.as_bytes(), nonce, &aad, sealed)?;
    let bundle = ViewerKeyBundle::decode(&plain)?;
    let header = check_pack(&bundle, pack)?;
    Ok(OpenedExport {
        bundle,
        header,
        pack,
    })
}
