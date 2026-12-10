//! [`PackViewer`]: one pack generation, opened lock-free with pack-scoped
//! keys, read one record at a time.
//!
//! Opening reads each candidate pack's 136-byte header until one has the
//! bundle's `PackId`, then decrypts the index (record 1). A lookup reads
//! one Head record per hit; a fill checks its Head before reading its Secret.
//! Nothing else is read or decrypted, so a fill touches a few hundred bytes
//! past the index however large the vault is.
//!
//! Passkey generation and ES256 assertion signing happen strictly inside Rust
//! `Zeroizing` memory; P-256 private keys never leave this module.

use std::path::Path;

use deadbolt_core::v2::pack::{ItemHead, ItemSecret};
use deadbolt_core::{ItemId, passkeys, site, webauthn};
use deadbolt_pack::names::{GEN_PREFIX, GEN_SUFFIX, parse_numbered};
use deadbolt_pack::pack::{ItemRef, PackIndex};
use deadbolt_pack::{BlockReader, Blocks, FsBlocks, PackKeys, PackReader};
use zeroize::Zeroizing;

use crate::bundle::ViewerKeyBundle;
use crate::error::{Result, ViewerError};
use crate::item::{
    ViewerHit, ViewerPasskeyAssertion, ViewerPasskeyCreated, ViewerSecret, ViewerTotp, item_key,
    rp_key, site_key, sites_of,
};
use crate::outbox::OutboxMutation;

/// Parameters for creating a new passkey inside [`PackViewer::prepare_passkey`].
pub struct NewViewerPasskey<'a> {
    pub rp_id: &'a str,
    pub username: &'a str,
    pub display_name: Option<&'a str>,
    pub user_handle: &'a [u8],
    pub client_data_hash: &'a [u8],
    pub exclude_credentials: &'a [Vec<u8>],
    pub title: Option<String>,
    pub verified: bool,
}

/// One pack generation, open for lookups and fills.
pub struct PackViewer<R> {
    reader: PackReader<R>,
    keys: PackKeys,
    index: PackIndex,
    vault: [u8; 32],
    device_kem: [u8; 32],
    /// Unix seconds the key bundle expires. Opening refuses an expired one,
    /// and every read checks again: a handle the extension holds can't keep
    /// showing or filling after its keys should have been replaced.
    expires_unix: u64,
    /// The clock those checks read: the extension's wall clock, unless a
    /// test installs a fixed one ([`PackViewer::with_clock`]).
    clock: fn() -> u64,
}

impl PackViewer<deadbolt_pack::blocks::FsReader> {
    /// [`PackViewer::open`] on the vault directory at `dir`.
    pub fn open_dir(dir: &Path, bundle: &ViewerKeyBundle, now_unix: u64) -> Result<Self> {
        if bundle.is_expired(now_unix) {
            return Err(ViewerError::Expired {
                expires_unix: bundle.expires_unix,
            });
        }
        if !dir.is_dir() {
            return Err(ViewerError::PackNotFound);
        }
        Self::open(&FsBlocks::open(dir)?, bundle, now_unix)
    }
}

impl<R: BlockReader> PackViewer<R> {
    /// Opens the `gen-<n>.pack` the bundle names. Refuses an expired bundle
    /// before touching a file, and keys that don't open the pack's index.
    pub fn open<B: Blocks<Reader = R>>(
        blocks: &B,
        bundle: &ViewerKeyBundle,
        now_unix: u64,
    ) -> Result<Self> {
        if bundle.is_expired(now_unix) {
            return Err(ViewerError::Expired {
                expires_unix: bundle.expires_unix,
            });
        }
        let reader = find_pack(blocks, &bundle.pack_id)?;
        if reader.header().vault != bundle.vault {
            return Err(ViewerError::corrupt("the pack belongs to another vault"));
        }
        let keys = bundle.pack_keys();
        let index = reader.read_index(&keys)?;
        Ok(Self {
            reader,
            keys,
            index,
            vault: bundle.vault,
            device_kem: bundle.device_kem,
            expires_unix: bundle.expires_unix,
            clock: wall_clock,
        })
    }

    /// Reads the bundle's expiry against `now` instead of the wall clock:
    /// what tests fixing `now_unix` at open install, so an expiry can be
    /// checked without sleeping.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, now: fn() -> u64) -> Self {
        self.clock = now;
        self
    }

    /// Refuses a handle whose key bundle has expired since it was opened.
    pub(crate) fn ensure_live(&self) -> Result<()> {
        match (self.clock)() >= self.expires_unix {
            true => Err(ViewerError::Expired {
                expires_unix: self.expires_unix,
            }),
            false => Ok(()),
        }
    }

    pub fn vault(&self) -> &[u8; 32] {
        &self.vault
    }

    pub fn device_kem(&self) -> &[u8; 32] {
        &self.device_kem
    }

    pub fn generation(&self) -> u64 {
        self.reader.header().generation
    }

    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }

    /// Items in the pack.
    pub fn item_count(&self) -> usize {
        self.index.items().len()
    }

    /// All live autofillable items (logins and passkeys) in this pack, sorted
    /// case-insensitively by title then item ID. Reads Head records only.
    pub fn list(&self) -> Result<Vec<ViewerHit>> {
        self.ensure_live()?;
        let mut hits = Vec::with_capacity(self.index.items().len());
        for item in self.index.items() {
            if let Some(hit) = self.head(item)? {
                hits.push(hit);
            }
        }
        hits.sort_by_cached_key(|h| (h.title.to_lowercase(), h.title.clone(), h.item_id.clone()));
        Ok(hits)
    }

    /// The logins and passkeys on the site of `query` (a page URL, a host or
    /// a domain; https, or http on a local host), closest match first, then
    /// by title. A login saved on a site that shares this one's credentials
    /// is offered here too (`x.com` gets `twitter.com`'s, core's rule).
    pub fn lookup_site(&self, query: &str) -> Result<Vec<ViewerHit>> {
        self.ensure_live()?;
        let (page, host) = query_origin_host(query)?;
        let domain = site::registrable_domain(&host);
        let mut refs = self.refs(&site_key(&domain));
        if site::rp_id(&page, None).is_ok() {
            let mut cursor = host.as_str();
            loop {
                refs.extend(self.refs(&rp_key(cursor)));
                if cursor == domain {
                    break;
                }
                let Some((_, parent)) = cursor.split_once('.') else {
                    break;
                };
                cursor = parent;
            }
        }
        refs.sort_by_key(|item| item.item);
        refs.dedup();
        let mut hits = Vec::with_capacity(refs.len());
        for item in &refs {
            let Some(hit) = self.head(item)? else {
                continue;
            };
            // The index is a 128-bit hash: keep only what the Head confirms.
            let on_site = sites_of(&hit).contains(&domain)
                || hit
                    .passkey_rp_id
                    .as_deref()
                    .is_some_and(|rp| site::rp_id(&page, Some(rp)).is_ok());
            if !on_site {
                continue;
            }
            let rank = hit
                .urls
                .iter()
                .filter_map(|url| site::closeness(&page, url))
                .min();
            let rank = match (&hit.passkey_rp_id, rank) {
                (Some(rp), _) if *rp == host => Some(site::Closeness::Origin),
                (_, rank) => rank,
            };
            hits.push((rank.unwrap_or(site::Closeness::Site), hit));
        }
        hits.sort_by(|(a, x), (b, y)| a.cmp(b).then_with(|| x.title.cmp(&y.title)));
        Ok(hits.into_iter().map(|(_, hit)| hit).collect())
    }

    /// The passkeys for relying party `rp_id` exactly.
    pub fn lookup_rp(&self, rp_id: &str) -> Result<Vec<ViewerHit>> {
        self.ensure_live()?;
        let rp_id = rp_id.to_ascii_lowercase();
        let mut hits = Vec::new();
        for item in self.refs(&rp_key(&rp_id)) {
            let Some(hit) = self.head(&item)? else {
                continue;
            };
            if hit.passkey_rp_id.as_deref() == Some(rp_id.as_str()) {
                hits.push(hit);
            }
        }
        hits.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(hits)
    }

    /// One item's Head, by its 32-hex-digit id.
    pub fn lookup_item(&self, item_id: &str) -> Result<Option<ViewerHit>> {
        self.ensure_live()?;
        let id = ItemId::from_hex(&item_id.to_ascii_lowercase())
            .ok_or_else(|| ViewerError::invalid("an item id is 32 hex digits"))?;
        Ok(self.live_head(id)?.map(|(_, hit)| hit))
    }

    /// One item's Secret, after checking its Head is live and autofillable.
    pub fn fill_secret(&self, item_id: &str) -> Result<ViewerSecret> {
        self.ensure_live()?;
        let id = ItemId::from_hex(&item_id.to_ascii_lowercase())
            .ok_or_else(|| ViewerError::invalid("an item id is 32 hex digits"))?;
        let Some((item, _)) = self.live_head(id)? else {
            return Err(ViewerError::NotFound);
        };
        let plain = self.reader.read_secret(&self.keys, &item)?;
        let secret = ItemSecret::decode(&plain).map_err(corrupt)?;
        if *secret.id.as_bytes() == *id.as_bytes() {
            return Ok(ViewerSecret::from_record(&secret));
        }
        Err(ViewerError::NotFound)
    }

    /// Computes the current TOTP code and countdown for `item_id` at `now_unix`.
    pub fn totp_code(&self, item_id: &str, now_unix: u64) -> Result<Option<ViewerTotp>> {
        self.fill_secret(item_id)?.totp(now_unix)
    }

    /// Signs a 32-byte WebAuthn `client_data_hash` for `rp_id` using the stored
    /// P-256 key inside `Zeroizing` memory.
    pub fn sign_passkey(
        &self,
        item_id: &str,
        rp_id: &str,
        client_data_hash: &[u8],
        verified: bool,
    ) -> Result<ViewerPasskeyAssertion> {
        self.ensure_live()?;
        let hash: &[u8; 32] = client_data_hash
            .try_into()
            .map_err(|_| ViewerError::invalid("client_data_hash must be 32 bytes"))?;
        let rp = site::valid_rp_id(rp_id).map_err(ViewerError::invalid)?;
        let id = ItemId::from_hex(&item_id.to_ascii_lowercase())
            .ok_or_else(|| ViewerError::invalid("an item id is 32 hex digits"))?;
        let Some((item, hit)) = self.live_head(id)? else {
            return Err(ViewerError::NotFound);
        };
        let Some(saved_rp) = hit.passkey_rp_id.as_deref() else {
            return Err(ViewerError::invalid("item is not a passkey"));
        };
        if !saved_rp.eq_ignore_ascii_case(&rp) {
            return Err(ViewerError::invalid(
                "this passkey is not for this relying party",
            ));
        }
        let plain = self.reader.read_secret(&self.keys, &item)?;
        let record = ItemSecret::decode(&plain).map_err(corrupt)?;
        if *record.id.as_bytes() != *id.as_bytes() {
            return Err(ViewerError::NotFound);
        }
        let secret = ViewerSecret::from_record(&record);
        let passkey = secret
            .passkey
            .as_ref()
            .ok_or_else(|| ViewerError::corrupt("passkey item is missing key material"))?;
        let pk_der = Zeroizing::new(webauthn::unb64(&passkey.private_key).map_err(corrupt)?);
        let credential_id = webauthn::unb64(&passkey.credential_id).map_err(corrupt)?;
        let user_handle = if passkey.user_handle.is_empty() {
            Vec::new()
        } else {
            webauthn::unb64(&passkey.user_handle).map_err(corrupt)?
        };
        let (authenticator_data, signature) =
            webauthn::assert_hash(&rp, &pk_der, hash, verified)
                .map_err(|err| ViewerError::corrupt(err.to_string()))?;
        Ok(ViewerPasskeyAssertion {
            credential_id,
            user_handle,
            authenticator_data,
            signature,
        })
    }

    /// Generates a new P-256 passkey and `none` attestation inside `Zeroizing`
    /// memory, returning the `OutboxMutation::SavePasskey` to seal before the
    /// attestation is returned to the OS.
    pub fn prepare_passkey(
        &self,
        req: NewViewerPasskey<'_>,
    ) -> Result<(OutboxMutation, ViewerPasskeyCreated)> {
        self.ensure_live()?;
        if req.client_data_hash.len() != 32 {
            return Err(ViewerError::invalid("client_data_hash must be 32 bytes"));
        }
        let rp_id = site::valid_rp_id(req.rp_id).map_err(ViewerError::invalid)?;
        if req.user_handle.is_empty() || req.user_handle.len() > webauthn::MAX_USER_HANDLE {
            return Err(ViewerError::invalid("a user handle is 1 to 64 bytes"));
        }
        let user_name = passkeys::user_text(req.username);
        if user_name.is_empty() {
            return Err(ViewerError::invalid("username must not be empty"));
        }
        let display_name = req
            .display_name
            .map(passkeys::user_text)
            .filter(|s| !s.is_empty());
        if !req.exclude_credentials.is_empty() {
            let existing = self.lookup_rp(&rp_id)?;
            if existing.iter().any(|h| {
                h.passkey_credential_id
                    .as_ref()
                    .is_some_and(|cid| req.exclude_credentials.contains(cid))
            }) {
                return Err(ViewerError::invalid("this site already has a passkey here"));
            }
        }
        let key = webauthn::generate().map_err(|err| ViewerError::invalid(err.to_string()))?;
        let attested = webauthn::attest(&rp_id, &key.credential_id, &key.private_key, req.verified)
            .map_err(|err| ViewerError::invalid(err.to_string()))?;
        let item_id = ItemId::random().to_string();
        let mutation = OutboxMutation::SavePasskey {
            item_id: Some(item_id.clone()),
            rp_id,
            user_name,
            display_name,
            user_handle: webauthn::b64(req.user_handle),
            credential_id: webauthn::b64(&key.credential_id),
            private_key: Zeroizing::new(webauthn::b64(&key.private_key)),
            title: req
                .title
                .map(|t| passkeys::user_text(&t))
                .filter(|t| !t.is_empty()),
        };
        let created = ViewerPasskeyCreated {
            credential_id: key.credential_id,
            attestation_object: attested.attestation_object,
            item_id,
        };
        Ok((mutation, created))
    }

    /// The live Head that names the item `id`, with the index entry holding
    /// it. A deleted Head (or one that is no autofill item) is no hit:
    /// another entry filed under the same key may still be.
    fn live_head(&self, id: ItemId) -> Result<Option<(ItemRef, ViewerHit)>> {
        let hex = id.to_string();
        for item in self.refs(&item_key(id.as_bytes())) {
            let Some(hit) = self.head(&item)? else {
                continue;
            };
            if hit.item_id == hex {
                return Ok(Some((item, hit)));
            }
        }
        Ok(None)
    }

    fn refs(&self, key: &[u8]) -> Vec<ItemRef> {
        self.index.lookup_by_key(&self.keys, key)
    }

    fn read_head(&self, item: &ItemRef) -> Result<ItemHead> {
        ItemHead::decode(&self.reader.read_head(&self.keys, item)?).map_err(corrupt)
    }

    /// The Head's hit; `None` for a deleted item, which no lookup shows.
    fn head(&self, item: &ItemRef) -> Result<Option<ViewerHit>> {
        let head = self.read_head(item)?;
        // List walks every record, including checkpoint-only push records.
        // Require this Head's own item key on every path, including site hits.
        if !self.refs(&item_key(head.id.as_bytes())).contains(item) {
            return Ok(None);
        }
        Ok(ViewerHit::from_head(&head))
    }
}

fn corrupt(err: impl std::fmt::Display) -> ViewerError {
    ViewerError::corrupt(err.to_string())
}

fn has_scheme(raw: &str) -> bool {
    raw.split_once("://").is_some_and(|(scheme, _)| {
        let mut bytes = scheme.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    })
}

/// The canonical origin and host of a lookup query: a page URL Deadbolt fills
/// (https, or http on a local host, [`site::Site::from_origin`]'s rule), or a
/// bare host or domain read as https.
fn query_origin_host(query: &str) -> Result<(String, String)> {
    let raw = query.trim();
    let origin = match has_scheme(raw) {
        true => raw.to_owned(),
        false => format!("https://{raw}"),
    };
    site::Site::from_origin(&origin)
        .map_err(|_| ViewerError::invalid("not a secure page or site"))?;
    let host = site::url_host(&origin).ok_or_else(|| ViewerError::invalid("not a URL or host"))?;
    Ok((origin, host.strip_suffix('.').unwrap_or(&host).to_owned()))
}

/// Unix seconds now: the extension's clock for the key bundle's expiry.
#[expect(
    clippy::disallowed_methods,
    reason = "the extension's default clock; tests install their own"
)]
fn wall_clock() -> u64 {
    unix_secs_or_expired(std::time::SystemTime::now())
}

/// Converts a wall-clock reading to Unix seconds, failing closed (`u64::MAX`)
/// when the system clock sits before the Unix epoch so bundles expire instead
/// of staying valid indefinitely.
pub(crate) fn unix_secs_or_expired(now: std::time::SystemTime) -> u64 {
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

/// The newest `gen-<n>.pack` whose header hashes to `pack_id`. Reads 136
/// bytes per pack it looks at; normally there is one.
fn find_pack<B: Blocks>(blocks: &B, pack_id: &[u8; 32]) -> Result<PackReader<B::Reader>> {
    let mut gens: Vec<u64> = blocks
        .list_prefix(GEN_PREFIX)?
        .iter()
        .filter_map(|name| parse_numbered(name, GEN_PREFIX, GEN_SUFFIX))
        .collect();
    gens.sort_unstable_by(|a, b| b.cmp(a));
    for n in gens {
        let name = deadbolt_pack::names::gen_pack(n);
        let reader = match PackReader::open(blocks, &name) {
            Ok(reader) => reader,
            // Deleted by a compaction since the listing, or cut short: not it.
            Err(
                deadbolt_pack::Error::NotFound { .. }
                | deadbolt_pack::Error::CorruptPack { .. }
                | deadbolt_pack::Error::OutOfRange { .. },
            ) => {
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        if reader.id().0 == *pack_id {
            if reader.header().generation != n {
                return Err(ViewerError::corrupt("generation does not match the name"));
            }
            return Ok(reader);
        }
    }
    Err(ViewerError::PackNotFound)
}
