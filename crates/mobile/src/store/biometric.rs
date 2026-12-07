//! Two-phase biometric wrapping-key slot management inside `<private>/device/`.
//!
//! - `enroll_biometric_in` writes `biometric-<n>.tmp`, atomically renames to
//!   `biometric-<n>.pending`, and `F_FULLFSYNC`s `device/`, leaving all prior
//!   committed `biometric-*.slot` files untouched.
//! - `commit_biometric_in` validates `biometric-<n>.pending`, atomically
//!   promotes it to `biometric-<n>.slot` + syncs `device/`, and only then
//!   prunes older `.slot`, `.pending`, `.tmp`, and legacy `biometric.slot`.
//! - `rollback_biometric_in` removes only `biometric-<n>.pending` / `.tmp`
//!   (never deleting an already-committed `.slot`).
//! - `unseal_biometric` checks a strictly newer `.pending` slot first and, if
//!   it authenticates (crash between Keychain save and commit), heals forward
//!   to `.slot`; otherwise it opens ONLY the newest structurally complete
//!   committed `.slot`, never falling back across AEAD tamper on a committed
//!   slot.

use std::fs;
use std::path::Path;

use deadbolt_pack::{Blocks, FsBlocks, names};

use super::kdf::{
    KEY_LEN, SecretKey, open_biometric_slot, seal_biometric_slot, split_committed_biometric,
};
use super::{pack_err, sync_dir_path};
use crate::types::{MobileError, Result};

const BIOMETRIC_PREFIX: &str = "biometric-";
const BIOMETRIC_SUFFIX: &str = ".slot";
const BIOMETRIC_PENDING_SUFFIX: &str = ".pending";
const BIOMETRIC_TMP_SUFFIX: &str = ".tmp";
const LEGACY_BIOMETRIC_FILE: &str = "biometric.slot";

fn list_biometric_with_suffix(blocks: &FsBlocks, suffix: &str) -> Result<Vec<(u64, String)>> {
    let mut items: Vec<(u64, String)> = blocks
        .list_prefix(BIOMETRIC_PREFIX)
        .map_err(pack_err)?
        .into_iter()
        .filter_map(|name| {
            let generation = names::parse_numbered(&name, BIOMETRIC_PREFIX, suffix)?;
            Some((generation, name))
        })
        .collect();
    items.sort_by_key(|(generation, _)| *generation);
    Ok(items)
}

fn read_newest_with_suffix(blocks: &FsBlocks, suffix: &str) -> Result<Option<(u64, Vec<u8>)>> {
    let items = list_biometric_with_suffix(blocks, suffix)?;
    for (generation, name) in items.into_iter().rev() {
        match blocks.read_all(&name) {
            Ok(bytes) => {
                if split_committed_biometric(&bytes).is_some() {
                    return Ok(Some((generation, bytes)));
                }
            }
            Err(e) if e.is_not_found() => continue,
            Err(e) => return Err(pack_err(e)),
        }
    }
    Ok(None)
}

pub(super) fn biometric_token_in(blocks: &FsBlocks) -> Result<Option<Vec<u8>>> {
    let entry = match read_newest_with_suffix(blocks, BIOMETRIC_SUFFIX)? {
        Some(committed) => Some(committed),
        None => read_newest_with_suffix(blocks, BIOMETRIC_PENDING_SUFFIX)?,
    };
    Ok(entry.and_then(|(_, file)| split_committed_biometric(&file).map(|(t, _)| t.to_vec())))
}

pub(super) fn clear_all_biometric_slots(blocks: &FsBlocks) -> Result<bool> {
    let names = blocks.list_prefix(BIOMETRIC_PREFIX).map_err(pack_err)?;
    let mut deleted_any = false;
    for name in names {
        deleted_any |= blocks.delete(&name).map_err(pack_err)?;
    }
    deleted_any |= blocks.delete(LEGACY_BIOMETRIC_FILE).map_err(pack_err)?;
    Ok(deleted_any)
}

pub(super) fn enroll_biometric_in(
    blocks: &FsBlocks,
    dev_dir: &Path,
    root: &SecretKey,
    token: &[u8],
    sync_dir: impl Fn(&Path) -> Result<()>,
) -> Result<(u64, SecretKey)> {
    let (key, file) = seal_biometric_slot(root, token)?;
    let max_slot = list_biometric_with_suffix(blocks, BIOMETRIC_SUFFIX)?
        .last()
        .map(|(g, _)| *g);
    let max_pending = list_biometric_with_suffix(blocks, BIOMETRIC_PENDING_SUFFIX)?
        .last()
        .map(|(g, _)| *g);
    let next_gen = max_slot
        .into_iter()
        .chain(max_pending)
        .max()
        .and_then(|g| g.checked_add(1))
        .unwrap_or(1);
    let tmp_name = format!("{BIOMETRIC_PREFIX}{next_gen}{BIOMETRIC_TMP_SUFFIX}");
    let pending_name = format!("{BIOMETRIC_PREFIX}{next_gen}{BIOMETRIC_PENDING_SUFFIX}");
    drop(blocks.delete(&tmp_name));
    drop(blocks.delete(&pending_name));
    blocks.create_new(&tmp_name, &file).map_err(pack_err)?;
    fs::rename(dev_dir.join(&tmp_name), dev_dir.join(&pending_name)).map_err(|e| {
        drop(blocks.delete(&tmp_name));
        MobileError::Io {
            message: e.to_string(),
        }
    })?;
    if let Err(err) = sync_dir(dev_dir) {
        drop(blocks.delete(&pending_name));
        return Err(err);
    }
    Ok((next_gen, key))
}

pub(super) fn commit_biometric_in(
    blocks: &FsBlocks,
    dev_dir: &Path,
    slot_id: u64,
    sync_dir: impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    let pending_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_PENDING_SUFFIX}");
    let slot_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_SUFFIX}");

    match blocks.read_all(&pending_name) {
        Ok(bytes) => {
            if split_committed_biometric(&bytes).is_none() {
                return Err(MobileError::Corrupt {
                    message: format!("biometric slot {slot_id} is incomplete"),
                });
            }
            fs::rename(dev_dir.join(&pending_name), dev_dir.join(&slot_name)).map_err(|e| {
                MobileError::Io {
                    message: e.to_string(),
                }
            })?;
            sync_dir(dev_dir)?;
        }
        Err(e) if e.is_not_found() => {
            let bytes = match blocks.read_all(&slot_name) {
                Ok(b) => b,
                Err(e2) if e2.is_not_found() => {
                    return Err(MobileError::NotFound {
                        message: format!("biometric slot {slot_id} does not exist"),
                    });
                }
                Err(e2) => return Err(pack_err(e2)),
            };
            if split_committed_biometric(&bytes).is_none() {
                return Err(MobileError::Corrupt {
                    message: format!("biometric slot {slot_id} is incomplete"),
                });
            }
        }
        Err(e) => return Err(pack_err(e)),
    }

    for (generation, name) in list_biometric_with_suffix(blocks, BIOMETRIC_SUFFIX)? {
        if generation != slot_id {
            drop(blocks.delete(&name));
        }
    }
    for (_, name) in list_biometric_with_suffix(blocks, BIOMETRIC_PENDING_SUFFIX)? {
        drop(blocks.delete(&name));
    }
    drop(blocks.delete(LEGACY_BIOMETRIC_FILE));
    if let Ok(all) = blocks.list_prefix(BIOMETRIC_PREFIX) {
        for stale_tmp in all
            .into_iter()
            .filter(|n| n.ends_with(BIOMETRIC_TMP_SUFFIX))
        {
            drop(blocks.delete(&stale_tmp));
        }
    }
    sync_dir(dev_dir)
}

pub(super) fn rollback_biometric_in(
    blocks: &FsBlocks,
    dev_dir: &Path,
    slot_id: u64,
    sync_dir: impl Fn(&Path) -> Result<()>,
) -> Result<bool> {
    let pending_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_PENDING_SUFFIX}");
    let tmp_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_TMP_SUFFIX}");
    let mut removed = blocks.delete(&pending_name).map_err(pack_err)?;
    removed |= blocks.delete(&tmp_name).map_err(pack_err)?;
    if removed {
        sync_dir(dev_dir)?;
    }
    Ok(removed)
}

pub(super) fn unseal_biometric(
    blocks: &FsBlocks,
    dev_dir: &Path,
    key: &[u8; KEY_LEN],
) -> Result<SecretKey> {
    let newest_slot = read_newest_with_suffix(blocks, BIOMETRIC_SUFFIX)?;
    let newest_pending = read_newest_with_suffix(blocks, BIOMETRIC_PENDING_SUFFIX)?;
    if let Some((p_gen, p_bytes)) = newest_pending
        && newest_slot.as_ref().is_none_or(|(s_gen, _)| p_gen > *s_gen)
        && let Ok(root) = open_biometric_slot(&p_bytes, key)
    {
        // Crash between Keychain save and commit: heal forward only.
        drop(commit_biometric_in(blocks, dev_dir, p_gen, sync_dir_path));
        return Ok(root);
    }
    let (_, file) = newest_slot.ok_or(MobileError::InvalidBiometric)?;
    open_biometric_slot(&file, key)
}
