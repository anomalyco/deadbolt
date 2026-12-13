//! Split-directory storage (`VaultBlocks`) and crash-safe legacy migration.
//!
//! Keeps `device/` (`local-*.sealed`, `biometric-*.slot`) and full vault logs
//! (`members.log`, `wal-*.log`, `local-*.sealed`, `LOCK`, `activity-*.log`,
//! `blob/`) in `Deadbolt.app`'s private `Application Support/deadbolt`
//! directory while exposing ONLY `gen-<n>.pack` and `outbox/` (plus the Swift
//! `vaults.json` manifest) in the shared App Group container accessible to
//! `DeadboltAutoFill.appex`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use deadbolt_pack::{Blocks, FsBlocks, names};

use super::{DEVICE_DIR, VAULTS_DIR, create_private_dir, pack_err, sync_dir_path};
use crate::types::{MobileError, Result};

const MIGRATE_TMP_SUFFIX: &str = ".migrate.tmp";

/// Whether a vault-relative `Blocks` name belongs in the shared App Group dir.
pub(crate) fn is_shared_vault_file(name: &str) -> bool {
    names::parse_numbered(name, names::GEN_PREFIX, names::GEN_SUFFIX).is_some()
        || name.starts_with(names::OUTBOX_DIR)
}

fn is_shared_top_entry(name: &str) -> bool {
    name == names::OUTBOX_DIR.trim_end_matches('/')
        || names::parse_numbered(name, names::GEN_PREFIX, names::GEN_SUFFIX).is_some()
}

fn is_log_file(name: &str) -> bool {
    name == names::MEMBERS_LOG
        || names::parse_numbered(name, names::WAL_PREFIX, names::WAL_SUFFIX).is_some()
}

fn is_vault_dir_name(name: &str) -> bool {
    name.len() == 64
        && data_encoding::HEXLOWER
            .decode(name.as_bytes())
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn is_symlink_loop(err: &io::Error) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(windows)]
    {
        // ERROR_CANT_RESOLVE_FILENAME (1921): Win32 equivalent of ELOOP / FilesystemLoop.
        err.raw_os_error() == Some(1921)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    {
        let _ = err;
        false
    }
}

fn io_err(err: io::Error) -> MobileError {
    if is_symlink_loop(&err) {
        return MobileError::Corrupt {
            message: format!("refusing symbolic link: {err}"),
        };
    }
    MobileError::Io {
        message: err.to_string(),
    }
}

fn refuse_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(MobileError::Corrupt {
            message: format!("{} is a symbolic link", path.display()),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(e)),
    }
}

/// Opens `path` read-only without following symlinks (`O_NOFOLLOW | O_NONBLOCK`),
/// verifies the opened descriptor refers to a regular file, and returns its bytes
/// alongside the open `File` handle so callers can `sync_file` the same inode.
fn read_regular_no_follow(path: &Path) -> Result<(Vec<u8>, File)> {
    let file = deadbolt_os::fs::open_read_no_follow(path).map_err(io_err)?;
    read_regular_handle(path, file)
}

/// Opens an existing destination file so verifying its bytes and syncing it
/// execute on one handle: Unix keeps `O_NOFOLLOW | O_NONBLOCK` read-only, while
/// Windows opens `read(true).write(true)` so `FlushFileBuffers` succeeds on NTFS.
fn read_existing_dst_for_sync(path: &Path) -> Result<(Vec<u8>, File)> {
    #[cfg(windows)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        let file = deadbolt_os::fs::open_no_follow(&mut opts, path).map_err(io_err)?;
        read_regular_handle(path, file)
    }
    #[cfg(not(windows))]
    {
        read_regular_no_follow(path)
    }
}

fn read_regular_handle(path: &Path, mut file: File) -> Result<(Vec<u8>, File)> {
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(MobileError::Corrupt {
            message: format!("{} is not a regular file", path.display()),
        });
    }
    let mut bytes = Vec::with_capacity(meta.len().min(64 * 1024 * 1024) as usize);
    file.read_to_end(&mut bytes).map_err(io_err)?;
    Ok((bytes, file))
}

/// Returns whether two paths refer to the same directory (resolving symlinks
/// on existing prefixes when possible).
pub(super) fn paths_equal(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Normalizes an optional `shared_dir`, collapsing to `None` when it points to
/// the same directory as `private_dir`.
pub(super) fn normalize_shared_dir(
    private_dir: &Path,
    shared_dir: Option<&Path>,
) -> Option<PathBuf> {
    let shared = shared_dir?;
    if paths_equal(private_dir, shared) {
        None
    } else {
        Some(shared.to_path_buf())
    }
}

/// Returns `true` when `shared_dir` still contains any unmigrated private state
/// (`device/` dir/entry/symlink or any `v/<vault_id>/` holding a non-shared top
/// entry). Used by `MobileStore::open_with` and `init_split` to refuse opening
/// or initializing in split mode over a half-migrated store.
pub(super) fn has_unmigrated_private_files(shared_dir: &Path) -> Result<bool> {
    refuse_symlink(shared_dir)?;
    match fs::symlink_metadata(shared_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_err(e)),
    }

    let shared_device = shared_dir.join(DEVICE_DIR);
    match fs::symlink_metadata(&shared_device) {
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(e)),
    }

    let shared_vaults = shared_dir.join(VAULTS_DIR);
    match fs::symlink_metadata(&shared_vaults) {
        Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
        Ok(meta) if meta.is_dir() => {
            for entry in fs::read_dir(&shared_vaults).map_err(io_err)? {
                let entry = entry.map_err(io_err)?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if !is_vault_dir_name(&name) {
                    continue;
                }
                let path = entry.path();
                let emeta = fs::symlink_metadata(&path).map_err(io_err)?;
                if emeta.file_type().is_symlink() {
                    return Ok(true);
                }
                if emeta.is_dir() && has_matching_entry(&path, |n| !is_shared_top_entry(n))? {
                    return Ok(true);
                }
            }
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(e)),
    }

    Ok(false)
}

/// Per-vault [`Blocks`] adapter routing `gen-<n>.pack` and `outbox/` to
/// `shared` (when split) and every private log / sealed state / `LOCK` to
/// `private`.
pub(crate) struct VaultBlocks {
    private: FsBlocks,
    shared: Option<FsBlocks>,
}

impl VaultBlocks {
    pub(super) fn open(private_path: &Path, shared_path: Option<&Path>) -> Result<Self> {
        create_private_dir(private_path)?;
        let private = FsBlocks::open(private_path).map_err(pack_err)?;
        let shared = match shared_path {
            Some(sp) if !paths_equal(private_path, sp) => {
                create_private_dir(sp)?;
                Some(FsBlocks::open(sp).map_err(pack_err)?)
            }
            _ => None,
        };
        Ok(Self { private, shared })
    }

    fn target(&self, name: &str) -> &FsBlocks {
        if is_shared_vault_file(name) {
            self.shared.as_ref().unwrap_or(&self.private)
        } else {
            &self.private
        }
    }
}

impl Blocks for VaultBlocks {
    type Reader = <FsBlocks as Blocks>::Reader;
    type Lock = <FsBlocks as Blocks>::Lock;

    fn create_new(&self, name: &str, bytes: &[u8]) -> deadbolt_pack::Result<()> {
        self.target(name).create_new(name, bytes)
    }

    fn append_sync(&self, name: &str, bytes: &[u8]) -> deadbolt_pack::Result<u64> {
        self.target(name).append_sync(name, bytes)
    }

    fn open_read(&self, name: &str) -> deadbolt_pack::Result<Self::Reader> {
        self.target(name).open_read(name)
    }

    fn list_prefix(&self, prefix: &str) -> deadbolt_pack::Result<Vec<String>> {
        let Some(shared) = &self.shared else {
            return self.private.list_prefix(prefix);
        };
        let mut names: Vec<String> = self
            .private
            .list_prefix(prefix)?
            .into_iter()
            .filter(|name| !is_shared_vault_file(name))
            .collect();
        names.extend(
            shared
                .list_prefix(prefix)?
                .into_iter()
                .filter(|name| is_shared_vault_file(name)),
        );
        names.sort();
        Ok(names)
    }

    fn delete(&self, name: &str) -> deadbolt_pack::Result<bool> {
        self.target(name).delete(name)
    }

    fn truncate_tail(&self, name: &str, len: u64) -> deadbolt_pack::Result<()> {
        self.target(name).truncate_tail(name, len)
    }

    fn try_lock_writer(&self) -> deadbolt_pack::Result<Self::Lock> {
        self.private.try_lock_writer()
    }
}

/// Crash-safe, idempotent one-time migration from a legacy single-directory
/// layout inside `shared_dir` (App Group) into split storage where `device/`
/// and private vault logs (`members.log`, `wal-*.log`, `local-*.sealed`,
/// `activity-*.log`, `blob/`) live in `private_dir` while `vaults.json`,
/// `v/<id>/gen-<n>.pack`, and `v/<id>/outbox/` remain in `shared_dir`.
///
/// All `v/<id>/` vaults are migrated **first**, and `device/` is migrated
/// **last** so `private_dir/device/` is the final initialization commit point.
/// Every file is read via `O_NOFOLLOW`, copied to a temporary file, synced with
/// `F_FULLFSYNC`, BLAKE3-verified, and atomically renamed into `private_dir`
/// (followed by parent-dir `F_FULLFSYNC`) before any old copy is deleted from
/// `shared_dir`. Returns `true` if any file or directory was migrated or
/// cleaned up.
pub fn migrate_to_split(private_dir: &Path, shared_dir: &Path) -> Result<bool> {
    if paths_equal(private_dir, shared_dir) {
        return Ok(false);
    }
    refuse_symlink(shared_dir)?;
    refuse_symlink(private_dir)?;
    if !shared_dir.is_dir() {
        return Ok(false);
    }

    let mut migrated = false;

    // 1. Migrate all vault private files FIRST so a partial failure never
    //    leaves `private_dir/device/` initialized without its vaults.
    let shared_vaults = shared_dir.join(VAULTS_DIR);
    refuse_symlink(&shared_vaults)?;
    if shared_vaults.is_dir() {
        let mut vault_names = Vec::new();
        for entry in fs::read_dir(&shared_vaults).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let path = entry.path();
            refuse_symlink(&path)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_vault_dir_name(&name) && path.is_dir() {
                vault_names.push(name);
            }
        }
        vault_names.sort();
        for name in vault_names {
            let src_vault = shared_vaults.join(&name);
            if !has_matching_entry(&src_vault, |n| !is_shared_top_entry(n))? {
                continue;
            }
            create_private_dir(private_dir)?;
            create_private_dir(&private_dir.join(VAULTS_DIR))?;
            let dst_vault = private_dir.join(VAULTS_DIR).join(&name);
            migrated |=
                migrate_dir_entries(&src_vault, &dst_vault, |n| !is_shared_top_entry(n), true)?;
        }
    }

    // 2. Migrate `device/` LAST as the final initialization commit point.
    let shared_device = shared_dir.join(DEVICE_DIR);
    refuse_symlink(&shared_device)?;
    if shared_device.is_dir() {
        create_private_dir(private_dir)?;
        let private_device = private_dir.join(DEVICE_DIR);
        migrated |= migrate_dir_entries(&shared_device, &private_device, |_| true, false)?;
        if is_dir_empty(&shared_device)? {
            fs::remove_dir(&shared_device).map_err(io_err)?;
            sync_dir_path(shared_dir)?;
            migrated = true;
        }
    }

    Ok(migrated)
}

fn has_matching_entry(dir: &Path, predicate: impl Fn(&str) -> bool) -> Result<bool> {
    for entry in fs::read_dir(dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if predicate(&name) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_dir_empty(dir: &Path) -> Result<bool> {
    Ok(fs::read_dir(dir).map_err(io_err)?.next().is_none())
}

fn clean_stale_temps(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(MIGRATE_TMP_SUFFIX) {
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .map_err(io_err)?
                .file_type()
                .is_file()
            {
                drop(fs::remove_file(&path));
            }
        }
    }
    Ok(())
}

fn migrate_dir_entries(
    src_dir: &Path,
    dst_dir: &Path,
    should_move: impl Fn(&str) -> bool,
    allow_log_extension: bool,
) -> Result<bool> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(src_dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if should_move(&name) {
            entries.push((name, entry.path()));
        }
    }
    if entries.is_empty() {
        return Ok(false);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    create_private_dir(dst_dir)?;
    clean_stale_temps(dst_dir)?;

    let mut files_to_delete: Vec<PathBuf> = Vec::new();
    let mut dirs_to_delete: Vec<PathBuf> = Vec::new();
    let mut synced_sub_dirs: Vec<PathBuf> = Vec::new();

    // Phase 1: copy, F_FULLFSYNC, BLAKE3-verify, and atomically rename every
    // file into `dst_dir` before deleting anything from `src_dir`.
    for (name, src_path) in &entries {
        let meta = fs::symlink_metadata(src_path).map_err(io_err)?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            return Err(MobileError::Corrupt {
                message: format!("{} is a symbolic link", src_path.display()),
            });
        }
        if name == names::LOCK {
            if !ftype.is_file() {
                return Err(MobileError::Corrupt {
                    message: format!("{} is not a regular lock file", src_path.display()),
                });
            }
            files_to_delete.push(src_path.clone());
        } else if name.ends_with(MIGRATE_TMP_SUFFIX) {
            if !ftype.is_file() {
                return Err(MobileError::Corrupt {
                    message: format!("unexpected temp entry {}", src_path.display()),
                });
            }
            files_to_delete.push(src_path.clone());
        } else if ftype.is_dir() {
            let dst_sub = dst_dir.join(name);
            create_private_dir(&dst_sub)?;
            clean_stale_temps(&dst_sub)?;
            let mut sub_entries = Vec::new();
            for sub in fs::read_dir(src_path).map_err(io_err)? {
                let sub = sub.map_err(io_err)?;
                sub_entries.push((sub.file_name().to_string_lossy().into_owned(), sub.path()));
            }
            sub_entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub_name, sub_src) in sub_entries {
                let sub_meta = fs::symlink_metadata(&sub_src).map_err(io_err)?;
                if sub_meta.file_type().is_symlink() || !sub_meta.file_type().is_file() {
                    return Err(MobileError::Corrupt {
                        message: format!("unexpected entry {}", sub_src.display()),
                    });
                }
                if sub_name.ends_with(MIGRATE_TMP_SUFFIX) {
                    files_to_delete.push(sub_src);
                    continue;
                }
                // Never treat files inside subdirectories (e.g. `blob/`) as append-only logs.
                copy_verify_sync_file(&sub_src, &dst_sub.join(&sub_name), &sub_name, false)?;
                files_to_delete.push(sub_src);
            }
            sync_dir_path(&dst_sub)?;
            synced_sub_dirs.push(src_path.clone());
            dirs_to_delete.push(src_path.clone());
        } else if ftype.is_file() {
            copy_verify_sync_file(src_path, &dst_dir.join(name), name, allow_log_extension)?;
            files_to_delete.push(src_path.clone());
        } else {
            return Err(MobileError::Corrupt {
                message: format!("unexpected special file {}", src_path.display()),
            });
        }
    }
    sync_dir_path(dst_dir)?;

    // Phase 2: all destination copies are durable and verified; remove old copies.
    for path in files_to_delete {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    for sub in synced_sub_dirs {
        if sub.is_dir() {
            sync_dir_path(&sub)?;
        }
    }
    for dir in dirs_to_delete {
        if dir.is_dir() && is_dir_empty(&dir)? {
            fs::remove_dir(&dir).map_err(io_err)?;
        }
    }
    sync_dir_path(src_dir)?;
    Ok(true)
}

fn copy_verify_sync_file(
    src: &Path,
    dst: &Path,
    file_name: &str,
    allow_log_extension: bool,
) -> Result<()> {
    let (src_bytes, _src_file) = read_regular_no_follow(src)?;
    let src_hash = blake3::hash(&src_bytes);

    match read_existing_dst_for_sync(dst) {
        Ok((dst_bytes, dst_file)) => {
            if blake3::hash(&dst_bytes) == src_hash {
                deadbolt_os::fs::sync_file(&dst_file).map_err(io_err)?;
                return Ok(());
            }
            if allow_log_extension
                && is_log_file(file_name)
                && dst_bytes.len() > src_bytes.len()
                && dst_bytes.starts_with(&src_bytes)
            {
                deadbolt_os::fs::sync_file(&dst_file).map_err(io_err)?;
                return Ok(());
            }
            return Err(MobileError::Conflict {
                message: format!(
                    "migration conflict on {file_name}: private and shared copies differ"
                ),
            });
        }
        Err(MobileError::Io { .. })
            if matches!(
                fs::symlink_metadata(dst),
                Err(ref e) if e.kind() == io::ErrorKind::NotFound
            ) => {}
        Err(err) => return Err(err),
    }

    let parent = dst.parent().ok_or_else(|| MobileError::Io {
        message: format!("missing parent directory for {}", dst.display()),
    })?;
    let tmp_path = parent.join(format!(".{file_name}{MIGRATE_TMP_SUFFIX}"));
    drop(fs::remove_file(&tmp_path));

    let write_res: Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut tmp = deadbolt_os::fs::open_no_follow(&mut opts, &tmp_path).map_err(io_err)?;
        tmp.write_all(&src_bytes).map_err(io_err)?;
        deadbolt_os::fs::sync_file(&tmp).map_err(io_err)?;
        drop(tmp);

        let (verified, ver_file) = read_regular_no_follow(&tmp_path)?;
        drop(ver_file);
        if blake3::hash(&verified) != src_hash {
            return Err(MobileError::Corrupt {
                message: format!("migrated file {file_name} failed hash verification"),
            });
        }
        fs::rename(&tmp_path, dst).map_err(io_err)?;
        sync_dir_path(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        drop(fs::remove_file(&tmp_path));
    }
    write_res
}
