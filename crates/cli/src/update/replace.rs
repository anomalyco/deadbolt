//! Replacing what is installed: staging a download beside its destination,
//! checking its signature, unpacking it and moving it into place.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use url::Url;

use super::APP_REQUIREMENT;
use super::install::{daemon_runs, restart_daemon, stop_daemon};
use super::protocol::{Target, VERSION};
use super::service::Service;
use crate::paths::Paths;

/// A directory beside `dest` to stage its replacement in, on the same
/// volume so it can be renamed into place.
pub(super) fn stage_beside(dest: &Path) -> Result<tempfile::TempDir> {
    let dir = dest.parent().context("no directory to update in")?;
    tempfile::Builder::new()
        .prefix(".deadbolt-update-")
        .tempdir_in(dir)
        .with_context(|| format!("can't write to {}", dir.display()))
}

/// The code-signing requirement for Deadbolt's `identifier`, from the app's
/// update requirement without `notarized` (bare executables are notarized
/// but can't be stapled, so only the app's ticket can be checked offline).
#[cfg(not(windows))]
pub(super) fn requirement(identifier: &str) -> String {
    APP_REQUIREMENT
        .trim()
        .replace(
            "identifier \"anomaly.deadbolt\"",
            &format!("identifier \"{identifier}\""),
        )
        .trim_end_matches(" and notarized")
        .to_string()
}

// The tools updates use, by absolute path so PATH can't swap them.
pub(super) const CODESIGN: &str = "/usr/bin/codesign";
const SPCTL: &str = "/usr/sbin/spctl";
const DITTO: &str = "/usr/bin/ditto";
const XATTR: &str = "/usr/bin/xattr";

/// Whether a standalone `deadbolt`'s replacement must be signed with
/// Deadbolt's Developer ID: always for a release build (one published on a
/// channel) on macOS, decided when it was built, never by what's on disk.
/// Builds from source rely on the checksum alone.
#[cfg(not(windows))]
pub(super) fn signature_required(macos: bool, built: Option<&str>) -> bool {
    macos && built.is_some()
}

/// Whether `path` satisfies `requirement` (`codesign --verify --strict`,
/// with `tool` as codesign). An error if codesign can't run: that is never
/// read as "not signed".
pub(super) fn satisfies(tool: &str, path: &Path, requirement: &str, deep: bool) -> Result<bool> {
    let mut command = Command::new(tool);
    command.args(["--verify", "--strict", "--all-architectures"]);
    if deep {
        command.arg("--deep");
    }
    let status = command
        .arg(format!("-R={requirement}"))
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("running {tool}"))?;
    Ok(status.success())
}

fn run_tool(command: &mut Command, what: &str) -> Result<()> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {what}"))?;
    if !output.status.success() {
        bail!(
            "{what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Whether root may update: only an install in a root-owned directory, with
/// root's own HOME, so a root shell never writes into a user's files.
#[cfg(not(windows))]
pub(super) fn root_may_update(euid: u32, dir_owner: Option<u32>, home_owner: Option<u32>) -> bool {
    euid != 0 || (dir_owner == Some(0) && home_owner == Some(0))
}

pub(super) fn refuse_foreign_root(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = |p: &Path| std::fs::metadata(p).ok().map(|m| m.uid());
        let home = crate::config::env("HOME").ok().map(PathBuf::from);
        let euid = rustix::process::geteuid().as_raw();
        if !root_may_update(euid, owner(dir), home.as_deref().and_then(owner)) {
            bail!(
                "refusing to update {} as root: run `deadbolt update` as the user who owns it",
                dir.display()
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Moves each `(new, dest)` into place, backing up every existing `dest` in
/// `aside` without ever taking it away first: the old file gets a second
/// name (a hard link to the same inode), then one rename puts the new file
/// there. A crash between two files of the same update therefore never finds
/// a destination missing, only some of them new. A symlink, whose name a
/// rename replaces (not its target), and a file system that can't link
/// (`EXDEV`, `ENOTSUP`, `EPERM`) fall back to moving that one entry aside.
///
/// On any failure every `dest` gets its old file back by renaming its backup
/// over the new one, or none if it had none, so the set never ends half
/// replaced; if putting one back fails too, the error says which and why, so
/// it is never a silent half swap. Once every file is in place each
/// destination's directory is synced, so a crash right after doesn't find the
/// old names back.
#[cfg(not(windows))]
pub(super) fn swap(files: &[(PathBuf, PathBuf)], aside: &Path) -> Result<()> {
    std::fs::create_dir_all(aside)?;
    let mut moved: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    // Every file the rollback could not put back, for the error.
    let restore = |moved: &[(PathBuf, Option<PathBuf>)]| -> Vec<String> {
        let mut failed = Vec::new();
        for (dest, old) in moved.iter().rev() {
            let put_back = match old {
                Some(old) => std::fs::rename(old, dest).map(|()| {
                    // A rename whose two names are one inode does nothing, so
                    // drop the spare link a failed install left behind.
                    std::fs::remove_file(old).ok();
                }),
                // A newly introduced file the failed swap never put in place
                // has nothing to put back.
                None => match std::fs::remove_file(dest) {
                    Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
                    _ => Ok(()),
                },
            };
            if let Err(error) = put_back {
                failed.push(format!("{}: {error}", dest.display()));
            }
        }
        failed
    };
    for (i, (new, dest)) in files.iter().enumerate() {
        let old = aside.join(i.to_string());
        let backup = match std::fs::symlink_metadata(dest) {
            Ok(meta) => {
                back_up(dest, &old, meta.is_symlink()).map_err(|error| {
                    failure(
                        format!("moving {} aside", dest.display()),
                        &restore(&moved),
                        error.into(),
                    )
                })?;
                Some(old)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(failure(
                    format!("reading {}", dest.display()),
                    &restore(&moved),
                    error.into(),
                ));
            }
        };
        moved.push((dest.clone(), backup));
        // The one rename that matters: before it `dest` still holds the old
        // file (under two names), after it the new one, never neither.
        if let Err(error) = std::fs::rename(new, dest) {
            return Err(failure(
                format!("replacing {}", dest.display()),
                &restore(&moved),
                error.into(),
            ));
        }
    }
    let mut dirs: Vec<&Path> = files.iter().filter_map(|(_, dest)| dest.parent()).collect();
    dirs.sort_unstable();
    dirs.dedup();
    for dir in dirs {
        sync_dir(dir)?;
    }
    Ok(())
}

/// Gives the existing `dest` a second name at `old` for [`swap`]'s rollback:
/// a hard link when it's a file (the same inode, so `dest` keeps its file
/// until one rename replaces it), a copied symlink when it's a link (whose
/// name, not target, is what a rename replaces), or a move where the file
/// system can't link at all.
#[cfg(not(windows))]
fn back_up(dest: &Path, old: &Path, symlink: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    if symlink {
        let target = std::fs::read_link(dest)?;
        return std::os::unix::fs::symlink(target, old);
    }
    #[cfg(not(unix))]
    let _ = symlink;
    if std::fs::hard_link(dest, old).is_ok() {
        return Ok(());
    }
    std::fs::rename(dest, old)
}

/// A failed swap or install whose rollback could not put every old file
/// back: they are still where they were moved aside, so the caller must keep
/// the stage directory for the user.
#[derive(Debug)]
struct RollbackFailed(String);

impl std::fmt::Display for RollbackFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `what` failed, with `rollback` naming every file that could not be put
/// back. The error is marked when it names one, so the caller knows the old
/// files are still there.
fn failure(what: String, rollback: &[String], error: anyhow::Error) -> anyhow::Error {
    match rollback {
        [] => error.context(what),
        failed => error.context(RollbackFailed(format!(
            "{what}; rolling back failed for {}",
            failed.join("; ")
        ))),
    }
}

/// Whether a failed swap or install could not put every old file back.
fn rollback_failed(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RollbackFailed>().is_some()
}

/// Keeps the stage directory a failed rollback left the old files in, and
/// says where they are, so dropping it never deletes what the user still has.
fn keep_old(error: anyhow::Error, stage: tempfile::TempDir) -> anyhow::Error {
    let kept = stage.keep();
    error.context(format!(
        "the old files could not be put back; they are still in {}",
        kept.display()
    ))
}

/// Makes a directory's entries (a rename's new name) durable.
fn sync_dir(dir: &Path) -> Result<()> {
    deadbolt_os::fs::sync_dir(dir)?;
    Ok(())
}

/// The largest file taken from a CLI tarball.
const TAR_FILE_LIMIT: u64 = 256 << 20;

/// Unpacks `deadbolt`, `deadbolt-enclave` and `deadbolt-ui` from the gzipped
/// tarball `archive` into `out`, and nothing else: no other names, links,
/// devices or paths, so nothing lands outside `out` or keeps the archive's
/// owner.
#[cfg(not(windows))]
pub(super) fn unpack_cli(archive: &Path, out: &Path) -> Result<Vec<PathBuf>> {
    use std::io::Read;
    const NAMES: [&str; 3] = ["deadbolt", "deadbolt-enclave", "deadbolt-ui"];
    let octal = |field: &[u8]| -> Result<u64> {
        let text = std::str::from_utf8(field)
            .ok()
            .map(|t| t.trim_matches(|c: char| c == '\0' || c == ' '))
            .context("a malformed tar header")?;
        if text.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(text, 8).context("a malformed tar header")
    };
    let text = |field: &[u8]| {
        let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
        String::from_utf8_lossy(&field[..end]).into_owned()
    };
    let mut tar = flate2::read::GzDecoder::new(std::fs::File::open(archive)?);
    let mut written = Vec::new();
    let mut next_name: Option<String> = None;
    let mut header = [0u8; 512];
    loop {
        tar.read_exact(&mut header).context("a truncated tarball")?;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if octal(&header[148..156])? != sum {
            bail!("a tar header with a wrong checksum");
        }
        let size = octal(&header[124..136])?;
        let kind = header[156];
        let mut name = text(&header[0..100]);
        if &header[257..262] == b"ustar" {
            let prefix = text(&header[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let name = next_name.take().unwrap_or(name);
        let padded = size.div_ceil(512) * 512;
        let mut data = (&mut tar).take(padded);
        match kind {
            // A pax header's `path`, or a GNU long name, names the next entry.
            b'x' | b'L' => {
                if size > 1 << 20 {
                    bail!("an oversized tar header");
                }
                let mut body = vec![0u8; usize::try_from(padded)?];
                data.read_exact(&mut body)?;
                body.truncate(usize::try_from(size)?);
                next_name = if kind == b'L' {
                    Some(text(&body))
                } else {
                    pax_path(&body)
                };
            }
            b'g' | b'5' => {
                std::io::copy(&mut data, &mut std::io::sink())?;
            }
            b'0' | 0 => {
                let name = name.strip_prefix("./").unwrap_or(&name);
                if !NAMES.contains(&name) {
                    // AppleDouble and the like: never written.
                    std::io::copy(&mut data, &mut std::io::sink())?;
                    continue;
                }
                if size > TAR_FILE_LIMIT {
                    bail!("{name} in the release is too large");
                }
                let path = out.join(name);
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .with_context(|| format!("the release has {name} twice"))?;
                std::io::copy(&mut (&mut data).take(size), &mut file)?;
                std::io::copy(&mut data, &mut std::io::sink())?;
                // Durable before the rename: the swap's fsync covers the
                // name, not bytes the kernel still holds in cache.
                deadbolt_os::fs::sync_file(&file)?;
                written.push(path);
            }
            other => bail!(
                "the release's tarball holds a link or special file ({:?}, type {})",
                name,
                char::from(other)
            ),
        }
    }
    Ok(written)
}

/// The `path` record of a pax extended header.
#[cfg(not(windows))]
pub(super) fn pax_path(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let mut rest = text;
    while let Some((len, _)) = rest.split_once(' ') {
        let len: usize = len.parse().ok()?;
        let record = rest.get(..len)?;
        rest = &rest[len..];
        let (_, kv) = record.split_once(' ')?;
        if let Some(path) = kv.strip_suffix('\n')?.strip_prefix("path=") {
            return Some(path.to_string());
        }
    }
    None
}

/// Verifies the Developer ID signature of every binary unpacked from a macOS
/// CLI tarball (`deadbolt`, optional `deadbolt-enclave`, and any bundled
/// `deadbolt-ui`) before any file is moved into place.
#[cfg(not(windows))]
pub(super) fn verify_cli_signatures(
    tool: &str,
    new: &Path,
    enclave: Option<&Path>,
    ui: Option<&Path>,
) -> Result<()> {
    if !satisfies(tool, new, &requirement("anomaly.deadbolt.cli"), false)? {
        bail!("the new deadbolt is not signed by Deadbolt's Developer ID; nothing was changed");
    }
    if let Some(enclave) = enclave
        && !satisfies(
            tool,
            enclave,
            &requirement("anomaly.deadbolt.enclave"),
            false,
        )?
    {
        bail!(
            "the new deadbolt-enclave is not signed by Deadbolt's Developer ID; nothing was changed"
        );
    }
    if let Some(ui) = ui
        && !satisfies(tool, ui, &requirement("anomaly.deadbolt"), false)?
    {
        bail!("the new deadbolt-ui is not signed by Deadbolt's Developer ID; nothing was changed");
    }
    Ok(())
}

/// Replaces the standalone `exe` (and the `deadbolt-enclave` and
/// `deadbolt-ui` beside it) with the release's tarball.
/// Unpacks `deadbolt.exe` and optional `deadbolt-ui.exe` from a Windows release
/// `.zip` archive into `out`, rejecting symlinks, path traversal, duplicates,
/// and oversized entries.
#[cfg_attr(
    all(not(windows), not(test)),
    expect(dead_code, reason = "Windows zip release unpacker")
)]
pub(super) fn unpack_cli_zip(archive: &Path, out: &Path) -> Result<Vec<PathBuf>> {
    use std::io::Read;
    const NAMES: [&str; 3] = ["deadbolt.exe", "deadbolt-hello.exe", "deadbolt-ui.exe"];
    let mut zip = zip::ZipArchive::new(std::fs::File::open(archive)?)?;
    let mut written = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() {
            bail!("the release zip holds a symlink ({:?})", entry.name());
        }
        let enclosed = entry
            .enclosed_name()
            .with_context(|| format!("the release zip has an unsafe path {:?}", entry.name()))?;
        let flat = enclosed
            .to_str()
            .map(|s| s.trim_start_matches("./").trim_start_matches(".\\"));
        let Some(name) = flat.filter(|n| NAMES.contains(n)) else {
            continue;
        };
        if entry.size() > TAR_FILE_LIMIT {
            bail!("{name} in the release is too large");
        }
        let path = out.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("the release has {name} twice"))?;
        let mut limited = (&mut entry).take(TAR_FILE_LIMIT.saturating_add(1));
        let copied = std::io::copy(&mut limited, &mut file)?;
        if copied > TAR_FILE_LIMIT {
            bail!("{name} in the release is too large");
        }
        deadbolt_os::fs::sync_file(&file)?;
        written.push(path);
    }
    Ok(written)
}

/// Replaces running Windows executables (`deadbolt.exe`, optional
/// `deadbolt-ui.exe`) by renaming each existing binary aside to
/// `.<name>.old` before moving the new binary into place, rolling back on any
/// error.
#[cfg(windows)]
fn swap_windows_binaries(files: &[(PathBuf, PathBuf)]) -> Result<()> {
    let mut moved: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let restore = |moved: &[(PathBuf, Option<PathBuf>)]| -> Vec<String> {
        let mut failed = Vec::new();
        for (dest, old) in moved.iter().rev() {
            let put_back = match old {
                Some(old) => deadbolt_os::fs::replace_file_atomic(old, dest),
                None => match std::fs::remove_file(dest) {
                    Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                },
            };
            if let Err(error) = put_back {
                failed.push(format!("{}: {error}", dest.display()));
            }
        }
        failed
    };

    for (new, dest) in files {
        let file_name = dest
            .file_name()
            .context("destination has no file name")?
            .to_string_lossy();
        let old = dest.with_file_name(format!(".{file_name}.old"));
        // Clear any leftover `.old` from a prior update (best effort).
        let _removed = deadbolt_os::fs::delete_posix(&old);
        let backup = match std::fs::symlink_metadata(dest) {
            Ok(_) => {
                if let Err(error) = deadbolt_os::fs::replace_file_atomic(dest, &old) {
                    return Err(failure(
                        format!("moving {} aside to {}", dest.display(), old.display()),
                        &restore(&moved),
                        error.into(),
                    ));
                }
                Some(old)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(failure(
                    format!("reading {}", dest.display()),
                    &restore(&moved),
                    error.into(),
                ));
            }
        };
        moved.push((dest.clone(), backup));
        if let Err(error) = deadbolt_os::fs::replace_file_atomic(new, dest) {
            return Err(failure(
                format!("replacing {}", dest.display()),
                &restore(&moved),
                error.into(),
            ));
        }
    }
    for (_, old) in &moved {
        if let Some(old) = old {
            // Best-effort cleanup of renamed-aside `.old` binary; if it's our
            // own running exe image it will remain aside until the next run.
            let _removed = deadbolt_os::fs::delete_posix(old);
        }
    }
    Ok(())
}

#[expect(clippy::too_many_arguments, reason = "one call site, all distinct")]
pub(super) async fn update_cli(
    paths: &Paths,
    service: &Service,
    manifest: &Url,
    target: &Target,
    exe: &Path,
    dir: &Path,
    built: Option<&str>,
    macos: bool,
    quiet: bool,
) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = (built, macos);
        let stage = stage_beside(exe)?;
        let archive = stage.path().join("deadbolt.zip");
        service.download(manifest, target, &archive).await?;
        let unpacked = stage.path().join("unpacked");
        std::fs::create_dir(&unpacked)?;
        unpack_cli_zip(&archive, &unpacked)?;
        let new = unpacked.join("deadbolt.exe");
        if !new.is_file() {
            bail!("the release has no deadbolt.exe");
        }
        let hello = unpacked.join("deadbolt-hello.exe");
        let hello = hello.is_file().then_some(hello);
        let installed_hello = dir.join("deadbolt-hello.exe");
        // The new deadbolt.exe pins its own deadbolt-hello.exe: never leave an old one beside it.
        if hello.is_none() && std::fs::symlink_metadata(&installed_hello).is_ok() {
            bail!(
                "the release has no deadbolt-hello.exe to replace {}; nothing was changed",
                installed_hello.display()
            );
        }
        let ui = unpacked.join("deadbolt-ui.exe");
        let ui = ui.is_file().then_some(ui);
        let pins = deadbolt_client::peer::win_signer_pins();
        if !pins.is_empty() {
            deadbolt_os::code::verify_authenticode_pinned(&new, &pins).context(
                "the new deadbolt.exe failed Authenticode verification; nothing was changed",
            )?;
            if let Some(hello) = &hello {
                deadbolt_os::code::verify_authenticode_pinned(hello, &pins).context(
                    "the new deadbolt-hello.exe failed Authenticode verification; nothing was changed",
                )?;
            }
            if let Some(ui) = &ui {
                deadbolt_os::code::verify_authenticode_pinned(ui, &pins).context(
                    "the new deadbolt-ui.exe failed Authenticode verification; nothing was changed",
                )?;
            }
        }
        let ours = daemon_runs(paths, |p| deadbolt_client::peer::windows::same_path(p, exe)).await;
        // Stop the daemon BEFORE swapping on Windows so the daemon releases its
        // executable image cleanly before rename-aside replacement.
        let stopped = if ours {
            stop_daemon(paths).await
        } else {
            false
        };
        let mut files = Vec::new();
        // Swap deadbolt-hello.exe BEFORE deadbolt.exe so the new daemon always sees its pinned helper.
        if let Some(hello) = &hello {
            files.push((hello.clone(), installed_hello));
        }
        if let Some(ui) = &ui {
            files.push((ui.clone(), dir.join("deadbolt-ui.exe")));
        }
        files.push((new, exe.to_path_buf()));
        if let Err(error) = swap_windows_binaries(&files) {
            return Err(if rollback_failed(&error) {
                keep_old(error, stage)
            } else {
                error
            });
        }
        if !quiet {
            println!("Updated {}", exe.display());
        }
        if stopped {
            restart_daemon(paths, exe.to_path_buf(), quiet).await;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let stage = stage_beside(exe)?;
        let archive = stage.path().join("deadbolt.tar.gz");
        service.download(manifest, target, &archive).await?;
        let unpacked = stage.path().join("unpacked");
        std::fs::create_dir(&unpacked)?;
        unpack_cli(&archive, &unpacked)?;
        let new = unpacked.join("deadbolt");
        if !new.is_file() {
            bail!("the release has no deadbolt");
        }
        let enclave = unpacked.join("deadbolt-enclave");
        let enclave = enclave.is_file().then_some(enclave);
        let installed_enclave = dir.join("deadbolt-enclave");
        // The new deadbolt pins its own helper: never leave the old one beside it.
        if macos && enclave.is_none() && std::fs::symlink_metadata(&installed_enclave).is_ok() {
            bail!(
                "the release has no deadbolt-enclave to replace {}; nothing was changed",
                installed_enclave.display()
            );
        }
        // The app beside it, when the release has one (glibc Linux).
        let ui = unpacked.join("deadbolt-ui");
        let ui = ui.is_file().then_some(ui);
        if signature_required(macos, built) {
            verify_cli_signatures(CODESIGN, &new, enclave.as_deref(), ui.as_deref())?;
        }
        let ours = daemon_runs(paths, |p| p == exe).await;
        let mut files = Vec::new();
        #[cfg(unix)]
        for file in std::iter::once(&new).chain(&enclave).chain(&ui) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))?;
        }
        // The helper first: the new deadbolt pins it, the old one checks before use.
        if let Some(enclave) = &enclave {
            files.push((enclave.clone(), installed_enclave));
        }
        if let Some(ui) = &ui {
            files.push((ui.clone(), dir.join("deadbolt-ui")));
        }
        files.push((new, exe.to_path_buf()));
        if let Err(error) = swap(&files, &stage.path().join("old")) {
            // A rollback that couldn't put everything back leaves the old files
            // in the stage directory: keep it, and say where they are.
            return Err(if rollback_failed(&error) {
                keep_old(error, stage)
            } else {
                error
            });
        }
        if !quiet {
            println!("Updated {}", exe.display());
        }
        if ours && stop_daemon(paths).await {
            restart_daemon(paths, exe.to_path_buf(), quiet).await;
        }
        Ok(())
    }
}

/// Whether `target`, a symlink in `parent` (both relative to an archive's
/// root), stays inside `root`, its first component, by path alone.
pub(super) fn link_inside(parent: &Path, target: &Path) -> bool {
    use std::path::Component;
    let mut depth: Vec<_> = parent.components().collect();
    let Some(root) = depth.first().copied() else {
        return false;
    };
    for part in target.components() {
        match part {
            Component::Normal(_) => depth.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                depth.pop();
                if depth.first() != Some(&root) {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// The most an app zip may unpack to.
const APP_ZIP_LIMIT: u64 = 2 << 30;

/// Checks the app zip before `ditto` unpacks it: only `Deadbolt.app/…` and
/// `__MACOSX/…` (ditto's sequestered resource forks), every symlink inside
/// the bundle, and nothing written through one.
pub(super) fn check_app_zip(archive: &Path) -> Result<()> {
    use std::io::Read;
    let mut zip = zip::ZipArchive::new(std::fs::File::open(archive)?)?;
    let mut links: Vec<PathBuf> = Vec::new();
    let mut names: Vec<PathBuf> = Vec::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let name = entry
            .enclosed_name()
            .with_context(|| format!("the app zip has an unsafe path {:?}", entry.name()))?;
        let first = name.components().next().map(|c| c.as_os_str().to_owned());
        let sequestered = first.as_deref() == Some("__MACOSX".as_ref());
        if first.as_deref() != Some("Deadbolt.app".as_ref()) && !sequestered {
            bail!("the app zip holds {} outside Deadbolt.app", name.display());
        }
        total = total.saturating_add(entry.size());
        if total > APP_ZIP_LIMIT {
            bail!("the app zip is too large");
        }
        if entry.is_symlink() {
            let mut target = String::new();
            (&mut entry).take(4096).read_to_string(&mut target)?;
            let parent = name.parent().unwrap_or(Path::new(""));
            if sequestered || !link_inside(parent, Path::new(&target)) {
                bail!("the app zip links {} outside the bundle", name.display());
            }
            links.push(name.clone());
        }
        names.push(name);
    }
    if let Some(name) = names.iter().find(|name| {
        links
            .iter()
            .any(|link| name.starts_with(link) && *name != link)
    }) {
        bail!("the app zip writes {} through a symlink", name.display());
    }
    Ok(())
}

/// After unpacking: every symlink in `bundle` stays inside it.
fn check_bundle_links(bundle: &Path) -> Result<()> {
    let base = bundle.parent().context("no directory")?;
    let mut dirs = vec![bundle.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if meta.is_symlink() {
                let target = std::fs::read_link(&path)?;
                let parent = path.parent().and_then(|p| p.strip_prefix(base).ok());
                if !parent.is_some_and(|p| link_inside(p, &target)) {
                    bail!("{} links outside the bundle", path.display());
                }
            } else if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    Ok(())
}

/// The previous Deadbolt.app kept in its private staging directory until the
/// update is committed (moved to the Trash) or rolled back.
pub(super) struct AppBackup {
    stage: tempfile::TempDir,
    old: PathBuf,
    bundle: PathBuf,
}

impl AppBackup {
    /// Moves the previous bundle to the Trash, retaining the direct-app
    /// behavior; if it can't be moved there, drops it with the stage.
    pub(super) fn finish(self, quiet: bool) {
        if let Some(trash) = crate::config::env("HOME")
            .ok()
            .filter(|home| !home.is_empty())
            .map(|home| PathBuf::from(home).join(".Trash"))
        {
            self.finish_in(&trash, quiet);
        } else {
            std::fs::remove_dir_all(&self.old).ok();
        }
    }

    fn finish_in(self, trash: &Path, quiet: bool) {
        if let Some(path) = trash_in(trash, &self.old, &format!("Deadbolt-{VERSION}")) {
            if !quiet {
                println!("The old app is in the Trash: {}", path.display());
            }
        } else {
            std::fs::remove_dir_all(&self.old).ok();
        }
    }

    /// Restores the staged previous bundle over `bundle` after a later step
    /// of a mixed update failed. The old app never comes from the Trash, and
    /// is kept in the private staging directory if the swap fails.
    pub(super) async fn restore(self, paths: &Paths, quiet: bool) -> Result<()> {
        let AppBackup { stage, old, bundle } = self;
        let aside = stage.path().join("new.app");
        let helper = bundle.join("Contents/Helpers/deadbolt");
        let swapped = super::app::around(&bundle, async {
            let stopped = stop_daemon(paths).await;
            let swapped = swap_app(&old, &bundle, &aside);
            if stopped && bundle.exists() {
                restart_daemon(paths, helper, quiet).await;
            }
            swapped
        })
        .await;
        if let Err(error) = swapped {
            return Err(keep_old(error, stage));
        }
        if !quiet {
            println!("Restored {} to the previous version", bundle.display());
        }
        Ok(())
    }

    #[cfg(test)]
    fn restore_files(self) -> Result<()> {
        let AppBackup { stage, old, bundle } = self;
        let aside = stage.path().join("new.app");
        if let Err(error) = swap_app(&old, &bundle, &aside) {
            return Err(keep_old(error, stage));
        }
        Ok(())
    }
}

/// Replaces `bundle` with the release's Deadbolt.app, leaving the previous
/// bundle in the private stage for the caller to finish or restore.
pub(super) async fn update_app(
    paths: &Paths,
    service: &Service,
    manifest: &Url,
    target: &Target,
    bundle: &Path,
    version: &str,
    quiet: bool,
) -> Result<AppBackup> {
    let stage = stage_beside(bundle)?;
    let archive = stage.path().join("Deadbolt.zip");
    service.download(manifest, target, &archive).await?;
    check_app_zip(&archive)?;
    let unpacked = stage.path().join("unpacked");
    run_tool(
        Command::new(DITTO)
            .args(["-x", "-k"])
            .arg(&archive)
            .arg(&unpacked),
        "ditto",
    )?;
    let new = unpacked.join("Deadbolt.app");
    if !new.join("Contents/Helpers/deadbolt").is_file() {
        bail!("the release has no Deadbolt.app");
    }
    check_bundle_links(&new)?;
    let quarantined = Command::new(XATTR)
        .args(["-p", "com.apple.quarantine"])
        .arg(&new)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("running {XATTR}"))?
        .success();
    if !satisfies(CODESIGN, &new, APP_REQUIREMENT.trim(), true)? {
        bail!("the new Deadbolt.app is not signed and notarized as Deadbolt; nothing was changed");
    }
    run_tool(
        Command::new(SPCTL)
            .args(["--assess", "--type", "execute"])
            .arg(&new),
        "Gatekeeper's check of the new Deadbolt.app",
    )?;
    if quarantined {
        run_tool(
            Command::new(XATTR)
                .args(["-dr", "com.apple.quarantine"])
                .arg(&new),
            "xattr",
        )?;
    }

    // Verified. The app quits first and is gone before anything moves (a
    // window still closing would start the old daemon again, or take the
    // reopen meant for the new app), then its daemon stops, then the swap.
    // The app comes back last, as it ran, whether the swap worked or not.
    let old = stage.path().join("old.app");
    let swapped = super::app::around(bundle, async {
        let stopped = stop_daemon(paths).await;
        let swapped = swap_app(&new, bundle, &old);
        // Restart only if the old daemon stopped, as for a CLI update, and
        // only when there is an app to run: a failed swap may have taken the
        // bundle away, and a daemon is never started from a missing helper.
        if stopped && bundle.exists() {
            restart_daemon(paths, bundle.join("Contents/Helpers/deadbolt"), quiet).await;
        }
        swapped
    })
    .await;
    if let Err(error) = swapped {
        // A rollback that couldn't put the old app back leaves it in the stage
        // directory: keep it, and say where it is.
        return Err(if rollback_failed(&error) {
            keep_old(error, stage)
        } else {
            error
        });
    }
    if !quiet {
        println!("Updated {} to {version}", bundle.display());
    }
    Ok(AppBackup {
        stage,
        old,
        bundle: bundle.to_path_buf(),
    })
}

/// Puts the verified `new` bundle at `bundle`, leaving the old one at
/// `old`. On macOS the two names are exchanged in one `renamex_np` call, so
/// `Deadbolt.app` is never absent for even an instant; where the file system
/// has no exchange (or not one that answers) the old bundle moves aside and
/// the new one takes its name, put back if that fails, so it is never a
/// silent half swap. Either way the bundle's directory is synced once the new
/// name is in place.
fn swap_app(new: &Path, bundle: &Path, old: &Path) -> Result<()> {
    match deadbolt_os::fs::rename_swap(new, bundle) {
        Ok(()) => {
            // The two names traded places in one call, so `new` holds the
            // old bundle now. Moving it out of the unpacked directory is a
            // plain rename inside the stage: if that fails, the old app goes
            // with the stage, which is what trashing it does anyway.
            std::fs::rename(new, old).ok();
        }
        // Only a file system with no exchange to offer gets the move-aside
        // fallback. Any other failure left both names as they were: moving
        // the bundle away now would be a second, unrelated change.
        Err(err) if deadbolt_os::fs::is_unsupported_swap(&err) => {
            std::fs::rename(bundle, old)
                .with_context(|| format!("moving {} aside", bundle.display()))
                .and_then(|()| {
                    std::fs::rename(new, bundle).map_err(|error| {
                        match std::fs::rename(old, bundle) {
                            Ok(()) => anyhow::Error::new(error)
                                .context(format!("installing {}", bundle.display())),
                            // Never a silent half swap: say the old app is still aside.
                            Err(back) => {
                                anyhow::Error::new(error).context(RollbackFailed(format!(
                                    "installing {}, and putting the old app back failed: {back}",
                                    bundle.display()
                                )))
                            }
                        }
                    })
                })?;
        }
        // The exchange itself failed, with both names as they were: say so
        // and leave the bundle where it is.
        Err(err) => return Err(err).with_context(|| format!("installing {}", bundle.display())),
    }
    if let Some(parent) = bundle.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

/// Moves `path` to `<trash>/<name>.app` (or `<name> 2.app`, …), if it can.
fn trash_in(trash: &Path, path: &Path, name: &str) -> Option<PathBuf> {
    let dest = (1..100)
        .map(|n| match n {
            1 => trash.join(format!("{name}.app")),
            n => trash.join(format!("{name} {n}.app")),
        })
        .find(|p| !p.exists())?;
    std::fs::rename(path, &dest).ok().map(|()| dest)
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use super::*;

    fn write(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
    }

    fn body(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    fn files(dir: &Path, names: &[&str]) -> Vec<(PathBuf, PathBuf)> {
        names
            .iter()
            .map(|name| (dir.join(format!("new-{name}")), dir.join(name)))
            .collect()
    }

    /// Every destination holds its new file, and the old one is kept under
    /// `aside` as a hard link to the same inode: it was never moved out from
    /// under the destination before the new file replaced it.
    #[test]
    fn a_swap_links_each_old_file_before_replacing_it() {
        let dir = tempfile::tempdir().unwrap();
        let files = files(dir.path(), &["deadbolt", "deadbolt-enclave"]);
        for (new, dest) in &files {
            write(new, &format!("new {}", dest.display()));
            write(dest, "old");
        }
        let old_inode = fs::metadata(&files[0].1).unwrap().ino();
        let aside = dir.path().join("aside");
        swap(&files, &aside).unwrap();
        for (new, dest) in &files {
            assert_eq!(body(dest), format!("new {}", dest.display()));
            assert!(!new.exists(), "the new file moved, not copied");
        }
        assert_eq!(
            fs::metadata(aside.join("0")).unwrap().ino(),
            old_inode,
            "the old file was linked, so the destination never lost it"
        );
    }

    /// The second file's rename fails after the first landed: both get their
    /// old bytes back, and nothing is left in `aside`.
    #[test]
    fn a_failed_swap_puts_every_old_file_back() {
        let dir = tempfile::tempdir().unwrap();
        let (dest1, dest2) = (dir.path().join("one"), dir.path().join("two"));
        let new1 = dir.path().join("new-one");
        write(&new1, "new one");
        write(&dest1, "old one");
        write(&dest2, "old two");
        let aside = dir.path().join("aside");
        let error = swap(
            &[
                (new1, dest1.clone()),
                (dir.path().join("missing"), dest2.clone()),
            ],
            &aside,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("replacing"), "{error:#}");
        assert_eq!(body(&dest1), "old one");
        assert_eq!(body(&dest2), "old two");
        assert_eq!(fs::read_dir(&aside).unwrap().count(), 0);
    }

    /// A destination this update introduced has nothing to put back: after a
    /// failure it is gone again, not left as a half install.
    #[test]
    fn a_failed_swap_removes_a_file_it_introduced() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("one");
        let introduced = dir.path().join("introduced");
        write(&dir.path().join("new-one"), "new one");
        write(&dest, "old one");
        let aside = dir.path().join("aside");
        swap(
            &[
                (dir.path().join("new-one"), dest.clone()),
                (dir.path().join("new-introduced"), introduced.clone()),
            ],
            &aside,
        )
        .unwrap_err();
        assert_eq!(body(&dest), "old one");
        assert!(!introduced.exists());
    }

    /// A symlink is backed up as a link: a rename replaces its name, not what
    /// it points at, and the rollback must restore the link itself.
    #[test]
    fn a_failed_swap_puts_a_symlink_destination_back_as_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        write(&target, "target");
        let link = dir.path().join("one");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write(&dir.path().join("new-one"), "new one");
        let aside = dir.path().join("aside");
        swap(
            &[
                (dir.path().join("new-one"), link.clone()),
                (dir.path().join("missing"), dir.path().join("two")),
            ],
            &aside,
        )
        .unwrap_err();
        assert_eq!(fs::read_link(&link).unwrap(), target);
        assert_eq!(body(&target), "target");
    }

    /// The app's two bundles trade names: the installed one is never absent,
    /// and the old one is left for the Trash.
    #[test]
    fn an_app_swap_exchanges_the_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("stage/unpacked/Deadbolt.app");
        let bundle = dir.path().join("Applications/Deadbolt.app");
        let old = dir.path().join("stage/old.app");
        for (path, marker) in [(&new, "new"), (&bundle, "old")] {
            fs::create_dir_all(path).unwrap();
            write(&path.join("marker"), marker);
        }
        swap_app(&new, &bundle, &old).unwrap();
        assert_eq!(body(&bundle.join("marker")), "new");
        assert_eq!(body(&old.join("marker")), "old");
        assert!(!new.exists());
    }

    /// A swap that can't install leaves the app that is there untouched.
    #[test]
    fn an_app_swap_that_fails_keeps_the_installed_app() {
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("stage/unpacked/Deadbolt.app");
        let bundle = dir.path().join("Applications/Deadbolt.app");
        let old = dir.path().join("stage/old.app");
        fs::create_dir_all(&new).unwrap();
        write(&new.join("marker"), "new");
        fs::create_dir_all(&bundle).unwrap();
        write(&bundle.join("marker"), "old");
        let missing = dir.path().join("stage/unpacked/Missing.app");
        swap_app(&missing, &bundle, &old).unwrap_err();
        assert_eq!(body(&bundle.join("marker")), "old");
        assert!(!old.exists(), "the old app went back, not aside");
    }

    fn app_bundle_at(path: &Path, marker: &str) {
        fs::create_dir_all(path.join("Contents/MacOS")).unwrap();
        write(&path.join("Contents/MacOS/Deadbolt"), marker);
        write(&path.join("marker"), marker);
    }

    /// The staged old app is finalized to the Trash only when the update is
    /// committed, and the private stage disappears with it.
    #[test]
    fn a_staged_backup_finishes_to_trash() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("Applications/Deadbolt.app");
        app_bundle_at(&bundle, "new");
        let stage = tempfile::Builder::new()
            .prefix(".deadbolt-update-")
            .tempdir_in(dir.path())
            .unwrap();
        let stage_path = stage.path().to_path_buf();
        let old = stage_path.join("old.app");
        app_bundle_at(&old, "old");
        let backup = AppBackup {
            stage,
            old: old.clone(),
            bundle: bundle.clone(),
        };
        let trash = dir.path().join(".Trash");
        fs::create_dir_all(&trash).unwrap();
        backup.finish_in(&trash, true);
        assert_eq!(
            body(&trash.join(format!("Deadbolt-{VERSION}.app")).join("marker")),
            "old"
        );
        assert!(!old.exists());
        assert!(!stage_path.exists());
        assert_eq!(body(&bundle.join("marker")), "new");
    }

    /// Rollback swaps the private staged previous bundle back without touching
    /// the Trash; if that fails, the old bundle stays in the kept stage.
    #[test]
    fn a_staged_backup_restores_or_keeps_the_old_app_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("Deadbolt.app");
        app_bundle_at(&bundle, "new");
        let stage = tempfile::Builder::new()
            .prefix(".deadbolt-update-")
            .tempdir_in(dir.path())
            .unwrap();
        let stage_path = stage.path().to_path_buf();
        let old = stage_path.join("old.app");
        app_bundle_at(&old, "old");
        AppBackup {
            stage,
            old: old.clone(),
            bundle: bundle.clone(),
        }
        .restore_files()
        .unwrap();
        assert_eq!(body(&bundle.join("marker")), "old");
        assert!(!old.exists());
        assert!(!stage_path.exists());
        assert!(!dir.path().join(".Trash").exists());

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing/Deadbolt.app");
        let stage = tempfile::Builder::new()
            .prefix(".deadbolt-update-")
            .tempdir_in(dir.path())
            .unwrap();
        let stage_path = stage.path().to_path_buf();
        let old = stage_path.join("old.app");
        app_bundle_at(&old, "old");
        let error = AppBackup {
            stage,
            old: old.clone(),
            bundle: missing,
        }
        .restore_files()
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("could not be put back"), "{text}");
        assert!(text.contains(&stage_path.display().to_string()), "{text}");
        assert_eq!(body(&old.join("marker")), "old");
        fs::remove_dir_all(&stage_path).ok();
    }
}

#[cfg(test)]
mod zip_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn unpack_cli_zip_extracts_windows_binaries_and_ignores_others() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("release.zip");
        {
            let file = std::fs::File::create(&archive).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("deadbolt.exe", opts).unwrap();
            zip.write_all(b"MZ-cli").unwrap();
            zip.start_file("deadbolt-hello.exe", opts).unwrap();
            zip.write_all(b"MZ-hello").unwrap();
            zip.start_file("deadbolt-ui.exe", opts).unwrap();
            zip.write_all(b"MZ-ui").unwrap();
            zip.start_file("README.txt", opts).unwrap();
            zip.write_all(b"ignore").unwrap();
            zip.finish().unwrap();
        }
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let written = unpack_cli_zip(&archive, &out).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(std::fs::read(out.join("deadbolt.exe")).unwrap(), b"MZ-cli");
        assert_eq!(
            std::fs::read(out.join("deadbolt-hello.exe")).unwrap(),
            b"MZ-hello"
        );
        assert_eq!(
            std::fs::read(out.join("deadbolt-ui.exe")).unwrap(),
            b"MZ-ui"
        );
        assert!(!out.join("README.txt").exists());
    }
}
