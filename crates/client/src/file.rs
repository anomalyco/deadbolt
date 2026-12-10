//! Files in item fields, for clients. A file field's value is the file's
//! name, a line break, then its contents in standard base64
//! (`deadbolt_core::item::file_value`); the daemon lists one as its name
//! alone unless asked for its contents (`ItemGet` with `files`). Contents
//! read or decoded here are wiped once dropped.

use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// The largest file a field holds (`deadbolt_core::item::MAX_FILE`).
pub const MAX_FILE: usize = 10 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("reading {}", .0.display())]
    Read(PathBuf, #[source] io::Error),
    #[error("writing {}", .0.display())]
    Write(PathBuf, #[source] io::Error),
    #[error("{} isn't a file", .0.display())]
    NotAFile(PathBuf),
    #[error("{} is larger than {} MiB, the most a file field holds", .0.display(), MAX_FILE >> 20)]
    TooLarge(PathBuf),
    #[error("the file's contents aren't here")]
    NoContents,
}

/// A file field's value for the file at `path`: its name (with `\` and
/// `:`, which other systems take as separators, as `_`) and contents.
pub fn read(path: &Path) -> Result<Zeroizing<String>, FileError> {
    let error = |e| FileError::Read(path.into(), e);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FileError::NotAFile(path.into()))?
        .replace(['\\', ':'], "_");
    let file = match File::open(path) {
        Ok(file) => file,
        #[cfg(windows)]
        Err(_) if path.is_dir() => return Err(FileError::NotAFile(path.into())),
        Err(e) => return Err(error(e)),
    };
    let metadata = file.metadata().map_err(error)?;
    if !metadata.is_file() {
        return Err(FileError::NotAFile(path.into()));
    }
    if metadata.len() > MAX_FILE as u64 {
        return Err(FileError::TooLarge(path.into()));
    }
    let mut contents = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(error)?;
    if contents.len() > MAX_FILE {
        return Err(FileError::TooLarge(path.into()));
    }
    Ok(value(&name, &contents))
}

/// A file field's value: `name`, a line break, `contents` in base64.
pub fn value(name: &str, contents: &[u8]) -> Zeroizing<String> {
    let mut value = Zeroizing::new(String::with_capacity(
        name.len() + 1 + contents.len().div_ceil(3) * 4,
    ));
    value.push_str(name);
    value.push('\n');
    value.push_str(&Zeroizing::new(data_encoding::BASE64.encode(contents)));
    value
}

/// A file field's name, from its value or the name alone the daemon lists.
pub fn name(value: &str) -> &str {
    value.split_once('\n').map_or(value, |(name, _)| name)
}

/// Whether the value holds the file's contents, not only its name.
pub fn has_contents(value: &str) -> bool {
    value.contains('\n')
}

/// A file field's contents, decoded.
pub fn contents(value: &str) -> Result<Zeroizing<Vec<u8>>, FileError> {
    let (_, data) = value.split_once('\n').ok_or(FileError::NoContents)?;
    data_encoding::BASE64
        .decode(data.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| FileError::NoContents)
}

/// Writes a file field's contents to `path`, readable only by its owner:
/// into a new private sibling file, synced durably, then renamed atomically
/// over `path`. The rename replaces a symlink at `path` rather than following
/// it, and an existing file's permissions don't carry over.
pub fn write(value: &str, path: &Path) -> Result<(), FileError> {
    let contents = contents(value)?;
    let error = |e| FileError::Write(path.into(), e);
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    #[cfg(unix)]
    {
        let mut file = tempfile::Builder::new()
            .prefix(".deadbolt-file")
            .permissions(std::fs::Permissions::from_mode(0o600))
            .tempfile_in(dir)
            .map_err(error)?;
        file.write_all(&contents).map_err(error)?;
        file.as_file().sync_all().map_err(error)?;
        file.persist(path).map_err(|e| error(e.error))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        write_windows(&contents, dir, path).map_err(error)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (contents, dir);
        Err(error(io::Error::new(
            io::ErrorKind::Unsupported,
            "private file writes are not supported on this platform",
        )))
    }
}

/// Windows atomic private write: rejects NTFS alternate data streams (`:` in
/// final component), creates a CSPRNG-suffixed sibling via
/// `deadbolt_os::fs::create_private_temp_file` (protected DACL +
/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`), flushes via `sync_file`, closes, and
/// atomically renames via `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` (preserving
/// the protected DACL and `NOT_CONTENT_INDEXED` — unlike `tempfile::persist`).
#[cfg(windows)]
fn write_windows(contents: &[u8], dir: &Path, path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path has no file name",
        ));
    };
    if file_name.encode_wide().any(|unit| unit == u16::from(b':')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file name must not contain ':' (NTFS alternate data stream)",
        ));
    }

    struct UnlinkOnDrop(Option<PathBuf>);
    impl Drop for UnlinkOnDrop {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _removed = deadbolt_os::fs::delete_posix(&path);
            }
        }
    }

    let (mut file, tmp_path) = deadbolt_os::fs::create_private_temp_file(dir, ".deadbolt-file-")?;
    let mut guard = UnlinkOnDrop(Some(tmp_path.clone()));
    file.write_all(contents)?;
    deadbolt_os::fs::sync_file(&file)?;
    drop(file);
    deadbolt_os::fs::replace_file_atomic(&tmp_path, path)?;
    guard.0 = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scan.pdf");
        std::fs::write(&path, b"%PDF-1.7").unwrap();
        let value = read(&path).unwrap();
        assert_eq!(value.as_str(), "scan.pdf\nJVBERi0xLjc=");
        assert_eq!((name(&value), has_contents(&value)), ("scan.pdf", true));
        assert_eq!(name("scan.pdf"), "scan.pdf");
        let out = dir.path().join("out.pdf");
        write(&value, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"%PDF-1.7");
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        #[cfg(windows)]
        {
            assert!(deadbolt_os::fs::has_protected_private_dacl(&out).unwrap());
            assert!(deadbolt_os::fs::is_not_content_indexed(&out).unwrap());
        }
        assert!(matches!(
            write("scan.pdf", &out),
            Err(FileError::NoContents)
        ));

        let big = dir.path().join("big.bin");
        let f = File::create(&big).unwrap();
        f.set_len(MAX_FILE as u64 + 1).unwrap();
        let error = read(&big).unwrap_err();
        assert!(matches!(error, FileError::TooLarge(_)), "{error:?}");
        assert!(error.to_string().contains("10 MiB"));
        assert!(matches!(read(dir.path()), Err(FileError::NotAFile(_))));
    }

    #[cfg(windows)]
    #[test]
    fn windows_write_preserves_protected_dacl_not_indexed_and_rejects_ads() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("secret.key");
        // Pre-create with default inherited ACLs and without NOT_CONTENT_INDEXED.
        std::fs::write(&out, b"old-public").unwrap();
        let val = value("secret.key", b"new-private");
        write(&val, &out).unwrap();

        assert_eq!(std::fs::read(&out).unwrap(), b"new-private");
        assert!(
            deadbolt_os::fs::has_protected_private_dacl(&out).unwrap(),
            "atomic replace must preserve protected NTFS DACL"
        );
        assert!(
            deadbolt_os::fs::is_not_content_indexed(&out).unwrap(),
            "atomic replace must preserve FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"
        );
        // No stray `.deadbolt-file-*` sibling remains.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".deadbolt-file-")
            })
            .collect();
        assert!(leftovers.is_empty(), "stray temp files: {leftovers:?}");

        // Reject NTFS Alternate Data Stream (`:` in final component).
        let ads = dir.path().join("secret.key:hidden");
        let err = write(&val, &ads).unwrap_err();
        assert!(
            matches!(err, FileError::Write(_, ref io_err) if io_err.kind() == io::ErrorKind::InvalidInput),
            "{err:?}"
        );
    }
}
