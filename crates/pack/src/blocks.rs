//! Storage rule W1 at the trait boundary: a [`Blocks`] can create a file
//! that doesn't exist yet, append to one, read, list, delete, and cut a torn
//! tail off a log. It has no rename and no overwrite, so there is no
//! rename-on-open failure on Windows, no `move()` gap in OPFS, and no file
//! coordination between an app and its extensions: a file's bytes never change
//! under a reader except by growing at the end.
//!
//! - **W2** [`Blocks::create_new`] and [`Blocks::append_sync`] return only
//!   after the bytes are durable (`sync_all`, `F_FULLFSYNC` on Apple).
//! - **W6** Reads take no lock. A [`Blocks::Reader`] is an open handle, so a
//!   reader keeps reading a pack a compacting writer has since deleted, and
//!   sees a log grow.

use crate::error::{Error, Result};

#[cfg(not(target_arch = "wasm32"))]
mod fs;
mod mem;

#[cfg(not(target_arch = "wasm32"))]
pub use fs::{FsBlocks, FsLock, FsReader};
pub use mem::{MemBlocks, MemLock, MemReader, ReadOp};

/// An open, read-only handle on one file, not a copy of it: it reads what
/// the file holds when asked, so it sees what a writer appended after it was
/// opened, and it keeps reading a file a writer has since deleted. (A file's
/// bytes never change under it except by growing at the end, and by the
/// writer cutting a torn tail off a log on open.)
pub trait BlockReader {
    fn size(&self) -> Result<u64>;
    /// Exactly `len` bytes at `offset`, or [`Error::OutOfRange`].
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>>;
    fn read_all(&self) -> Result<Vec<u8>>;
}

/// One vault directory's files. Names are `file` or `dir/file` (see
/// [`check_name`]).
pub trait Blocks {
    type Reader: BlockReader;
    /// Held by the single writer; dropping it releases the lock.
    type Lock;

    /// Writes a file that must not exist yet ([`Error::AlreadyExists`] if it
    /// does) and syncs it before returning.
    fn create_new(&self, name: &str, bytes: &[u8]) -> Result<()>;
    /// Appends to a file, creating it if missing, and syncs before returning.
    /// Returns the offset the bytes start at.
    fn append_sync(&self, name: &str, bytes: &[u8]) -> Result<u64>;
    fn open_read(&self, name: &str) -> Result<Self::Reader>;
    /// Names starting with `prefix` (which may name a directory, `blob/`),
    /// sorted.
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>>;
    /// Whether the file existed.
    fn delete(&self, name: &str) -> Result<bool>;
    /// Cuts a file back to `len` bytes and syncs. Only for dropping a torn,
    /// unacknowledged append (W4) on open; it never grows a file.
    fn truncate_tail(&self, name: &str, len: u64) -> Result<()>;
    /// The single writer's lock; [`Error::Locked`] if another writer has it.
    fn try_lock_writer(&self) -> Result<Self::Lock>;

    fn read_all(&self, name: &str) -> Result<Vec<u8>> {
        self.open_read(name)?.read_all()
    }

    fn read_range(&self, name: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.open_read(name)?.read_range(offset, len)
    }
}

/// A name is one or two `/`-separated components of ASCII letters, digits,
/// `.`, `-` and `_`, none starting or ending with `.`, and none using a
/// Windows-reserved DOS device stem (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM0`–`COM9`, `LPT0`–`LPT9`, with or without an extension).
pub fn check_name(name: &str) -> Result<()> {
    let mut parts = 0;
    for part in name.split('/') {
        parts += 1;
        if parts > 2 || !valid_component(part) {
            return Err(Error::InvalidName {
                name: name.to_owned(),
            });
        }
    }
    Ok(())
}

/// A listing prefix: a valid directory part (with its `/`) and a file-name
/// prefix that may be empty.
pub(crate) fn split_prefix(prefix: &str) -> Result<(&str, &str)> {
    let (dir, file) = match prefix.rfind('/') {
        Some(i) => (&prefix[..=i], &prefix[i + 1..]),
        None => ("", prefix),
    };
    let dir_ok =
        dir.is_empty() || (dir.matches('/').count() == 1 && valid_component(&dir[..dir.len() - 1]));
    let file_ok = file.is_empty() || file.bytes().all(name_byte) && !file.starts_with('.');
    if dir_ok && file_ok {
        Ok((dir, file))
    } else {
        Err(Error::InvalidName {
            name: prefix.to_owned(),
        })
    }
}

fn valid_component(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && !part.ends_with('.')
        && part.bytes().all(name_byte)
        && !is_reserved_dos_device(part)
}

fn is_reserved_dos_device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part);
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    let bytes = stem.as_bytes();
    bytes.len() == 4
        && bytes[3].is_ascii_digit()
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
}

pub(crate) fn out_of_range(name: &str, offset: u64, len: usize) -> Error {
    Error::OutOfRange {
        name: name.to_owned(),
        offset,
        len: len as u64,
    }
}

/// `bytes[offset..offset + len]`, or [`Error::OutOfRange`].
pub(crate) fn slice<'a>(name: &str, bytes: &'a [u8], offset: u64, len: usize) -> Result<&'a [u8]> {
    usize::try_from(offset)
        .ok()
        .and_then(|start| bytes.get(start..start.checked_add(len)?))
        .ok_or_else(|| out_of_range(name, offset, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_name_rejects_trailing_dots_and_reserved_dos_device_stems() {
        for bad in [
            "foo.",
            "foo..",
            "dir./file",
            "dir/file.",
            "CON",
            "con",
            "Con",
            "PRN",
            "prn.log",
            "AUX",
            "aux/blob",
            "NUL",
            "NUL.txt",
            "nul.a.b",
            "blob/NUL.pack",
            "COM0",
            "com1",
            "Com9.pack",
            "com0/item",
            "LPT0",
            "lpt1",
            "Lpt9.log",
            "lpt4/item",
        ] {
            assert!(
                matches!(check_name(bad), Err(Error::InvalidName { .. })),
                "expected InvalidName for {bad:?}"
            );
        }

        for good in [
            "COM10",
            "com10.pack",
            "LPT10",
            "console",
            "console.log",
            "null",
            "prn1",
            "aux_1",
            "blob/console.pack",
            "gen-1.pack",
            "wal-0.log",
        ] {
            assert!(check_name(good).is_ok(), "expected valid name for {good:?}");
        }
    }

    #[test]
    fn split_prefix_allows_device_like_file_prefix_but_rejects_reserved_dirs() {
        assert_eq!(split_prefix("con").unwrap(), ("", "con"));
        assert_eq!(split_prefix("nul").unwrap(), ("", "nul"));
        assert_eq!(split_prefix("com1").unwrap(), ("", "com1"));
        assert_eq!(split_prefix("blob/con").unwrap(), ("blob/", "con"));
        assert_eq!(split_prefix("gen-1.").unwrap(), ("", "gen-1."));

        for bad in ["aux/", "CON/", "NUL.txt/a", "dir./a"] {
            assert!(
                matches!(split_prefix(bad), Err(Error::InvalidName { .. })),
                "expected InvalidName for prefix {bad:?}"
            );
        }
    }
}
