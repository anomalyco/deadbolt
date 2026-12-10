//! Shared helpers: deterministic multi-device templates built from real
//! `MobileSession`s, filesystem copies, and error plumbing into tear.

use std::path::Path;

use deadbolt_mobile::{MobileError, MobileFieldInput, MobileSession};
use tear_host::Failure;

/// The passphrase every model device uses.
pub const PASS: &str = "correct-horse-battery-staple-99";

/// Where the model's logical clock starts. Model decisions read this (and
/// only this), never the wall clock.
pub const T0: u64 = 1_800_000_000;

/// Maps a mobile-core error into a tear failure.
pub fn mobile<T>(result: Result<T, MobileError>) -> Result<T, Failure> {
    result.map_err(|error| Failure::assert("mobile-error", error.to_string()))
}

/// Recursively copies a device data directory.
pub fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Opens a copied device directory with the real passphrase unlock.
pub fn unlock(dir: &Path) -> Result<std::sync::Arc<MobileSession>, Failure> {
    MobileSession::unlock_passphrase(dir.to_string_lossy().into_owned(), PASS.to_owned())
        .map_err(|error| Failure::assert("unlock", format!("{}: {error}", dir.display())))
}

/// A secret field the way the mobile UI submits one.
pub fn secret_field(name: &str, value: &str) -> MobileFieldInput {
    MobileFieldInput {
        name: name.to_owned(),
        value: value.to_owned(),
        kind: Some("secret".to_owned()),
    }
}
