//! Platform code-signing verification: Security.framework on macOS, offline
//! handle-pinned Authenticode (`WinVerifyTrust`) on Windows.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;
