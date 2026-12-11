//! A process's OS facts by pid, and terminating a process only after proving
//! its start time matches what the caller saw.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod spawn;
#[cfg(windows)]
mod windows;

/// Why a pid's facts didn't read: no process has this pid now (`ESRCH` on
/// Unix; `ERROR_INVALID_PARAMETER` / pid 0 on Windows), or one does and its
/// facts are refused (`EPERM` / `ERROR_ACCESS_DENIED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absent {
    /// No process has this pid now.
    Gone,
    /// A process has it, and its facts can't be read here.
    Unreadable,
}

#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use spawn::*;
#[cfg(windows)]
pub use windows::*;
