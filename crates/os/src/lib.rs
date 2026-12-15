//! The few OS calls Deadbolt makes that no dependency wraps safely, each
//! behind a safe function. On macOS: a process's BSD facts, executable and
//! arguments (`proc_pidinfo`, `proc_pidpath`, `sysctl`, `devname_r`), and a
//! code object's signing information (`SecCodeCopySigningInformation`). On
//! Windows: memory locking and process mitigations (`VirtualLock`,
//! `SetProcessMitigationPolicy`, protected process DACL), NTFS protected
//! DACLs and zero-TOCTOU file opens, concealed clipboard writes, process and
//! named-pipe peer queries, offline handle-pinned Authenticode verification,
//! and IPv4 interface enumeration. On all platforms: a file's bytes flushed
//! to the disk (`fs`), a secret put on the system clipboard and cleared later
//! (`clipboard`), and opening a file without following a symbolic link. On
//! Unix and Windows: hardening the daemon's process and locking key memory
//! (`mem`), and finding which process in a tree holds a loopback connection
//! (`net`). The rest of the workspace forbids `unsafe`; it stays here, in the
//! modules that need it, with a SAFETY comment on every block.

pub mod clipboard;
#[cfg(any(target_os = "macos", windows))]
pub mod code;
#[cfg(windows)]
pub mod console;
pub mod fs;
#[cfg(any(unix, windows))]
pub mod ifaddrs;
#[cfg(any(unix, windows))]
pub mod mem;
#[cfg(any(unix, windows))]
pub mod net;
#[cfg(any(target_os = "macos", windows))]
pub mod process;
#[cfg(windows)]
pub mod system;
#[cfg(all(windows, any(test, feature = "test-support")))]
pub mod test_support;
#[cfg(windows)]
pub mod win_hello;
