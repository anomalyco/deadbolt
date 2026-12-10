//! Keeping keys out of crash dumps, swap and other processes: process-wide
//! hardening for the daemon ([`harden_process`]) and a key buffer locked in
//! RAM that wipes itself before it's freed ([`LockedSecret`]).
//!
//! Every call is best effort and reports what it managed rather than failing:
//! a container or sandbox may refuse `setrlimit`, `prctl`, `mlock`,
//! `VirtualLock` or a mitigation policy, and Deadbolt still runs there, just
//! without that protection.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::fmt;
use std::io;

#[cfg(unix)]
pub use unix::{LockedSecret, harden_process};
#[cfg(windows)]
pub use windows::{LockedSecret, harden_process};

/// What [`harden_process`] should try beyond what it always does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HardeningOptions {
    /// Refuse debuggers / cross-process memory inspection for the rest of the
    /// process's life: `PT_DENY_ATTACH` on macOS, or a protected process DACL
    /// stripping `PROCESS_VM_READ`/`WRITE_DAC`/`PROCESS_DUP_HANDLE` on
    /// Windows. Leave this off in debug builds, tests, and whenever someone
    /// may want to attach.
    pub deny_debugger: bool,
    /// Windows: set for GUI processes that load GPU/COM/Win32 drivers, so
    /// `ProcessDynamicCodePolicy` and `ProcessStrictHandleCheckPolicy` are
    /// skipped. Ignored on Unix.
    pub gui: bool,
}

/// How one protection went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// Not asked for ([`HardeningOptions`]).
    Disabled,
    /// This platform (or OS build) has no such call or refuses it as
    /// unsupported.
    Unsupported,
    /// The call failed with this OS error code; the process runs without it.
    Failed(i32),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Applied => f.write_str("applied"),
            Self::Disabled => f.write_str("off"),
            Self::Unsupported => f.write_str("not on this platform"),
            Self::Failed(errno) => {
                write!(f, "failed: {}", io::Error::from_raw_os_error(*errno))
            }
        }
    }
}

/// What [`harden_process`] did, protection by protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    /// Unix: `RLIMIT_CORE` set to 0. Windows: `SetErrorMode` + `WerSetFlags`
    /// disabling WER heap dumps, snapshots and UI dialogs.
    pub core_dumps: Outcome,
    /// Linux: `PR_SET_DUMPABLE` 0. Windows: `SetDefaultDllDirectories` and
    /// `SetProcessMitigationPolicy`.
    pub dumpable: Outcome,
    /// macOS: `PT_DENY_ATTACH`. Windows: protected process DACL stripping
    /// memory-read and handle-duplication rights.
    pub debugger: Outcome,
}

impl HardeningReport {
    /// The protections that were tried and failed, by name.
    pub fn failures(&self) -> impl Iterator<Item = (&'static str, Outcome)> {
        [
            ("core_dumps", self.core_dumps),
            ("dumpable", self.dumpable),
            ("debugger", self.debugger),
        ]
        .into_iter()
        .filter(|(_, outcome)| matches!(outcome, Outcome::Failed(_)))
    }
}

/// The bytes to allocate for an `n`-byte secret: whole pages, at least one.
/// `None` if rounding up overflows.
pub(crate) fn alloc_size(n: usize, page: usize) -> Option<usize> {
    n.max(1).checked_next_multiple_of(page)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::process::Command;

    use super::*;

    thread_local! {
        /// The last secret dropped on this thread: whether its bytes were
        /// all zero just before its pages were unlocked and freed.
        static WIPED: Cell<Option<bool>> = const { Cell::new(None) };
    }

    pub(super) fn record_drop<const N: usize>(secret: &LockedSecret<N>) {
        WIPED.set(Some(secret.iter().all(|byte| *byte == 0)));
    }

    const CHILD: &str = "DEADBOLT_OS_HARDEN_CHILD";
    const CHILD_GUI: &str = "DEADBOLT_OS_HARDEN_CHILD_GUI";
    const CHILD_DENY_DBG: &str = "DEADBOLT_OS_HARDEN_CHILD_DENY_DBG";

    /// `harden_process` can't be undone, so it runs in a child: this test
    /// binary again, running only [`hardened_child`].
    #[test]
    fn harden_process_in_a_child() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "mem::tests::hardened_child", "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    }

    #[cfg(windows)]
    #[test]
    fn harden_process_gui_and_deny_debugger_in_children() {
        for flag in [CHILD_GUI, CHILD_DENY_DBG] {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "mem::tests::hardened_child", "--nocapture"])
                .env(CHILD, "1")
                .env(flag, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{flag}: {status}");
        }
    }

    #[test]
    fn hardened_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let gui = std::env::var_os(CHILD_GUI).is_some();
        let deny_debugger = std::env::var_os(CHILD_DENY_DBG).is_some();
        let report = harden_process(HardeningOptions { deny_debugger, gui });
        assert_eq!(report.core_dumps, Outcome::Applied);
        #[cfg(unix)]
        {
            let core = unix::tests_core_limit();
            assert_eq!((core.rlim_cur, core.rlim_max), (0, 0));
            assert_eq!(report.debugger, Outcome::Disabled);
            #[cfg(target_os = "linux")]
            {
                assert_eq!(report.dumpable, Outcome::Applied);
                assert_eq!(unix::tests_get_dumpable(), 0);
            }
            #[cfg(not(target_os = "linux"))]
            assert_eq!(report.dumpable, Outcome::Unsupported);
        }
        #[cfg(windows)]
        {
            assert!(
                matches!(report.dumpable, Outcome::Applied | Outcome::Unsupported),
                "unexpected dumpable outcome: {:?}",
                report.dumpable
            );
            if deny_debugger {
                assert_eq!(report.debugger, Outcome::Applied);
            } else {
                assert_eq!(report.debugger, Outcome::Disabled);
            }
        }
        assert_eq!(report.failures().count(), 0, "failures: {report:?}");
    }

    #[test]
    fn a_report_lists_its_failures() {
        let err = 5;
        let report = HardeningReport {
            core_dumps: Outcome::Applied,
            dumpable: Outcome::Failed(err),
            debugger: Outcome::Disabled,
        };
        let failures: Vec<_> = report.failures().collect();
        assert_eq!(failures, [("dumpable", Outcome::Failed(err))]);
        assert!(failures[0].1.to_string().starts_with("failed: "));
    }

    #[test]
    fn a_secret_holds_its_bytes_on_pages_of_its_own() {
        let mut secret = LockedSecret::<32>::new();
        assert_eq!(*secret, [0; 32]);
        secret.copy_from_slice(&[0xa5; 32]);
        assert_eq!(*secret, [0xa5; 32]);
        assert_eq!(secret.as_ref(), &[0xa5; 32][..]);
        #[cfg(unix)]
        let page = unix::page_size();
        #[cfg(windows)]
        let page = windows::page_size();
        let at = secret.as_ptr() as usize;
        assert_eq!(at % page, 0);
        // Moving the handle leaves the bytes where they are.
        let moved = Box::new(secret);
        assert_eq!(moved.as_ptr() as usize, at);
        #[cfg(unix)]
        {
            let memlock = unix::tests_memlock_limit().rlim_cur;
            if memlock == libc::RLIM_INFINITY || memlock >= (4 * page) as libc::rlim_t {
                assert!(moved.is_locked());
            }
        }
        #[cfg(windows)]
        {
            assert!(moved.is_locked());
        }
    }

    #[test]
    fn zero_sized_secret_allocates_and_drops_cleanly() {
        let secret = LockedSecret::<0>::new();
        assert_eq!(secret.len(), 0);
        drop(secret);
    }

    #[test]
    fn sizes_round_up_to_whole_pages_without_overflow() {
        assert_eq!(alloc_size(0, 4096), Some(4096));
        assert_eq!(alloc_size(32, 4096), Some(4096));
        assert_eq!(alloc_size(4096, 4096), Some(4096));
        assert_eq!(alloc_size(4097, 16384), Some(16384));
        assert_eq!(alloc_size(20_000, 4096), Some(20_480));
        assert_eq!(alloc_size(usize::MAX - 10, 4096), None);
        assert_eq!(alloc_size(usize::MAX, 16384), None);
        assert_eq!(alloc_size(usize::MAX - 4095, 4096), Some(usize::MAX - 4095));
    }

    #[test]
    fn a_clone_is_a_separate_copy() {
        let secret = LockedSecret::from_bytes(&[7; 32]);
        let mut copy = secret.try_clone();
        assert_ne!(copy.as_ptr(), secret.as_ptr());
        copy[0] = 8;
        assert_eq!(secret[0], 7);
        assert_eq!(copy[..2], [8, 7]);
    }

    #[test]
    fn debug_redacts_the_bytes() {
        let secret = LockedSecret::from_bytes(&[0x42; 32]);
        assert_eq!(format!("{secret:?}"), "LockedSecret<32>([REDACTED])");
    }

    #[test]
    fn dropping_wipes_before_freeing() {
        WIPED.set(None);
        drop(LockedSecret::from_bytes(&[0xff; 32]));
        assert_eq!(WIPED.get(), Some(true));
        // More than a page.
        WIPED.set(None);
        drop(LockedSecret::<20_000>::from_bytes(&[0x11; 20_000]));
        assert_eq!(WIPED.get(), Some(true));
    }
}
