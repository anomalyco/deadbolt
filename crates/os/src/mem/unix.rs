//! Unix process hardening (`setrlimit`, `prctl`, `ptrace`) and `mlock`-backed
//! [`LockedSecret`].

#![expect(
    unsafe_code,
    reason = "setrlimit, prctl, ptrace, mlock and madvise, and the page-aligned allocation they act on"
)]

use std::alloc::{self, Layout};
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::OnceLock;

use zeroize::Zeroize;

use super::{HardeningOptions, HardeningReport, Outcome, alloc_size};

fn outcome_of(status: libc::c_int) -> Outcome {
    if status == 0 {
        Outcome::Applied
    } else {
        Outcome::Failed(io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// Hardens this whole process: no core dumps, and on Linux no same-user
/// `ptrace` or `/proc/<pid>/mem`; with [`HardeningOptions::deny_debugger`],
/// no debugger on macOS. Call it first thing, before any key is in memory.
/// Child processes inherit the core limit, and none of it can be undone.
pub fn harden_process(options: HardeningOptions) -> HardeningReport {
    HardeningReport {
        core_dumps: no_core_dumps(),
        dumpable: not_dumpable(),
        debugger: if options.deny_debugger {
            deny_debugger()
        } else {
            Outcome::Disabled
        },
    }
}

fn no_core_dumps() -> Outcome {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid `rlimit` that outlives the call, which only
    // reads it. Lowering a limit, the hard one included, needs no privilege.
    outcome_of(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })
}

#[cfg(target_os = "linux")]
fn not_dumpable() -> Outcome {
    let off: libc::c_ulong = 0;
    // SAFETY: `PR_SET_DUMPABLE` reads one integer argument and touches no
    // memory of ours.
    outcome_of(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, off, off, off, off) })
}

#[cfg(not(target_os = "linux"))]
fn not_dumpable() -> Outcome {
    Outcome::Unsupported
}

#[cfg(target_os = "macos")]
fn deny_debugger() -> Outcome {
    // SAFETY: `PT_DENY_ATTACH` ignores its pid, address and data arguments
    // and touches no memory of ours.
    outcome_of(unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) })
}

#[cfg(not(target_os = "macos"))]
fn deny_debugger() -> Outcome {
    Outcome::Unsupported
}

/// The VM page size: `mlock` and `madvise` act on whole pages.
pub(super) fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` reads a system constant and touches no memory of
        // ours.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size)
            .ok()
            .filter(|size| size.is_power_of_two())
            .unwrap_or(4096)
    })
}

/// `N` secret bytes on the heap, in pages of their own, locked in RAM
/// (`mlock`, so never written to swap) and on Linux left out of core dumps
/// (`MADV_DONTDUMP`). Dropping it zeroes the bytes, then unlocks and frees
/// the pages.
///
/// The handle is a pointer, so moving it never copies the secret. Each
/// secret gets whole pages because locks aren't counted: unlocking one
/// secret on a shared page would unlock its neighbours. Locking is best
/// effort ([`is_locked`](Self::is_locked)): it fails once `RLIMIT_MEMLOCK`
/// is spent, and the secret is still wiped on drop. Not `Clone`;
/// [`try_clone`](Self::try_clone) makes a second locked copy on purpose.
pub struct LockedSecret<const N: usize> {
    bytes: NonNull<[u8; N]>,
    layout: Layout,
    locked: bool,
    undumped: bool,
}

// SAFETY: the pages belong to this handle alone, like a `Box<[u8; N]>`'s
// allocation, and are reached only through `&self` or `&mut self`.
unsafe impl<const N: usize> Send for LockedSecret<N> {}
// SAFETY: `&LockedSecret` only reads the bytes; writing needs `&mut`.
unsafe impl<const N: usize> Sync for LockedSecret<N> {}

impl<const N: usize> LockedSecret<N> {
    /// All zeroes, ready to be filled in place through `DerefMut`.
    pub fn new() -> Self {
        let page = page_size();
        let layout = alloc_size(N, page).and_then(|size| Layout::from_size_align(size, page).ok());
        let Some(layout) = layout else {
            panic!("a {N}-byte secret doesn't fit in memory");
        };
        let size = layout.size();
        // SAFETY: `layout` has a nonzero size.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let Some(bytes) = NonNull::new(raw.cast::<[u8; N]>()) else {
            alloc::handle_alloc_error(layout)
        };
        // SAFETY: `raw` is our own live allocation of `size` bytes.
        let locked = unsafe { libc::mlock(raw.cast::<c_void>(), size) } == 0;
        let mut secret = Self {
            bytes,
            layout,
            locked,
            undumped: false,
        };
        secret.undumped = secret.advise_dump(false);
        secret
    }

    /// A locked copy of `bytes`. The caller wipes its own copy.
    pub fn from_bytes(bytes: &[u8; N]) -> Self {
        let mut secret = Self::new();
        secret.copy_from_slice(bytes);
        secret
    }

    /// A second, independently locked copy.
    pub fn try_clone(&self) -> Self {
        Self::from_bytes(self)
    }

    /// Whether `mlock` took: the bytes can't be swapped out.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// `MADV_DONTDUMP` (`dump` false) or `MADV_DODUMP` (`dump` true) on our
    /// pages. Whether it took.
    #[cfg(target_os = "linux")]
    fn advise_dump(&mut self, dump: bool) -> bool {
        let advice = if dump {
            libc::MADV_DODUMP
        } else {
            libc::MADV_DONTDUMP
        };
        let start = self.bytes.as_ptr().cast::<c_void>();
        // SAFETY: `start` is the page-aligned start of our own live
        // allocation of `layout.size()` bytes; the advice only changes what a
        // core dump includes.
        unsafe { libc::madvise(start, self.layout.size(), advice) == 0 }
    }

    #[cfg(not(target_os = "linux"))]
    fn advise_dump(&mut self, _dump: bool) -> bool {
        false
    }
}

impl<const N: usize> Default for LockedSecret<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for LockedSecret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: `bytes` points to our own live, zero-initialized
        // allocation, aligned and big enough for `[u8; N]`, and `&self` rules
        // out a writer.
        unsafe { self.bytes.as_ref() }
    }
}

impl<const N: usize> DerefMut for LockedSecret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `deref`, and `&mut self` makes this the only
        // reference.
        unsafe { self.bytes.as_mut() }
    }
}

impl<const N: usize> AsRef<[u8]> for LockedSecret<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret<{N}>([REDACTED])")
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        // Wiped while the pages are still locked and out of dumps.
        self.deref_mut().zeroize();
        #[cfg(test)]
        super::tests::record_drop(self);
        #[cfg(target_os = "linux")]
        if self.undumped {
            let _redumped: bool = self.advise_dump(true);
        }
        if self.locked {
            let start = self.bytes.as_ptr().cast::<c_void>();
            // SAFETY: `start` and `layout.size()` are the range `new` locked,
            // our own allocation, still live.
            let _status: libc::c_int = unsafe { libc::munlock(start, self.layout.size()) };
        }
        // SAFETY: `bytes` came from `alloc_zeroed` with `layout` and is freed
        // once, here; nothing refers to it after `drop`.
        unsafe { alloc::dealloc(self.bytes.as_ptr().cast::<u8>(), self.layout) };
    }
}

#[cfg(test)]
pub(super) fn tests_core_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit` for the call to fill.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    limit
}

#[cfg(test)]
pub(super) fn tests_memlock_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit` for the call to fill.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    limit
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn tests_get_dumpable() -> libc::c_int {
    // SAFETY: `PR_GET_DUMPABLE` takes no arguments and touches no memory of ours.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }
}
