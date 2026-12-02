//! A process's facts by pid, from `proc_pidinfo`, `proc_pidpath` and
//! `sysctl`, which `libc` declares but nothing wraps. Each answers for
//! whichever process has the pid at that moment; callers that need it to be a
//! particular process confirm that some other way (an audit token, or the
//! start time they read with it). Also asking one to end: an app to quit, as
//! its Quit menu does, or any process with `SIGTERM`.

#![expect(unsafe_code, reason = "libproc and sysctl calls nothing wraps safely")]

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;

/// `SZOMB`, a zombie's `pbi_status` and `p_stat`.
pub const ZOMBIE: u32 = libc::SZOMB;

/// `struct proc_bsdinfo`, the fields Deadbolt reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsdInfo {
    pub status: u32,
    pub ppid: u32,
    /// `pbi_comm`: the executable's name, cut to 16 bytes.
    pub comm: String,
    /// `pbi_name`: the longer name, empty when unset.
    pub name: String,
    /// The controlling terminal's device, `u32::MAX` (`NODEV`) for none.
    pub tdev: u32,
    /// Seconds and microseconds since the epoch.
    pub start: (u64, u64),
}

/// Why a pid's facts didn't read: no process has this pid now (`ESRCH`),
/// or one does and its facts are refused for another user (`EPERM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absent {
    /// No process has this pid now.
    Gone,
    /// A process has it, and its facts can't be read here.
    Unreadable,
}

/// `proc_pidinfo(PROC_PIDTBSDINFO)`, saying whether a failed read means the
/// process is gone (`ESRCH`) or just beyond reach (`EPERM`). Refused for
/// other users' processes (launchd and login among them); [`kinfo_proc`]
/// answers for those.
pub fn bsd_info_state(pid: u32) -> Result<BsdInfo, Absent> {
    let pid = c_int::try_from(pid).map_err(|_| Absent::Gone)?;
    // SAFETY: `proc_bsdinfo` is plain integers and byte arrays, for which
    // all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).map_err(|_| Absent::Unreadable)?;
    // SAFETY: `__error()` is this thread's `errno` slot, live for the thread's
    // lifetime.
    let errno = unsafe { libc::__error() };
    // SAFETY: `errno` is that live slot. It is cleared first because
    // `proc_pidinfo` may return a short count without setting it, and a stale
    // `ESRCH` from an earlier call would read this process as gone.
    unsafe { *errno = 0 };
    // SAFETY: `info` is a writable `proc_bsdinfo` of exactly `size` bytes,
    // the flavor's struct.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    if written != size {
        // Only `ESRCH` proves there is no process; anything else (a stale
        // or unset errno included) leaves it unreadable, never gone.
        return Err(match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Absent::Gone,
            _ => Absent::Unreadable,
        });
    }
    Ok(BsdInfo {
        status: info.pbi_status,
        ppid: info.pbi_ppid,
        comm: text(&info.pbi_comm),
        name: text(&info.pbi_name),
        tdev: info.e_tdev,
        start: (info.pbi_start_tvsec, info.pbi_start_tvusec),
    })
}

/// `proc_pidinfo(PROC_PIDTBSDINFO)`, or `None` whether gone or unreadable.
pub fn bsd_info(pid: u32) -> Option<BsdInfo> {
    bsd_info_state(pid).ok()
}

/// `struct kinfo_proc` (`sysctl` `KERN_PROC_PID`), the fields Deadbolt
/// reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KinfoProc {
    pub pid: i32,
    pub stat: u32,
    pub ppid: i32,
    /// `p_comm`: the executable's name, cut to 16 bytes.
    pub comm: String,
    /// `p_starttime`, seconds and microseconds since the epoch.
    pub start: (u64, u64),
}

/// `struct kinfo_proc`'s size and the offsets of its fields Deadbolt reads,
/// the same on arm64 and x86_64 (a frozen ABI; the tests check them against
/// the kernel's answer for this process).
const KINFO_PROC_SIZE: usize = 648;
const P_STARTTIME_SEC: usize = 0;
const P_STARTTIME_USEC: usize = 8;
const P_STAT: usize = 36;
const P_PID: usize = 40;
const P_COMM: usize = 243;
const P_COMM_LEN: usize = 17;
const E_PPID: usize = 560;

/// `sysctl` `KERN_PROC_PID`, which answers for any user's process.
pub fn kinfo_proc(pid: u32) -> Option<KinfoProc> {
    let pid = c_int::try_from(pid).ok()?;
    let mut buffer = [0u8; KINFO_PROC_SIZE];
    let size = sysctl(
        &[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid],
        &mut buffer,
    )
    .ok()?;
    if size != KINFO_PROC_SIZE {
        return None;
    }
    let i32_at = |at: usize| {
        buffer
            .get(at..at + 4)?
            .try_into()
            .ok()
            .map(i32::from_ne_bytes)
    };
    let i64_at = |at: usize| {
        buffer
            .get(at..at + 8)?
            .try_into()
            .ok()
            .map(i64::from_ne_bytes)
    };
    Some(KinfoProc {
        pid: i32_at(P_PID)?,
        stat: u32::from(*buffer.get(P_STAT)?),
        ppid: i32_at(E_PPID)?,
        comm: bytes_text(buffer.get(P_COMM..P_COMM + P_COMM_LEN)?),
        start: (
            u64::try_from(i64_at(P_STARTTIME_SEC)?).ok()?,
            u64::try_from(i32_at(P_STARTTIME_USEC)?).ok()?,
        ),
    })
}

/// `proc_pidpath`: the executable the process runs.
pub fn path(pid: u32) -> Option<String> {
    let pid = c_int::try_from(pid).ok()?;
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let size = u32::try_from(buffer.len()).ok()?;
    // SAFETY: `buffer` is writable for `size` bytes.
    let written = unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast::<c_void>(), size) };
    (written > 0).then(|| bytes_text(&buffer))
}

/// `sysctl` `KERN_PROCARGS2`, as the kernel lays it out: `argc`, the exec
/// path, then the arguments and the environment.
pub fn procargs2(pid: u32) -> Option<Vec<u8>> {
    let pid = c_int::try_from(pid).ok()?;
    let mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let size = sysctl(&mib, &mut []).ok()?;
    if size <= 4 {
        return None;
    }
    let mut buffer = vec![0u8; size];
    let size = sysctl(&mib, &mut buffer).ok()?;
    if size <= 4 {
        return None;
    }
    buffer.truncate(size);
    Some(buffer)
}

/// The arguments the process was started with, its name first: `argc`
/// strings from [`procargs2`], after the exec path and the NULs that pad it.
/// `None` for another user's process, or one that has since gone.
pub fn argv(pid: u32) -> Option<Vec<String>> {
    let raw = procargs2(pid)?;
    let argc = i32::from_ne_bytes(raw.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok()?;
    let rest = raw.get(4..)?;
    let rest = rest.get(rest.iter().position(|b| *b == 0)?..)?;
    let Some(start) = rest.iter().position(|b| *b != 0) else {
        return (argc == 0).then(Vec::new);
    };
    let args: Vec<String> = rest
        .get(start..)?
        .split(|b| *b == 0)
        .take(argc)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    (args.len() == argc).then_some(args)
}

/// Every pid there is now (`proc_listallpids`), in the kernel's order. A
/// process may start or end as this returns: it is a place to look, never
/// proof.
pub fn pids() -> Vec<u32> {
    // SAFETY: with no buffer, the call only counts.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let Ok(mut room) = usize::try_from(count) else {
        return Vec::new();
    };
    loop {
        // Room for what started since the count.
        room += 64;
        let mut buffer: Vec<libc::pid_t> = vec![0; room];
        let Ok(bytes) = c_int::try_from(size_of_val(buffer.as_slice())) else {
            return Vec::new();
        };
        // SAFETY: `buffer` is writable for `bytes` bytes.
        let filled = unsafe { libc::proc_listallpids(buffer.as_mut_ptr().cast::<c_void>(), bytes) };
        let Ok(filled) = usize::try_from(filled) else {
            return Vec::new();
        };
        // A full buffer may have left some out: ask again with more.
        if filled < room {
            buffer.truncate(filled);
            return buffer
                .into_iter()
                .filter_map(|pid| u32::try_from(pid).ok())
                .filter(|pid| *pid != 0)
                .collect();
        }
        room *= 2;
    }
}

/// Process `pid`, if it is still the one that started at `start`
/// ([`BsdInfo::start`]) and hasn't already exited. Read just before asking
/// it to end, so a pid handed to another process since is left alone; the
/// check narrows that window to the moments between it and the ask, which
/// nothing here can close.
fn seen_pid(pid: u32, start: (u64, u64)) -> Option<libc::pid_t> {
    // Pid 0 is no process to ask: to `kill` it names the caller's own
    // process group.
    if pid == 0 {
        return None;
    }
    let info = bsd_info_state(pid).ok()?;
    if info.start != start || info.status == ZOMBIE {
        return None;
    }
    libc::pid_t::try_from(pid).ok()
}

/// Asks the app that is process `pid` to quit, as its Quit menu item does
/// (`-[NSRunningApplication terminate]`): it gets to save, clear what it
/// copied and say no. Only if it is still the process that started at
/// `start` ([`BsdInfo::start`]): a pid handed to another app since is never
/// asked. Whether the request was sent; `false` for a process that isn't an
/// app Launch Services knows. That exact process, never another copy of the
/// app with the same bundle id.
pub fn request_quit_app(pid: u32, start: (u64, u64)) -> bool {
    let Some(pid) = seen_pid(pid, start) else {
        return false;
    };
    objc2::rc::autoreleasepool(|_| {
        objc2_app_kit::NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
            .is_some_and(|app| app.terminate())
    })
}

/// Sends `SIGTERM` to process `pid`, if it is still the one that started
/// at `start` ([`BsdInfo::start`]) and hasn't already exited: a pid handed
/// to another process since is never signalled. Whether the signal went.
pub fn terminate_pid(pid: u32, start: (u64, u64)) -> bool {
    let Some(pid) = seen_pid(pid, start) else {
        return false;
    };
    // SAFETY: `kill` takes a pid and a signal's number, and no memory.
    let sent = unsafe { libc::kill(pid, libc::SIGTERM) };
    sent == 0
}

/// `sysctl(mib)` into `out`, or, with `out` empty, the size it needs.
fn sysctl(mib: &[c_int], out: &mut [u8]) -> io::Result<usize> {
    let mut mib = mib.to_vec();
    let length = u32::try_from(mib.len()).map_err(io::Error::other)?;
    let mut size = out.len();
    let buffer = if out.is_empty() {
        std::ptr::null_mut()
    } else {
        out.as_mut_ptr().cast::<c_void>()
    };
    // SAFETY: `mib` holds `length` names; `buffer` is null (asking for the
    // size) or writable for `size` bytes, and `size` is a valid place for
    // the answer's length. Nothing new is set.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            length,
            buffer,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 {
        Ok(size)
    } else {
        Err(io::Error::last_os_error())
    }
}

unsafe extern "C" {
    /// `devname(3)`'s reentrant form, which `libc` doesn't declare on macOS.
    fn devname_r(dev: libc::dev_t, kind: libc::mode_t, buf: *mut c_char, len: c_int)
    -> *mut c_char;
}

/// The name in `/dev` of the character device `device` (a `dev_t`'s bits,
/// as `proc_bsdinfo.e_tdev` has them), `ttys004` say.
pub fn devname(device: u32) -> Option<String> {
    let mut buffer = [0 as c_char; 256];
    let length = c_int::try_from(buffer.len()).ok()?;
    let device = libc::dev_t::from_ne_bytes(device.to_ne_bytes());
    // SAFETY: `buffer` is writable for `length` bytes; `devname_r` writes a
    // NUL-terminated name into it, or returns null.
    let name = unsafe { devname_r(device, libc::S_IFCHR, buffer.as_mut_ptr(), length) };
    if name.is_null() {
        return None;
    }
    // SAFETY: a non-null answer is `buffer`, now holding a NUL-terminated
    // name; it is copied out before `buffer` goes away.
    let name = unsafe { CStr::from_ptr(name) };
    Some(name.to_string_lossy().into_owned())
}

/// A fixed C string field: its bytes up to the first NUL, as UTF-8 with
/// anything invalid replaced.
fn text(field: &[c_char]) -> String {
    let bytes: Vec<u8> = field.iter().map(|c| c.to_ne_bytes()[0]).collect();
    bytes_text(&bytes)
}

fn bytes_text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand-kept `kinfo_proc` offsets read this process right.
    #[test]
    fn kinfo_proc_reads_this_process() {
        let me = std::process::id();
        let kinfo = kinfo_proc(me).unwrap();
        let bsd = bsd_info(me).unwrap();
        assert_eq!(kinfo.pid, i32::try_from(me).unwrap());
        assert_eq!(u32::try_from(kinfo.ppid).unwrap(), bsd.ppid);
        // `p_comm` holds 16 bytes of the name, `pbi_comm` 15 and a NUL.
        assert!(!bsd.comm.is_empty() && kinfo.comm.starts_with(&bsd.comm));
        assert_eq!(kinfo.start, bsd.start);
        assert_ne!(kinfo.stat, ZOMBIE);
        assert_eq!(bsd.ppid, std::os::unix::process::parent_id());
    }

    /// launchd belongs to root: its BSD info is refused, its `kinfo_proc`
    /// isn't.
    #[test]
    fn launchd_is_read_through_sysctl() {
        let launchd = kinfo_proc(1).unwrap();
        assert_eq!((launchd.pid, launchd.ppid), (1, 0));
        assert_eq!(launchd.comm, "launchd");
        assert_eq!(path(1).as_deref(), Some("/sbin/launchd"));
    }

    #[test]
    fn this_process_has_its_path_and_arguments() {
        let me = std::process::id();
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(path(me).as_deref(), exe.to_str());
        let args = procargs2(me).unwrap();
        let argc = i32::from_ne_bytes(args[..4].try_into().unwrap());
        assert_eq!(usize::try_from(argc).unwrap(), std::env::args_os().count());
    }

    #[test]
    fn the_process_table_lists_this_process_and_launchd() {
        let all = pids();
        assert!(all.contains(&std::process::id()));
        assert!(all.contains(&1));
        assert!(!all.contains(&0));
    }

    #[test]
    fn argv_is_what_a_process_was_started_with() {
        let mine: Vec<String> = std::env::args().collect();
        assert_eq!(argv(std::process::id()), Some(mine));
        let mut child = std::process::Command::new("/bin/sleep")
            .args(["30", "", "--ask-host"])
            .spawn()
            .unwrap();
        // The child is `sleep` once it has exec'd; until then, this test.
        let wanted: Vec<String> = ["/bin/sleep", "30", "", "--ask-host"]
            .map(String::from)
            .to_vec();
        let mut got = None;
        for _ in 0..200 {
            got = argv(child.id());
            if got.as_ref() == Some(&wanted) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(got, Some(wanted));
        // Root's launchd keeps its arguments to itself; nobody has none.
        assert_eq!(argv(1), None);
        assert_eq!(argv(u32::MAX), None);
    }

    /// `SIGTERM` goes only to the process that started when the caller
    /// looked: a wrong start time (the pid reused) signals nothing.
    #[test]
    fn terminate_signals_only_the_process_that_was_seen() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = bsd_info(pid).unwrap().start;
        assert!(!terminate_pid(pid, (start.0 + 1, start.1)));
        assert_eq!(child.try_wait().unwrap(), None);
        assert!(terminate_pid(pid, start));
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
        // Exited and reaped: nothing left to signal.
        assert!(!terminate_pid(pid, start));
        assert!(!terminate_pid(u32::MAX, start));
    }

    /// A process that is no app has nothing to ask: no quit is sent.
    #[test]
    fn only_an_app_can_be_asked_to_quit() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let start = bsd_info(child.id()).unwrap().start;
        assert!(!request_quit_app(child.id(), start));
        assert!(!request_quit_app(u32::MAX, start));
        assert_eq!(child.try_wait().unwrap(), None);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The start-time proof gates both ways of ending a process: a pid whose
    /// process started at another time, or has exited, is nobody to ask.
    #[test]
    fn a_reused_or_exited_pid_is_not_the_process_that_was_seen() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = bsd_info(pid).unwrap().start;
        assert_eq!(seen_pid(pid, start), libc::pid_t::try_from(pid).ok());
        assert_eq!(seen_pid(pid, (start.0 + 1, start.1)), None);
        assert_eq!(seen_pid(pid, (start.0, start.1 + 1)), None);
        child.kill().unwrap();
        // Killed but not yet reaped: a zombie is not a process to ask.
        for _ in 0..200 {
            if bsd_info(pid).is_none_or(|info| info.status == ZOMBIE) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(seen_pid(pid, start), None);
        assert!(!request_quit_app(pid, start));
        child.wait().unwrap();
        assert_eq!(seen_pid(pid, start), None);
        assert_eq!(seen_pid(u32::MAX, start), None);
        // Pid 0 is never one, whatever start time comes with it: the
        // kernel's own, where that can be read.
        let kernel = bsd_info(0).map_or(start, |info| info.start);
        assert_eq!(seen_pid(0, kernel), None);
        assert!(!terminate_pid(0, kernel));
    }

    #[test]
    fn devname_names_a_character_device() {
        use std::os::unix::fs::MetadataExt;
        let null = std::fs::metadata("/dev/null").unwrap().rdev();
        let null = u32::from_ne_bytes(i32::try_from(null).unwrap().to_ne_bytes());
        assert_eq!(devname(null).as_deref(), Some("null"));
    }

    #[test]
    fn no_process_has_no_facts() {
        assert!(bsd_info(u32::MAX).is_none());
        assert_eq!(bsd_info_state(u32::MAX), Err(Absent::Gone));
        assert!(kinfo_proc(u32::MAX).is_none());
        assert!(path(u32::MAX).is_none());
    }

    /// A reaped child's pid is gone by the kernel's own answer: `ESRCH`,
    /// not a stale success or another user's `EPERM`.
    #[test]
    fn a_reaped_child_is_gone() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert_eq!(bsd_info_state(pid), Err(Absent::Gone));
        assert!(kinfo_proc(pid).is_none());
    }
}
