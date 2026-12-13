//! Windows Named Pipe peer identity, process verification, and path
//! normalization. All Win32 FFI lives in `deadbolt-os`; this module contains
//! zero `unsafe` code.

use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::{Path, PathBuf};

use deadbolt_os::process::{
    Absent, command_line, creation_time, image_path_win32, is_alive, open_process_limited,
    parent_pid, process_facts_state, process_user_sid_bytes,
};
use deadbolt_proto::daemon::Ancestor;

use super::ancestry::{Facts, collect_ancestry, filetime_to_unix_secs};
use super::{Accepted, Peer, Process};

/// Extracts the server process identity behind a client-side Named Pipe handle
/// via `GetNamedPipeServerProcessId`, `OpenProcess`, `GetProcessTimes`, and
/// `OpenProcessToken(TokenUser)`.
///
/// Re-verifies `GetNamedPipeServerProcessId` after opening the process handle
/// so PID reuse cannot swap the identity between calls.
pub fn peer_of_server(pipe: &impl AsHandle) -> io::Result<Peer> {
    let borrowed = pipe.as_handle();
    let pid = deadbolt_os::net::pipe_server_pid(borrowed)?;
    let proc_handle = open_process_limited(pid).map_err(|absent| match absent {
        Absent::Gone => io::Error::new(io::ErrorKind::NotFound, "pipe server process exited"),
        Absent::Unreadable => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe server process is not accessible",
        ),
    })?;
    let proc_borrowed = proc_handle.as_handle();
    if !is_alive(proc_borrowed) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pipe server process exited",
        ));
    }
    let created = creation_time(proc_borrowed)?;
    if deadbolt_os::net::pipe_server_pid(borrowed)? != pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe server pid changed during verification",
        ));
    }
    let server_sid = process_user_sid_bytes(proc_borrowed)?;
    let self_sid = deadbolt_os::fs::current_user_sid_bytes()?;
    let same_user = server_sid == self_sid;
    let sid_hash = *blake3::hash(&server_sid).as_bytes();
    Ok(Peer {
        pid,
        uid: None,
        sid_hash: Some(sid_hash),
        same_user,
        token: None,
        pid_version: Some(created),
    })
}

/// Extracts the client process identity behind a server-side Named Pipe handle
/// via `GetNamedPipeClientProcessId` and `pipe_client_identity` (which enforces
/// Medium+ integrity level and extracts the impersonated client's `TokenUser`
/// SID), plus the client's 64-bit `FILETIME` creation timestamp.
///
/// Win32 requires the server to read at least one byte from the pipe before
/// `ImpersonateNamedPipeClient` succeeds.
pub fn peer_of_client(pipe: &impl AsHandle) -> io::Result<Peer> {
    let borrowed = pipe.as_handle();
    let pid = deadbolt_os::net::pipe_client_pid(borrowed)?;
    let identity = deadbolt_os::net::pipe_client_identity(borrowed)?;
    let self_sid = deadbolt_os::fs::current_user_sid_bytes()?;
    let same_user = identity.sid == self_sid;
    let sid_hash = *blake3::hash(&identity.sid).as_bytes();

    let created = match open_process_limited(pid) {
        Ok(proc_handle) => {
            let proc_borrowed = proc_handle.as_handle();
            if !is_alive(proc_borrowed) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "pipe client process exited",
                ));
            }
            creation_time(proc_borrowed)?
        }
        Err(Absent::Gone) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "pipe client process exited",
            ));
        }
        Err(Absent::Unreadable) => {
            let facts = process_facts_state(pid).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pipe client process facts unavailable",
                )
            })?;
            if !facts.alive {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "pipe client process exited",
                ));
            }
            facts.create_time
        }
    };

    if deadbolt_os::net::pipe_client_pid(borrowed)? != pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe client pid changed during verification",
        ));
    }

    Ok(Peer {
        pid,
        uid: None,
        sid_hash: Some(sid_hash),
        same_user,
        token: None,
        pid_version: Some(created),
    })
}

/// Checks that the server behind client-side Named Pipe `pipe` runs as the
/// current user and is Deadbolt's daemon:
///
/// - When `DEADBOLT_WIN_SIGNER_SHA256` pins are compiled in (release builds),
///   verifies the live server executable via handle-pinned offline Authenticode
///   (`deadbolt_os::code::verify_process_image`), NEVER falling back on bad
///   signatures or wrong signers.
/// - In unsigned dev builds ONLY (no pins compiled in), verifies the live
///   `QueryFullProcessImageNameW` matches `expected` (canonical) AND its
///   on-disk `blake3` digest matches `expected`'s.
pub(super) fn check_server(pipe: &impl AsHandle, expected: &Path) -> Result<Accepted, String> {
    let borrowed = pipe.as_handle();
    let peer =
        peer_of_server(pipe).map_err(|e| format!("reading the daemon's credentials: {e}"))?;
    if !peer.is_same_user() {
        return Err(format!(
            "the daemon (pid {}) runs as another user",
            peer.pid
        ));
    }
    let proc_handle = open_process_limited(peer.pid)
        .map_err(|_| format!("the daemon (pid {}) is not accessible", peer.pid))?;
    let proc_borrowed = proc_handle.as_handle();
    if !is_alive(proc_borrowed) || creation_time(proc_borrowed).ok() != peer.pid_version {
        return Err(format!("the daemon (pid {}) exited", peer.pid));
    }
    if deadbolt_os::net::pipe_server_pid(borrowed).ok() != Some(peer.pid) {
        return Err(format!(
            "the daemon (pid {}) changed during check",
            peer.pid
        ));
    }
    let pins = super::win_signer_pins();
    check_process(proc_borrowed, peer.pid, expected, &pins)
}

/// Verifies an already-pinned server process handle against `expected` and
/// `pins`. Extracted so unit tests can exercise both pinned Authenticode
/// rejection and unsigned dev verification directly.
pub(super) fn check_process(
    proc_handle: BorrowedHandle<'_>,
    pid: u32,
    expected: &Path,
    pins: &[[u8; 32]],
) -> Result<Accepted, String> {
    let expected_canon = expected
        .canonicalize()
        .map_err(|e| format!("locating {}: {e}", expected.display()))?;

    if !pins.is_empty() {
        deadbolt_os::code::verify_process_image(proc_handle, pins).map_err(|e| {
            format!(
                "the daemon (pid {pid}) failed Authenticode verification: {e}; run `deadbolt debug daemon stop`"
            )
        })?;
        let running = image_path_win32(proc_handle)
            .map_err(|e| format!("reading the daemon's (pid {pid}) image path: {e}"))?;
        return Ok(if same_path(&running, &expected_canon) {
            Accepted::Expected
        } else {
            Accepted::Elsewhere
        });
    }

    // Unsigned dev build ONLY: require live image path == canonical expected
    // path AND matching on-disk BLAKE3 digest.
    let running = image_path_win32(proc_handle)
        .map_err(|e| format!("reading the daemon's (pid {pid}) image path: {e}"))?;
    if !same_path(&running, &expected_canon) {
        return Err(format!(
            "the daemon (pid {pid}) runs {}, not {}: stop that daemon and start Deadbolt from {} again",
            running.display(),
            expected_canon.display(),
            expected_canon.display()
        ));
    }
    let running_hash = hash_file_no_follow(&running)
        .map_err(|e| format!("hashing running daemon {}: {e}", running.display()))?;
    let expected_hash = hash_file_no_follow(&expected_canon)
        .map_err(|e| format!("hashing expected daemon {}: {e}", expected_canon.display()))?;
    if !is_alive(proc_handle) {
        return Err(format!("the daemon (pid {pid}) exited"));
    }
    let running_after = image_path_win32(proc_handle)
        .map_err(|e| format!("re-checking the daemon's (pid {pid}) image path: {e}"))?;
    if !same_path(&running_after, &expected_canon) {
        return Err(format!(
            "the daemon (pid {pid}) image path changed during verification"
        ));
    }
    if running_hash != expected_hash {
        return Err(format!(
            "the daemon (pid {pid}) binary digest does not match {}",
            expected_canon.display()
        ));
    }
    Ok(Accepted::Expected)
}

fn hash_file_no_follow(path: &Path) -> io::Result<blake3::Hash> {
    let mut file = deadbolt_os::fs::open_read_no_follow(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Normalizes a Windows path for store-suffix hashing and equality comparisons:
/// - Replaces `/` with `\`.
/// - Strips a non-UNC `\\?\` prefix (keeping `\\?\UNC\...`).
/// - Strips trailing `\` (preserving root `\` and drive roots `X:\`).
/// - Uppercase-folds UTF-16 code units (preserving unpaired surrogates).
pub(crate) fn normalize_path_u16(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .map(|u| {
            if u == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                u
            }
        })
        .collect();

    const EXTENDED: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if wide.starts_with(&EXTENDED) {
        let is_unc = wide.len() >= 8
            && (wide[4] == u16::from(b'U') || wide[4] == u16::from(b'u'))
            && (wide[5] == u16::from(b'N') || wide[5] == u16::from(b'n'))
            && (wide[6] == u16::from(b'C') || wide[6] == u16::from(b'c'))
            && wide[7] == u16::from(b'\\');
        if !is_unc {
            wide.drain(..4);
        }
    }

    while wide.len() > 1 && wide.last() == Some(&u16::from(b'\\')) {
        if wide.len() == 3
            && wide[1] == u16::from(b':')
            && u8::try_from(wide[0]).is_ok_and(|b| b.is_ascii_alphabetic())
        {
            break;
        }
        wide.pop();
    }

    let mut folded = Vec::with_capacity(wide.len());
    for decoded in char::decode_utf16(wide) {
        match decoded {
            Ok(ch) => {
                for upper in ch.to_uppercase() {
                    let mut buf = [0u16; 2];
                    folded.extend_from_slice(upper.encode_utf16(&mut buf));
                }
            }
            Err(unpaired) => folded.push(unpaired.unpaired_surrogate()),
        }
    }
    folded
}

/// Whether two Windows paths refer to the same normalized location.
pub fn same_path(a: &Path, b: &Path) -> bool {
    normalize_path_u16(a) == normalize_path_u16(b)
}

/// Identified Windows client process, collected from a live pinned process
/// handle verified against the peer's creation timestamp.
#[derive(Debug, Clone)]
pub struct IdentifiedPeer {
    pub process: Process,
    pub exe: Option<PathBuf>,
    /// `true` ONLY when compiled-in `DEADBOLT_WIN_SIGNER_SHA256` pins exist
    /// and handle-pinned offline Authenticode verification succeeded.
    pub authenticode_verified: bool,
    /// Lowercase hex SHA-256 thumbprint of the verified Authenticode leaf cert.
    pub signer_hex: Option<String>,
}

/// Parses a Windows command line string using standard Win32
/// `CommandLineToArgvW` quoting/escaping rules (pure Rust, zero unsafe).
pub fn parse_command_line(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;
    let n = chars.len();
    while i < n {
        while i < n && matches!(chars[i], ' ' | '\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while i < n {
            let c = chars[i];
            if !in_quotes && matches!(c, ' ' | '\t') {
                break;
            }
            if c == '\\' {
                let mut slashes = 0usize;
                while i < n && chars[i] == '\\' {
                    slashes += 1;
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    for _ in 0..(slashes / 2) {
                        arg.push('\\');
                    }
                    if slashes % 2 == 1 {
                        arg.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                    i += 1;
                } else {
                    for _ in 0..slashes {
                        arg.push('\\');
                    }
                }
            } else if c == '"' {
                if in_quotes && i + 1 < n && chars[i + 1] == '"' {
                    arg.push('"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                }
            } else {
                arg.push(c);
                i += 1;
            }
        }
        args.push(arg);
    }
    args
}

/// Inspects a verified Windows Named Pipe client `peer` for caller
/// classification: live Win32 image path, command-line arguments, upward
/// ancestry, and (when `DEADBOLT_WIN_SIGNER_SHA256` pins are compiled in)
/// handle-pinned offline Authenticode verification.
pub fn identify(peer: Peer) -> Option<IdentifiedPeer> {
    let handle = open_process_limited(peer.pid).ok()?;
    let borrowed = handle.as_handle();
    if !is_alive(borrowed) {
        return None;
    }
    let created = creation_time(borrowed).ok()?;
    if peer.pid_version.is_some_and(|expected| expected != created) {
        return None;
    }
    let exe_path = image_path_win32(borrowed).ok();
    let ppid = parent_pid(borrowed).ok();
    let args = command_line(borrowed)
        .ok()
        .map(|raw| parse_command_line(&raw))
        .unwrap_or_default();
    let (ancestry, ancestry_complete) = match ppid {
        Some(parent) => collect_ancestry(
            peer.pid,
            parent,
            (created, 0),
            64,
            |pid| {
                let facts = process_facts_state(pid).ok()?;
                if !facts.alive {
                    return None;
                }
                let path = facts
                    .win32_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned());
                let name = facts
                    .image_name
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        facts
                            .win32_path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .map(|n| n.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| format!("pid {pid}"));
                Some((
                    Ancestor { pid, name, path },
                    Facts {
                        ppid: facts.ppid,
                        start: (facts.create_time, 0),
                    },
                ))
            },
            |_, _, _| None,
        ),
        None => (Vec::new(), false),
    };

    let pins = super::win_signer_pins();
    let (authenticode_verified, signer_hex) = if !pins.is_empty() {
        match deadbolt_os::code::verify_process_image(borrowed, &pins) {
            Ok(info) => (
                true,
                Some(data_encoding::HEXLOWER.encode(&info.leaf_sha256)),
            ),
            Err(_) => (false, None),
        }
    } else {
        (false, None)
    };

    // Re-verify process liveness & creation time so PID reuse cannot spoof facts.
    if !is_alive(borrowed) || creation_time(borrowed).ok() != Some(created) {
        return None;
    }

    let exe_str = exe_path.as_ref().map(|p| p.to_string_lossy().into_owned());
    Some(IdentifiedPeer {
        process: Process {
            ppid,
            started: filetime_to_unix_secs(created),
            tty: None,
            session_started: None,
            args,
            ancestry,
            ancestry_complete,
            exe: exe_str,
        },
        exe: exe_path,
        authenticode_verified,
        signer_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_normalization_handles_separators_prefixes_trailing_and_case() {
        assert!(same_path(
            Path::new(r"C:\Users\Alice\Deadbolt\"),
            Path::new(r"\\?\c:/users/alice/deadbolt///")
        ));
        assert!(same_path(Path::new(r"C:\"), Path::new(r"\\?\c:/")));
        // UNC extended prefix is preserved rather than stripped to `UNC\...`.
        assert!(same_path(
            Path::new(r"\\?\UNC\server\share\vault\"),
            Path::new(r"\\?\unc\SERVER\Share\VAULT")
        ));
        assert!(!same_path(
            Path::new(r"\\?\UNC\server\share\vault"),
            Path::new(r"UNC\server\share\vault")
        ));
    }

    #[test]
    fn check_process_accepts_self_unsigned_rejects_wrong_path_and_never_falls_back_when_pinned() {
        let me_pid = std::process::id();
        let me_handle = open_process_limited(me_pid).unwrap();
        let me_exe = std::env::current_exe().unwrap();

        // Unsigned dev mode: matching exe passes.
        assert_eq!(
            check_process(me_handle.as_handle(), me_pid, &me_exe, &[]).unwrap(),
            Accepted::Expected
        );

        // Unsigned dev mode: a different binary (even a byte-for-byte copy) fails.
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy.exe");
        std::fs::copy(&me_exe, &copy).unwrap();
        let err = check_process(me_handle.as_handle(), me_pid, &copy, &[]).unwrap_err();
        assert!(err.contains("runs "), "{err}");

        // Pinned mode: unsigned test binary MUST fail closed and never fall back.
        let pin = [0x42u8; 32];
        let err = check_process(me_handle.as_handle(), me_pid, &me_exe, &[pin]).unwrap_err();
        assert!(err.contains("Authenticode"), "{err}");
    }
}
