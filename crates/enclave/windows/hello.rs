//! Standalone Windows Hello helper (`deadbolt-hello.exe`).
//!
//! Compiled directly by `crates/enclave/build.rs` with zero third-party crates
//! and linked with `/DEPENDENTLOADFLAG:0x800 /HIGHENTROPYVA /DYNAMICBASE
//! /NXCOMPAT` (plus `/CETCOMPAT` on x86_64).
//!
//! # Process Mitigation Policy Rule
//!
//! The parent (`deadbolt.exe`) spawns this binary with `EXTENSION_POINT_DISABLE`,
//! `PROHIBIT_DYNAMIC_CODE`, `IMAGE_LOAD_NO_REMOTE`, and `IMAGE_LOAD_NO_LOW_LABEL`,
//! deliberately omitting `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` at
//! `CreateProcessW` time (which would reject our own unsigned / Anomaly-signed
//! image with `ERROR_INVALID_IMAGE_HASH (577)`). Statement #1 of `main()`
//! enables `SetProcessMitigationPolicy(ProcessSignaturePolicy, MicrosoftSignedOnly)`
//! BEFORE `RoInitialize` so every subsequent dynamic DLL load must be
//! Microsoft-signed.
//!
//! # Framing Protocol
//!
//! Stdin carries one request: `u32-le len` (`1..=65536`) followed by `len` bytes:
//! - `0x01`: `STATUS`
//! - `0x02`: `CREATE` (`u16-le name_len | name_utf8 | u32-le chal_len | challenge`)
//! - `0x03`: `OPEN_PUBKEY` (`u16-le name_len | name_utf8`) — non-interactive
//! - `0x04`: `SIGN` (`u16-le name_len | name_utf8 | u32-le chal_len | challenge`)
//! - `0x05`: `DELETE` (`u16-le name_len | name_utf8`)
//!
//! Stdout returns one response: `u32-le len | status_u8 | body...`
//! Status bytes: `0=OK`, `1=CANCELLED`, `2=NOT_FOUND`, `3=UNAVAILABLE`,
//! `4=INVALID_INPUT`, `5=FAILED`.

use core::ffi::c_void;
use core::ptr::{self, null, null_mut};
use core::sync::atomic::{Ordering, compiler_fence};
use std::io::{Read, Write};
use std::process::ExitCode;

const MAX_REQ_LEN: usize = 65_536;
const MAX_NAME_LEN: usize = 256;
const MAX_CHALLENGE_LEN: usize = 4_096;

const OP_STATUS: u8 = 0x01;
const OP_CREATE: u8 = 0x02;
const OP_OPEN_PUBKEY: u8 = 0x03;
const OP_SIGN: u8 = 0x04;
const OP_DELETE: u8 = 0x05;

const ST_OK: u8 = 0x00;
const ST_CANCELLED: u8 = 0x01;
const ST_NOT_FOUND: u8 = 0x02;
const ST_UNAVAILABLE: u8 = 0x03;
const ST_INVALID_INPUT: u8 = 0x04;
const ST_FAILED: u8 = 0x05;

const PROCESS_SIGNATURE_POLICY: i32 = 8;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

const SEM_FAILCRITICALERRORS: u32 = 0x0001;
const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;

const WER_FAULT_REPORTING_FLAG_NOHEAP: u32 = 1;
const WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE: u32 = 16;
const WER_FAULT_REPORTING_NO_UI: u32 = 32;
const WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH: u32 = 128;
const WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG: u32 = 256;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    fn SetErrorMode(u_mode: u32) -> u32;
    fn SetProcessMitigationPolicy(
        mitigation_policy: i32,
        lp_buffer: *const c_void,
        dw_length: usize,
    ) -> i32;
}

#[link(name = "wer")]
unsafe extern "system" {
    fn WerSetFlags(dw_flags: u32) -> i32;
}

/// Zeroizes a byte slice with volatile writes so the compiler cannot elide it.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized byte.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

struct WipeVec(Vec<u8>);

impl Drop for WipeVec {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Statement #1 of `main()`: restrict DLL search to System32, enable
/// `MicrosoftSignedOnly` BEFORE `RoInitialize` loads any WinRT DLLs, and
/// suppress crash dialogs/dumps. Fails closed (non-zero exit) if either
/// `SetDefaultDllDirectories` or `SetProcessMitigationPolicy` fails.
fn harden_early() -> Result<(), u8> {
    // SAFETY: `SetDefaultDllDirectories` takes a plain bitmask restricting
    // dynamic DLL loads to `%SystemRoot%\System32`.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(1);
    }

    // SAFETY: `SetProcessMitigationPolicy` takes a 4-byte flags struct
    // (`MicrosoftSignedOnly = 1`, bit 0 of `PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY`).
    let ms_only_flags: u32 = 1;
    if unsafe {
        SetProcessMitigationPolicy(
            PROCESS_SIGNATURE_POLICY,
            (&raw const ms_only_flags).cast::<c_void>(),
            core::mem::size_of::<u32>(),
        )
    } == 0
    {
        return Err(2);
    }

    let err_mode = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    // SAFETY: `SetErrorMode` accepts a plain bitmask.
    let prev = unsafe { SetErrorMode(err_mode) };
    // SAFETY: preserves host error-mode bits alongside our suppression bits.
    let _ = unsafe { SetErrorMode(prev | err_mode) };

    let wer = WER_FAULT_REPORTING_NO_UI
        | WER_FAULT_REPORTING_FLAG_NOHEAP
        | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG;
    // SAFETY: `WerSetFlags` takes a plain bitmask.
    let _ = unsafe { WerSetFlags(wer) };
    Ok(())
}

enum Request {
    Status,
    Create { name: String, challenge: WipeVec },
    OpenPubkey { name: String },
    Sign { name: String, challenge: WipeVec },
    Delete { name: String },
}

fn read_request() -> Result<Request, (u8, &'static str)> {
    let mut stdin = std::io::stdin().lock();
    let mut len_buf = [0u8; 4];
    stdin
        .read_exact(&mut len_buf)
        .map_err(|_| (ST_INVALID_INPUT, "missing request length"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_REQ_LEN {
        return Err((ST_INVALID_INPUT, "request length out of range"));
    }
    let mut payload = WipeVec(vec![0u8; len]);
    stdin
        .read_exact(&mut payload.0)
        .map_err(|_| (ST_INVALID_INPUT, "truncated request payload"))?;
    parse_request(&payload.0)
}

fn take_name(rest: &mut &[u8]) -> Result<String, (u8, &'static str)> {
    if rest.len() < 2 {
        return Err((ST_INVALID_INPUT, "missing credential name length"));
    }
    let nlen = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    *rest = &rest[2..];
    if nlen == 0 || nlen > MAX_NAME_LEN || rest.len() < nlen {
        return Err((ST_INVALID_INPUT, "invalid credential name"));
    }
    let name = std::str::from_utf8(&rest[..nlen])
        .map_err(|_| (ST_INVALID_INPUT, "credential name is not UTF-8"))?
        .to_owned();
    if name.bytes().any(|b| b == 0) {
        return Err((ST_INVALID_INPUT, "credential name contains NUL"));
    }
    *rest = &rest[nlen..];
    Ok(name)
}

fn take_challenge(rest: &mut &[u8]) -> Result<WipeVec, (u8, &'static str)> {
    if rest.len() < 4 {
        return Err((ST_INVALID_INPUT, "missing challenge length"));
    }
    let clen = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    *rest = &rest[4..];
    if clen == 0 || clen > MAX_CHALLENGE_LEN || rest.len() != clen {
        return Err((ST_INVALID_INPUT, "invalid challenge length"));
    }
    Ok(WipeVec(rest.to_vec()))
}

fn parse_request(payload: &[u8]) -> Result<Request, (u8, &'static str)> {
    let (&op, mut rest) = payload
        .split_first()
        .ok_or((ST_INVALID_INPUT, "empty request"))?;
    match op {
        OP_STATUS => {
            if !rest.is_empty() {
                return Err((ST_INVALID_INPUT, "trailing bytes in STATUS"));
            }
            Ok(Request::Status)
        }
        OP_CREATE => {
            let name = take_name(&mut rest)?;
            let challenge = take_challenge(&mut rest)?;
            Ok(Request::Create { name, challenge })
        }
        OP_OPEN_PUBKEY => {
            let name = take_name(&mut rest)?;
            if !rest.is_empty() {
                return Err((ST_INVALID_INPUT, "trailing bytes in OPEN_PUBKEY"));
            }
            Ok(Request::OpenPubkey { name })
        }
        OP_SIGN => {
            let name = take_name(&mut rest)?;
            let challenge = take_challenge(&mut rest)?;
            Ok(Request::Sign { name, challenge })
        }
        OP_DELETE => {
            let name = take_name(&mut rest)?;
            if !rest.is_empty() {
                return Err((ST_INVALID_INPUT, "trailing bytes in DELETE"));
            }
            Ok(Request::Delete { name })
        }
        _ => Err((ST_INVALID_INPUT, "unknown op")),
    }
}

fn write_response(status: u8, body: &[u8]) {
    let total = match u32::try_from(1usize.saturating_add(body.len())) {
        Ok(n) => n,
        Err(_) => return,
    };
    let mut out = WipeVec(Vec::with_capacity(4 + 1 + body.len()));
    out.0.extend_from_slice(&total.to_le_bytes());
    out.0.push(status);
    out.0.extend_from_slice(body);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&out.0);
    let _ = stdout.flush();
}

fn write_err(status: u8, msg: &str) {
    let bounded = &msg.as_bytes()[..msg.len().min(256)];
    write_response(status, bounded);
}

fn main() -> ExitCode {
    // Statement #1: restrict DLL search to System32 and enable MicrosoftSignedOnly
    // BEFORE RoInitialize or any dynamic DLL load; fail closed if either fails.
    if let Err(code) = harden_early() {
        return ExitCode::from(code);
    }

    #[cfg(not(deadbolt_test))]
    {
        if std::env::args_os().nth(1).is_some() {
            write_err(ST_INVALID_INPUT, "unexpected arguments");
            return ExitCode::SUCCESS;
        }
    }

    let req = match read_request() {
        Ok(r) => r,
        Err((st, msg)) => {
            write_err(st, msg);
            return ExitCode::SUCCESS;
        }
    };

    #[cfg(not(deadbolt_test))]
    let outcome = winrt::handle(req);
    #[cfg(deadbolt_test)]
    let outcome = sim::handle(req);

    match outcome {
        Ok(body) => write_response(ST_OK, &body.0),
        Err((st, msg)) => write_err(st, &msg),
    }
    ExitCode::SUCCESS
}

#[cfg(not(deadbolt_test))]
mod winrt;

#[cfg(deadbolt_test)]
mod sim;
