//! macOS Secure Enclave helper (`deadbolt-enclave`) subprocess bridge.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::disk::Zeroizing;
use crate::lock;
use anyhow::{Context, Result, anyhow, bail};

use super::{BiometricStatus, CancelHandle, PROBE_TIMEOUT, SlotMode, UnlockError};

const EXIT_CANCELLED: i32 = 10;
const EXIT_UNAVAILABLE: i32 = 11;
const EXIT_INVALIDATED: i32 = 12;
const EXIT_INVALID_INPUT: i32 = 13;

/// Ensures a spawned `deadbolt-enclave` child process is killed and reaped
/// on drop (stdin error, timeout, cancellation, or daemon shutdown) so no
/// zombie process or orphaned Touch ID dialog ever outlives the call.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let mut child = self
            .0
            .take()
            .ok_or_else(|| std::io::Error::other("child already taken"))?;
        child.wait()
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Resolves the `deadbolt-enclave` helper binary and verifies its pinned
/// SHA-256 digest before execution.
///
/// In production builds (`cfg(not(test))`), only `deadbolt-enclave` next to
/// the running `deadbolt` executable (`Deadbolt.app/Contents/Helpers/`) is
/// accepted; build-machine paths are never consulted.
pub(super) fn verified_helper_path() -> Result<PathBuf> {
    #[cfg(not(test))]
    let (candidate, expected_sha) = {
        let exe = crate::caller::own_exe().context("locating current executable")?;
        let dir = exe
            .parent()
            .ok_or_else(|| anyhow!("executable has no parent directory"))?;
        (dir.join("deadbolt-enclave"), deadbolt_enclave::SHA256)
    };

    #[cfg(test)]
    let (candidate, expected_sha) = (
        PathBuf::from(deadbolt_enclave::TEST_BIN),
        deadbolt_enclave::TEST_SHA256,
    );

    if let Err(err) = verify_helper_at(&candidate, expected_sha) {
        if !super::WARNED_HELPER.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!("Touch ID helper verification failed: {err:#}");
        }
        return Err(err);
    }
    Ok(candidate)
}

pub(super) fn verify_helper_at(path: &Path, expected_hex: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // ctime (including nanoseconds) is kernel-controlled. Keep the
    // verified fd open too, so its inode cannot be recycled under us.
    type Stamp = (u64, u64, u64, i64, i64, i64, i64);
    static VERIFIED: std::sync::Mutex<Option<(std::fs::File, Stamp, String)>> =
        std::sync::Mutex::new(None);
    let stamp = |m: std::fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.size(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    if expected_hex.len() != 64 {
        bail!("Touch ID helper was not compiled into this build");
    }
    let mut cached = lock(&VERIFIED);
    let meta = std::fs::metadata(path)
        .map_err(|_| anyhow!(deadbolt_client::peer::missing_helper(path)))?;
    if !meta.is_file() {
        bail!(deadbolt_client::peer::missing_helper(path));
    }
    let seen = stamp(meta);
    if cached
        .as_ref()
        .is_some_and(|(_, old, digest)| *old == seen && digest == expected_hex)
    {
        return Ok(());
    }
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    if stamp(file.metadata()?) == seen {
        file.read_to_end(&mut bytes)?;
        if deadbolt_enclave::matches_current_arch(&bytes, expected_hex)
            && stamp(file.metadata()?) == seen
            && stamp(std::fs::metadata(path)?) == seen
        {
            *cached = Some((file, seen, expected_hex.into()));
            return Ok(());
        }
    }
    bail!(
        "Touch ID helper at {} failed SHA-256 verification",
        path.display()
    )
}

pub fn status() -> Result<BiometricStatus> {
    let child = Command::new(verified_helper_path()?)
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning deadbolt-enclave status")?;
    let cancel = CancelHandle::default();
    let (exit, stdout, stderr) = wait_with_timeout(child, &cancel, PROBE_TIMEOUT)
        .map_err(|e| anyhow!("deadbolt-enclave status failed: {e}"))?;
    if !exit.success() {
        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
        bail!("deadbolt-enclave status exited with {exit}: {stderr}");
    }
    let text = String::from_utf8_lossy(&stdout);
    let mut status = BiometricStatus::default();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("enclave=") {
            status.enclave = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("biometrics=") {
            status.biometrics = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("console_unlocked=") {
            status.console_unlocked = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("boot_uuid=") {
            status.boot_uuid = parse_hex16(v.trim());
        }
    }
    Ok(status)
}

pub fn group_container(group: &str) -> Result<Option<PathBuf>> {
    let Ok(exe) = crate::caller::own_exe() else {
        return Ok(None);
    };
    let mut cmd = Command::new(verified_helper_path()?);
    cmd.args(["group-container", group]);
    cmd.arg(exe);
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning deadbolt-enclave group-container")?;
    let cancel = CancelHandle::default();
    let (exit, stdout, stderr) = wait_with_timeout(child, &cancel, PROBE_TIMEOUT)
        .map_err(|e| anyhow!("deadbolt-enclave group-container failed: {e}"))?;
    if exit.success() {
        let path = String::from_utf8(stdout).context("App Group container path is not UTF-8")?;
        let path = path.trim();
        if path.is_empty() {
            return Ok(None);
        }
        return Ok(Some(PathBuf::from(path)));
    }
    if exit.code() == Some(EXIT_UNAVAILABLE) {
        return Ok(None);
    }
    let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
    bail!("deadbolt-enclave group-container exited with {exit}: {stderr}")
}

fn parse_hex16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn seal(
    key: &[u8; 32],
    header_aad: &[u8],
    mode: SlotMode,
    require_biometry: bool,
) -> Result<Vec<u8>, UnlockError> {
    let mut cmd =
        Command::new(verified_helper_path().map_err(|e| UnlockError::Unavailable(e.to_string()))?);
    cmd.args(["seal", "--mode", mode.cli_name()]);
    #[cfg(test)]
    if mode == SlotMode::Biometry && !require_biometry {
        cmd.arg("--no-biometry");
    }
    #[cfg(not(test))]
    let _ = require_biometry;

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning deadbolt-enclave seal")?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("opening helper stdin"))?;
        let mut payload = Zeroizing::new(Vec::with_capacity(32 + header_aad.len()));
        payload.extend_from_slice(key);
        payload.extend_from_slice(header_aad);
        if let Err(err) = stdin.write_all(&payload) {
            drop(stdin);
            let _guard = ChildGuard::new(child);
            return Err(UnlockError::Other(
                anyhow!(err).context("writing key to deadbolt-enclave"),
            ));
        }
    }

    let cancel = CancelHandle::default();
    let (exit, stdout, stderr) = wait_with_timeout(child, &cancel, PROBE_TIMEOUT)?;
    let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
    if !exit.success() {
        return Err(match exit.code() {
            Some(EXIT_CANCELLED) => UnlockError::Cancelled,
            Some(EXIT_UNAVAILABLE) => UnlockError::Unavailable(stderr),
            Some(EXIT_INVALIDATED | EXIT_INVALID_INPUT) => UnlockError::Invalidated(stderr),
            _ => UnlockError::Other(anyhow!("deadbolt-enclave seal failed ({exit}): {stderr}")),
        });
    }
    Ok(stdout)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper passes policy, timeout, and cancellation to deadbolt-enclave"
)]
pub fn unseal(
    header_aad: &[u8],
    enclave_blob: &[u8],
    mode: SlotMode,
    require_biometry: bool,
    interactive: bool,
    sleep_ms: u32,
    reason: &str,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    if enclave_blob.len() < 4 {
        return Err(UnlockError::Invalidated(
            "Secure Enclave payload too short".into(),
        ));
    }
    let aad_len = u16::try_from(header_aad.len())
        .map_err(|_| UnlockError::Invalidated("header AAD too large".into()))?;

    let mut cmd =
        Command::new(verified_helper_path().map_err(|e| UnlockError::Unavailable(e.to_string()))?);
    cmd.args(["unseal", "--mode", mode.cli_name()]);
    if !interactive {
        cmd.arg("--non-interactive");
    }
    #[cfg(test)]
    {
        if mode == SlotMode::Biometry && !require_biometry {
            cmd.arg("--no-biometry");
        }
        if sleep_ms > 0 {
            cmd.args(["--sleep-ms", &sleep_ms.to_string()]);
        }
    }
    #[cfg(not(test))]
    let _ = (require_biometry, sleep_ms);

    if !reason.is_empty() {
        cmd.args(["--reason", reason]);
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning deadbolt-enclave unseal")?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing helper stdin"))?;
        let mut input = Vec::with_capacity(2 + header_aad.len() + enclave_blob.len());
        input.extend_from_slice(&aad_len.to_le_bytes());
        input.extend_from_slice(header_aad);
        input.extend_from_slice(enclave_blob);
        if let Err(err) = stdin.write_all(&input) {
            drop(stdin);
            let _guard = ChildGuard::new(child);
            return Err(UnlockError::Other(
                anyhow!(err).context("writing token to deadbolt-enclave"),
            ));
        }
    }

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("missing helper stdout"))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("missing helper stderr"))?;
    let mut guard = ChildGuard::new(child);

    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        // Read directly into a fixed zeroizing buffer so plaintext key bytes
        // never land in a reallocating Vec.
        let mut key = Zeroizing::new([0u8; 32]);
        let mut key_filled = 0usize;
        while key_filled < key.len() {
            match stdout.read(&mut key[key_filled..]) {
                Ok(0) => break,
                Ok(n) => key_filled += n,
                Err(err) => {
                    drop(tx.send(Err(anyhow!(err).context("reading deadbolt-enclave stdout"))));
                    return;
                }
            }
        }
        let mut extra = [0u8; 1];
        let has_extra = stdout.read(&mut extra).unwrap_or(0) > 0;
        let mut stderr_bytes = Vec::new();
        drop(stderr_pipe.read_to_end(&mut stderr_bytes));
        drop(tx.send(Ok((key, key_filled, has_extra, stderr_bytes))));
    });

    let deadline = Instant::now() + timeout;
    let outcome = loop {
        if let Ok(res) = rx.try_recv() {
            break res;
        }
        if cancel.is_cancelled() {
            guard.kill_and_reap();
            drop(reader.join());
            return Err(UnlockError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            guard.kill_and_reap();
            drop(reader.join());
            return Err(UnlockError::TimedOut);
        }
        let wait_for = (deadline - now).min(Duration::from_millis(25));
        let cguard = lock(&cancel.cancelled);
        if *cguard {
            drop(cguard);
            guard.kill_and_reap();
            drop(reader.join());
            return Err(UnlockError::Cancelled);
        }
        drop(cancel.cv.wait_timeout(cguard, wait_for));
    };

    drop(reader.join());
    let (key, key_filled, has_extra, stderr_bytes) = outcome?;
    let exit_status = guard.wait().context("waiting for deadbolt-enclave")?;
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

    if !exit_status.success() {
        return Err(match exit_status.code() {
            Some(EXIT_CANCELLED) => UnlockError::Cancelled,
            Some(EXIT_UNAVAILABLE) => UnlockError::Unavailable(stderr),
            Some(EXIT_INVALIDATED | EXIT_INVALID_INPUT) => UnlockError::Invalidated(stderr),
            _ => UnlockError::Other(anyhow!(
                "deadbolt-enclave unseal failed ({exit_status}): {stderr}"
            )),
        });
    }

    if key_filled != 32 || has_extra {
        return Err(UnlockError::Invalidated(format!(
            "unexpected biometric key length (read {key_filled} bytes)"
        )));
    }

    Ok(key)
}

fn wait_with_timeout(
    mut child: Child,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), UnlockError> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("missing helper stdout"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("missing helper stderr"))?;
    let mut guard = ChildGuard::new(child);

    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let out_res = stdout.read_to_end(&mut out);
        drop(stderr.read_to_end(&mut err));
        drop(tx.send(out_res.map(|_| (out, err))));
    });

    let deadline = Instant::now() + timeout;
    let (out, err) = loop {
        if let Ok(res) = rx.try_recv() {
            break res.context("reading deadbolt-enclave output")?;
        }
        if cancel.is_cancelled() {
            guard.kill_and_reap();
            drop(reader.join());
            return Err(UnlockError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            guard.kill_and_reap();
            drop(reader.join());
            return Err(UnlockError::Unavailable("Touch ID helper timed out".into()));
        }
        let wait_for = (deadline - now).min(Duration::from_millis(25));
        let cguard = lock(&cancel.cancelled);
        drop(cancel.cv.wait_timeout(cguard, wait_for));
    };
    drop(reader.join());
    let status = guard.wait().context("waiting for deadbolt-enclave")?;
    Ok((status, out, err))
}
