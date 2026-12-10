//! `deadbolt debug`: what an operator needs to see without a debugger: the
//! daemon's own view of itself, the end of its log, and where traces go.
//!
//! Everything printed here is either the daemon's status or a file's size and
//! path. Nothing reads a value anyone stored: no item, field, passphrase,
//! username or URL.

use std::fmt::Write as _;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};
use deadbolt_client::{log, telemetry};

use crate::client;
use crate::config::{self, Config};
use crate::paths::Paths;
use crate::protocol::{Status, VaultInfo};
use crate::{TelemetryCommand, duration_words};

/// How much of a log a tail reads from its end: thousands of lines, never
/// the whole of a rotated 8 MiB file.
const TAIL_BYTES: u64 = 128 * 1024;

/// `deadbolt debug approve`: watches as the app, and answers the next
/// `count` approval cards, allowing each once (or denying), printing each
/// card as a JSON line first. For tests: a release daemon takes answers
/// only from Deadbolt's app.
pub(crate) async fn approve(paths: &Paths, deny: bool, count: usize, choose: usize) -> Result<()> {
    use crate::protocol::{AskDecision, Change, Command};
    client::ensure_running(paths).await?;
    let mut changes = deadbolt_client::watch(paths, true).await?;
    // Watching now: a card asked for from here on reaches this.
    println!("{}", serde_json::json!({ "watching": true }));
    std::io::stdout().flush()?;
    let mut answered = 0;
    while answered < count {
        let Some(change) = changes.next().await? else {
            anyhow::bail!("the daemon stopped");
        };
        let Change::Ask { prompt } = change else {
            continue;
        };
        println!("{}", serde_json::to_string(&prompt)?);
        std::io::stdout().flush()?;
        if !deny && prompt.locked {
            continue;
        }
        let decision = if deny {
            AskDecision::Deny
        } else {
            AskDecision::AllowOnce
        };
        let chosen = if deny || prompt.candidates.is_empty() {
            Vec::new()
        } else {
            let cand = prompt.candidates.get(choose).ok_or_else(|| {
                anyhow::anyhow!(
                    "--choose {choose} out of range for {} candidates",
                    prompt.candidates.len()
                )
            })?;
            vec![cand.target.clone()]
        };
        client::simple(
            paths,
            Command::AskDecide {
                id: prompt.id.clone(),
                decision,
                chosen,
            },
        )
        .await?;
        answered += 1;
    }
    Ok(())
}

/// `deadbolt debug daemon status [--json]`: whether the daemon runs, what it
/// says about itself, and where its socket, log and traces are. Exits 1 when
/// none runs, like `debug daemon stop` reporting `not running`.
pub(crate) async fn daemon_status(paths: &Paths, json: bool) -> Result<ExitCode> {
    let Some(daemon) = client::running(paths).await else {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "running": false,
                    "socket": paths.socket.display().to_string(),
                    "log": paths.log.display().to_string(),
                })
            );
        } else {
            println!("not running");
        }
        return Ok(ExitCode::FAILURE);
    };
    let status = client::status(paths).await;
    // Never a symlink: a log path is only a log when it is a regular file.
    let size = std::fs::symlink_metadata(&paths.log)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len());
    if json {
        let mut value = match &status {
            Some(status) => serde_json::to_value(status)?,
            None => serde_json::json!({
                "pid": daemon.pid,
                "version": daemon.version,
                "protocol": daemon.protocol,
            }),
        };
        if let Some(object) = value.as_object_mut() {
            object.insert("running".into(), true.into());
            object.insert("socket".into(), paths.socket.display().to_string().into());
            object.insert("log".into(), paths.log.display().to_string().into());
            object.insert("log_bytes".into(), size.unwrap_or(0).into());
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::SUCCESS);
    }
    // Buffer the short status report and write it in one syscall: Rust's
    // stdout is line-buffered, so separate println! calls can hit SIGPIPE
    // under `set -o pipefail` when a caller pipes into `grep -qx unlocked`.
    let mut out = String::new();
    writeln!(out, "running pid {} version {}", daemon.pid, daemon.version)?;
    let Some(status) = status else {
        // A daemon of another build: what it says about itself doesn't fit
        // this copy's status, so name it and its paths and stop there.
        writeln!(
            out,
            "a daemon of another build (protocol {})",
            daemon.protocol
        )?;
        write_paths(&mut out, paths, size)?;
        std::io::stdout().write_all(out.as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    };
    let state = if !status.initialized {
        "not set up"
    } else if !status.unlocked {
        "locked"
    } else {
        "unlocked"
    };
    writeln!(out, "{state}")?;
    if status.unlocked
        && let Some(secs) = status.locks_in_secs
    {
        writeln!(out, "  locks in\t{}", duration_words(secs))?;
    }
    writeln!(out, "  protocol\t{}", status.protocol)?;
    writeln!(out, "  store\t{}", status.home)?;
    writeln!(
        out,
        "  vaults\t{}{}",
        status.vaults.len(),
        vault_detail(&status.vaults)
    )?;
    writeln!(
        out,
        "  peers\t{} of {} online",
        status.peers_online, status.peers
    )?;
    writeln!(out, "  touch id\t{}", touch_id(&status))?;
    writeln!(out, "  caller\t{}", caller(&status))?;
    if let Some(device) = &status.device {
        writeln!(
            out,
            "  device\t{}",
            device.id.get(..8).unwrap_or(&device.id)
        )?;
    }
    if status.lock_on_sleep
        || status.lock_on_screen_lock
        || status.breach_checks_enabled
        || status.v1_store
    {
        writeln!(
            out,
            "  settings\tlock on sleep {}, lock on screen lock {}, breach checks {}, v1 store {}",
            status.lock_on_sleep,
            status.lock_on_screen_lock,
            status.breach_checks_enabled,
            status.v1_store
        )?;
    }
    if !status.auto_approve_vaults.is_empty() {
        writeln!(
            out,
            "  auto-approve\t{}",
            status.auto_approve_vaults.join(", ")
        )?;
    }
    write_paths(&mut out, paths, size)?;
    writeln!(out, "  telemetry\t{}", telemetry_line(&status))?;
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

/// The socket, the daemon's log and its size.
fn write_paths(out: &mut String, paths: &Paths, size: Option<u64>) -> std::fmt::Result {
    writeln!(out, "  socket\t{}", paths.socket.display())?;
    match size {
        Some(bytes) => writeln!(
            out,
            "  log\t{}, {}",
            paths.log.display(),
            bytes_words(bytes)
        ),
        None => writeln!(out, "  log\t{} (none yet)", paths.log.display()),
    }
}

fn vault_detail(vaults: &[VaultInfo]) -> String {
    if vaults.is_empty() {
        return String::new();
    }
    let members: usize = vaults.iter().map(|vault| vault.members).sum();
    // A vault whose history didn't load has no membership to report: it is
    // unavailable, never one this device was removed from.
    let unavailable = vaults.iter().filter(|vault| vault.error.is_some()).count();
    let removed = vaults
        .iter()
        .filter(|vault| vault.error.is_none() && !vault.member)
        .count();
    let mut parts = Vec::new();
    if removed > 0 {
        parts.push(format!("{removed} removed"));
    }
    if unavailable > 0 {
        parts.push(format!("{unavailable} unavailable"));
    }
    if parts.is_empty() {
        parts.push("all members".into());
    }
    format!(
        " ({members} device{}, {})",
        if members == 1 { "" } else { "s" },
        parts.join(", ")
    )
}

fn touch_id(status: &Status) -> &'static str {
    match status.unlock_method {
        crate::protocol::UnlockMethod::DeviceSession => {
            if !status.enclave_available {
                "with this Mac (unavailable)"
            } else if status.quick_unlock_reset {
                "with this Mac (reset; enter passphrase once)"
            } else if status.quick_unlock_ready {
                "with this Mac (ready)"
            } else {
                "with this Mac (not enrolled)"
            }
        }
        crate::protocol::UnlockMethod::TouchId => {
            if !status.touch_id_available {
                "unavailable"
            } else if status.touch_id_reset {
                "enabled (reset; enter passphrase once)"
            } else if status.touch_id_ready {
                "enabled (enrolled)"
            } else {
                "enabled (not enrolled)"
            }
        }
        crate::protocol::UnlockMethod::Passphrase => {
            if status.touch_id_available {
                "disabled"
            } else if status.enclave_available {
                "unavailable (With this Mac available)"
            } else {
                "unavailable"
            }
        }
    }
}

/// How the daemon sees this caller: its class, and what that rests on.
fn caller(status: &Status) -> String {
    let class = status.caller.class.name();
    match status.caller.check {
        crate::protocol::Check::Signature => format!("{class} (verified signature)"),
        crate::protocol::Check::Unverified => format!("{class} (unverified)"),
        crate::protocol::Check::None => class.to_owned(),
    }
}

fn telemetry_line(status: &Status) -> String {
    describe_telemetry(
        status.telemetry_endpoint.as_deref(),
        status.telemetry_dropped,
    )
}

/// Where the daemon posts, and how many spans it gave up on.
fn describe_telemetry(endpoint: Option<&str>, dropped: u64) -> String {
    match endpoint {
        Some(endpoint) => format!(
            "{endpoint}, {dropped} span{} dropped",
            if dropped == 1 { "" } else { "s" }
        ),
        None => "off".into(),
    }
}

/// `deadbolt debug logs [--lines N]`: the log's path and size, then its last
/// lines. A log that isn't there yet is said so, not an error: a daemon that
/// has never run has nothing to show.
pub(crate) fn logs(paths: &Paths, lines: usize) -> Result<()> {
    let size = match std::fs::symlink_metadata(&paths.log) {
        Ok(meta) if meta.is_file() => meta.len(),
        // A directory, a FIFO or a symlink where the log should be is said
        // so, not followed.
        Ok(_) => {
            println!("{} (not a regular file)", paths.log.display());
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("{} (no log yet)", paths.log.display());
            return Ok(());
        }
        Err(error) => return Err(error).context("reading the daemon log"),
    };
    println!("{} ({})", paths.log.display(), bytes_words(size));
    if lines == 0 {
        return Ok(());
    }
    for line in tail(&paths.log, lines).context("reading the daemon log")? {
        println!("{line}");
    }
    Ok(())
}

/// The last `lines` lines of `path`, read from its end: the first, partial
/// line a read from the middle lands in is dropped.
fn tail(path: &Path, lines: usize) -> std::io::Result<Vec<String>> {
    let mut file = log::open_read_log(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut bytes)?;
    // A line is cut at é by the byte offset, not the character: lossy, and
    // the partial first line goes below.
    let text = String::from_utf8_lossy(&bytes);
    let mut found: Vec<&str> = text.lines().collect();
    if start > 0 && !found.is_empty() {
        found.remove(0);
    }
    let skip = found.len().saturating_sub(lines);
    Ok(found.into_iter().skip(skip).map(str::to_owned).collect())
}

/// A byte count a person reads: `832`, `12.3 KiB`, `8.0 MiB`.
fn bytes_words(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let bytes = bytes as f64;
    if bytes < KIB {
        format!("{bytes:.0} bytes")
    } else if bytes < KIB * KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else {
        format!("{:.1} MiB", bytes / (KIB * KIB))
    }
}

/// `deadbolt debug telemetry [status|on|off]`: whether traces go to a
/// collector on this computer, and where.
pub(crate) fn telemetry(paths: &Paths, command: Option<TelemetryCommand>) -> Result<()> {
    let config = Config::load(&paths.config).unwrap_or_default();
    let setting = config::env("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
    let endpoint = config::telemetry_endpoint(&config, setting.as_deref());
    match command.unwrap_or(TelemetryCommand::Status) {
        TelemetryCommand::On => {
            config::set_telemetry(&paths.config, true)?;
            // What the file now says, not what it said before the write.
            let written = Config::load(&paths.config).unwrap_or_default();
            let endpoint = config::telemetry_endpoint(&written, setting.as_deref());
            println!("telemetry on\t{}", describe(endpoint));
            if setting.is_some() {
                println!("OTEL_EXPORTER_OTLP_ENDPOINT is set and wins over config.toml");
            }
            println!("restart the daemon to apply it: deadbolt debug daemon stop");
        }
        TelemetryCommand::Off => {
            config::set_telemetry(&paths.config, false)?;
            println!("telemetry off");
            println!("a running daemon stops at its next start: deadbolt debug daemon stop");
        }
        TelemetryCommand::Status => {
            let source = match (&setting, config.telemetry()) {
                (Some(_), _) => "OTEL_EXPORTER_OTLP_ENDPOINT",
                (None, true) => "config.toml",
                (None, false) => "nothing (off)",
            };
            println!("setting\t{source}");
            println!("endpoint\t{}", describe(endpoint));
            println!(
                "this process\t{}, {} span{} dropped",
                describe(telemetry::active_endpoint()),
                telemetry::dropped(),
                if telemetry::dropped() == 1 { "" } else { "s" }
            );
            println!("a running daemon: deadbolt debug daemon status");
        }
    }
    Ok(())
}

fn describe(endpoint: Option<std::net::SocketAddr>) -> String {
    endpoint.map_or_else(|| "off".into(), |addr| addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tail reads the end of a log, drops the partial line a mid-file
    /// read lands in, and never more lines than asked for.
    #[test]
    fn a_tail_reads_the_end_of_a_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.log");
        let body: String = (0..1000).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, &body).unwrap();
        let last = tail(&path, 3).unwrap();
        assert_eq!(last, ["line 997", "line 998", "line 999"]);
        assert_eq!(tail(&path, 0).unwrap().len(), 0);
        assert_eq!(tail(&path, 5000).unwrap().len(), 1000);
        // A tail longer than the file takes the whole thing.
        std::fs::write(&path, "one\ntwo\n").unwrap();
        assert_eq!(tail(&path, 10).unwrap(), ["one", "two"]);
    }

    /// A vault that couldn't be loaded is unavailable. Its membership is
    /// unknown, and it used to be counted as one this device was removed
    /// from.
    #[test]
    fn an_unavailable_vault_is_not_a_removed_one() {
        let vault = |members, member, error: Option<&str>| VaultInfo {
            id: String::new(),
            name: String::new(),
            default: false,
            members,
            member,
            error: error.map(str::to_owned),
        };
        assert_eq!(vault_detail(&[]), "");
        assert_eq!(
            vault_detail(&[vault(1, true, None)]),
            " (1 device, all members)"
        );
        assert_eq!(
            vault_detail(&[vault(2, true, None), vault(1, false, None)]),
            " (3 devices, 1 removed)"
        );
        assert_eq!(
            vault_detail(&[vault(2, true, None), vault(0, false, Some("corrupt"))]),
            " (2 devices, 1 unavailable)"
        );
        assert_eq!(
            vault_detail(&[
                vault(2, true, None),
                vault(1, false, None),
                vault(0, false, Some("corrupt")),
            ]),
            " (3 devices, 1 removed, 1 unavailable)"
        );
    }

    #[test]
    fn bytes_read_as_people_write_them() {
        assert_eq!(bytes_words(0), "0 bytes");
        assert_eq!(bytes_words(832), "832 bytes");
        assert_eq!(bytes_words(12 * 1024), "12.0 KiB");
        assert_eq!(bytes_words(8 * 1024 * 1024), "8.0 MiB");
    }

    /// The daemon's own line says what it dropped, and "off" when nothing
    /// goes out.
    #[test]
    fn the_telemetry_line_names_the_endpoint_and_drops() {
        assert_eq!(describe_telemetry(None, 0), "off");
        assert_eq!(
            describe_telemetry(Some("127.0.0.1:27686"), 1),
            "127.0.0.1:27686, 1 span dropped"
        );
        assert_eq!(
            describe_telemetry(Some("127.0.0.1:27686"), 3),
            "127.0.0.1:27686, 3 spans dropped"
        );
    }
}
