//! Sleep and screen-lock events, for `lock_on_sleep`. Two sources feed one
//! channel, neither with unsafe code:
//!
//! - Every platform: the wall clock running ahead of the monotonic clock,
//!   which stops while the computer sleeps. Seen on wake, so it backs up the
//!   sources below and is all Linux has for now.
//! - macOS: `deadbolt-enclave watch` (pinned by SHA-256) observes NSWorkspace's
//!   sleep and session-resign notifications, `com.apple.screenIsLocked` /
//!   `com.apple.screenIsUnlocked`, `CGSessionCopyCurrentDictionary`, and
//!   macOS HID idle time on its own run loop. Bare dev builds without the
//!   compiled helper fall back to `osascript`.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemEvent {
    /// The computer is about to sleep.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    Sleep,
    /// The computer slept, seen on wake: for how long.
    Slept(Duration),
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    ScreenLocked,
    /// The screen unlocked, so a focused locked app window can prompt or
    /// auto-unseal quick unlock.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    ScreenUnlocked,
    /// Initial screen-lock snapshot emitted when the watcher connects or
    /// reconnects: syncs `screen_locked` without broadcasting `ScreenUnlocked`.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    ScreenState { locked: bool },
    /// Duration since the last keyboard/mouse/trackpad input event.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    HidIdle(Duration),
    /// The sleep/screen-lock observer exited unexpectedly; the daemon
    /// fails closed (locks) while `lock_on_sleep` is on rather than running blind.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        expect(dead_code, reason = "only the macOS and Windows observers report it")
    )]
    WatcherLost,
}

/// How often the clocks are compared.
const CLOCK_TICK: Duration = Duration::from_secs(2);
/// Wall-clock time that passed beyond monotonic time to count as sleep, well
/// above clock corrections.
const SLEEP_GAP: Duration = Duration::from_secs(10);

/// Starts every source this platform has, sending into `events`. Dropping
/// the set stops them.
pub fn spawn(events: mpsc::Sender<SystemEvent>) -> JoinSet<()> {
    let mut sources = JoinSet::new();
    #[cfg(target_os = "macos")]
    sources.spawn(macos::run(events.clone()));
    #[cfg(windows)]
    sources.spawn(windows::run(events.clone()));
    sources.spawn(clock(events));
    sources
}

/// Whether the computer slept between two clock readings.
fn slept(wall: Duration, monotonic: Duration) -> bool {
    wall > monotonic + SLEEP_GAP
}

async fn clock(events: mpsc::Sender<SystemEvent>) {
    let mut tick = tokio::time::interval(CLOCK_TICK);
    let mut last = (crate::config::wall_clock(), std::time::Instant::now());
    loop {
        tick.tick().await;
        let now = (crate::config::wall_clock(), std::time::Instant::now());
        let wall = now.0.saturating_sub(last.0);
        let monotonic = now.1.saturating_duration_since(last.1);
        last = now;
        if slept(wall, monotonic) {
            // The wall time the monotonic clock didn't see is the sleep.
            let slept = wall.saturating_sub(monotonic);
            if events.send(SystemEvent::Slept(slept)).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::process::Stdio;
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::sync::mpsc;
    use tracing::{info, warn};

    use super::SystemEvent;

    const SCREEN_LOCKED: &str = "com.apple.screenIsLocked";
    const SCREEN_UNLOCKED: &str = "com.apple.screenIsUnlocked";
    const RETRY: Duration = Duration::from_secs(5);
    const RETRY_MAX: Duration = Duration::from_secs(300);
    /// Prints `sleep`, `lock`, or `unlock` per notification, and exits once its
    /// parent (the daemon) is gone.
    const HELPER: &str = r#"
ObjC.import('AppKit');
ObjC.import('stdlib');
ObjC.import('unistd');
function run(argv) {
  var out = $.NSFileHandle.fileHandleWithStandardOutput;
  var parent = $.getppid();
  function say(line) {
    out.writeData($(line + '\n').dataUsingEncoding($.NSUTF8StringEncoding));
  }
  ObjC.registerSubclass({
    name: 'DeadboltObserver',
    methods: {
      'sleep:': { types: ['void', ['id']], implementation: function () { say('sleep'); } },
      'lock:': { types: ['void', ['id']], implementation: function () { say('lock'); } },
      'unlock:': { types: ['void', ['id']], implementation: function () { say('unlock'); } },
      'tick:': {
        types: ['void', ['id']],
        implementation: function () { if ($.getppid() != parent) { $.exit(0); } },
      },
    },
  });
  var observer = $.DeadboltObserver.alloc.init;
  $.NSWorkspace.sharedWorkspace.notificationCenter.addObserverSelectorNameObject(
    observer, 'sleep:', $.NSWorkspaceWillSleepNotification, $());
  $.NSDistributedNotificationCenter.defaultCenter.addObserverSelectorNameObject(
    observer, 'lock:', argv[0], $());
  $.NSDistributedNotificationCenter.defaultCenter.addObserverSelectorNameObject(
    observer, 'unlock:', argv[1], $());
  $.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(5, observer, 'tick:', $(), true);
  say('ready');
  $.NSRunLoop.currentRunLoop.run;
}
"#;

    pub async fn run(events: mpsc::Sender<SystemEvent>) {
        if crate::config::test_env("DEADBOLT_TEST_CONSOLE_UNLOCKED").as_deref() == Some("1") {
            return;
        }
        let mut retry = RETRY;
        loop {
            let mut was_ready = false;
            match helper(&events, &mut retry, &mut was_ready).await {
                Ok(()) => return,
                Err(error) => {
                    warn!("sleep and screen-lock watcher stopped: {error:#}");
                    if was_ready && events.send(SystemEvent::WatcherLost).await.is_err() {
                        return;
                    }
                }
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(RETRY_MAX);
        }
    }

    /// Runs `deadbolt-enclave watch` (falling back to `osascript` only when
    /// the helper binary isn't compiled into this dev build) until it exits or
    /// `events` closes.
    async fn helper(
        events: &mpsc::Sender<SystemEvent>,
        retry: &mut Duration,
        was_ready: &mut bool,
    ) -> Result<()> {
        let (label, mut child) = match crate::daemon::biometric::verified_helper_path() {
            Ok(path) => (
                "deadbolt-enclave watch",
                tokio::process::Command::new(path)
                    .arg("watch")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .context("starting deadbolt-enclave watch")?,
            ),
            Err(_) => (
                "osascript",
                tokio::process::Command::new("/usr/bin/osascript")
                    .args([
                        "-l",
                        "JavaScript",
                        "-e",
                        HELPER,
                        SCREEN_LOCKED,
                        SCREEN_UNLOCKED,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .context("starting osascript")?,
            ),
        };
        let stdout = child.stdout.take().context("no helper output")?;
        let mut lines = BufReader::new(stdout).lines();
        while let Some(line) = lines.next_line().await? {
            let event = match line.as_str() {
                "ready" => {
                    info!(watcher = label, "watching for sleep and screen lock");
                    *retry = RETRY;
                    *was_ready = true;
                    continue;
                }
                "sleep" => SystemEvent::Sleep,
                "lock" => SystemEvent::ScreenLocked,
                "unlock" => SystemEvent::ScreenUnlocked,
                "state=locked" => SystemEvent::ScreenState { locked: true },
                "state=unlocked" => SystemEvent::ScreenState { locked: false },
                other => {
                    if let Some(secs) = other
                        .strip_prefix("idle=")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        SystemEvent::HidIdle(Duration::from_secs(secs))
                    } else {
                        continue;
                    }
                }
            };
            if events.send(event).await.is_err() {
                return Ok(());
            }
        }
        bail!("{label} exited ({})", child.wait().await?)
    }
}

#[cfg(windows)]
mod windows {
    use std::time::Duration;

    use deadbolt_os::system::{WindowsSystemEvent, spawn_watcher};
    use tokio::sync::{mpsc, oneshot};
    use tracing::{info, warn};

    use super::SystemEvent;

    const RETRY: Duration = Duration::from_secs(5);
    const RETRY_MAX: Duration = Duration::from_secs(300);
    /// Reserve at least 16 channel slots for critical sleep/lock events so
    /// periodic `HidIdle` ticks can never starve them.
    const CRITICAL_HEADROOM: usize = 16;

    pub async fn run(events: mpsc::Sender<SystemEvent>) {
        if crate::config::test_env("DEADBOLT_TEST_CONSOLE_UNLOCKED").as_deref() == Some("1") {
            return;
        }
        let mut retry = RETRY;
        loop {
            let (exit_tx, exit_rx) = oneshot::channel();
            let tx = events.clone();
            match spawn_watcher(
                move |event| {
                    let mapped = match event {
                        WindowsSystemEvent::Sleep => SystemEvent::Sleep,
                        WindowsSystemEvent::ScreenLocked => SystemEvent::ScreenLocked,
                        WindowsSystemEvent::ScreenUnlocked => SystemEvent::ScreenUnlocked,
                        WindowsSystemEvent::ScreenState { locked } => {
                            SystemEvent::ScreenState { locked }
                        }
                        WindowsSystemEvent::HidIdle(idle) => {
                            if tx.capacity() <= CRITICAL_HEADROOM {
                                return;
                            }
                            SystemEvent::HidIdle(idle)
                        }
                    };
                    let _sent = tx.try_send(mapped);
                },
                move |err| {
                    let _sent = exit_tx.send(err);
                },
            ) {
                Ok(watcher) => {
                    info!(
                        watcher = "windows-wts-power",
                        "watching for sleep and screen lock"
                    );
                    retry = RETRY;
                    tokio::select! {
                        () = events.closed() => {
                            drop(watcher);
                            return;
                        }
                        exited = exit_rx => {
                            drop(watcher);
                            match exited {
                                Ok(Some(err)) => {
                                    warn!("Windows sleep and screen-lock watcher stopped: {err}");
                                }
                                _ => {
                                    warn!("Windows sleep and screen-lock watcher stopped unexpectedly");
                                }
                            }
                            if events.send(SystemEvent::WatcherLost).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(err) => {
                    warn!("starting Windows sleep and screen-lock watcher failed: {err}");
                    if events.send(SystemEvent::WatcherLost).await.is_err() {
                        return;
                    }
                }
            }
            tokio::select! {
                () = events.closed() => return,
                () = tokio::time::sleep(retry) => {}
            }
            retry = (retry * 2).min(RETRY_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The event carries the sleep alone, not the tick that noticed it:
    /// the idle clock is moved by the wall time the monotonic clock missed.
    #[test]
    fn a_sleep_event_carries_only_the_time_asleep() {
        let s = Duration::from_secs;
        let (wall, monotonic) = (s(601), s(2));
        assert!(slept(wall, monotonic));
        assert_eq!(wall.saturating_sub(monotonic), s(599));
    }

    #[test]
    fn only_a_clear_jump_of_the_wall_clock_counts_as_sleep() {
        let s = Duration::from_secs;
        assert!(!slept(s(2), s(2)));
        assert!(!slept(s(11), s(2)), "a clock correction is not sleep");
        assert!(slept(s(600), s(2)));
        assert!(
            !slept(s(0), s(2)),
            "the wall clock moving back is not sleep"
        );
    }
}
