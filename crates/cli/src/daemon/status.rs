//! The daemon's view of itself: the vault session, the idle timeout that locks
//! it, and the status a client reads.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Result, bail};
use deadbolt_client::telemetry;
use deadbolt_core::DeviceId;
use tokio::time::Instant;
use tracing::info;

use super::{Daemon, ErrorCode, Session, biometric, caller, fail, session, sync};
use crate::client::{protocol, version};
use crate::config::Config;
use crate::lock;
use crate::protocol::Status;

impl Daemon {
    /// Waits within the startup budget; the background loop owns the fallback.
    pub(crate) async fn wait_ready(&self) -> Result<()> {
        let mut ready = self.ready.subscribe();
        let deadline = Instant::now() + sync::STARTUP_TIMEOUT;
        loop {
            // Mark this version observed before checking the session so a lock
            // between the check and changed() cannot be missed.
            let is_ready = *ready.borrow_and_update();
            self.with(|_| Ok(()))?;
            if is_ready {
                return Ok(());
            }
            match tokio::time::timeout_at(deadline, ready.changed()).await {
                Ok(changed) => changed?,
                Err(_) => {
                    self.with(|_| Ok(()))?;
                    bail!("waiting for membership sync");
                }
            }
        }
    }

    /// Checks readiness before serving vault data to a pairing peer.
    pub(crate) fn with_data<T>(&self, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        self.with(|s| {
            if !*self.ready.borrow() {
                bail!("waiting for membership sync");
            }
            f(s)
        })
    }

    /// Runs `f` on the unlocked session.
    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut guard = lock(&self.session);
        let Some(session) = guard.as_mut() else {
            return Err(if crate::disk::is_initialized(&self.paths.data) {
                fail(ErrorCode::Locked, "locked: run `deadbolt unlock`")
            } else if super::v1_store(&self.paths.data) {
                // DELETABLE(v1-migrate)
                fail(
                    ErrorCode::Locked,
                    "locked: run `deadbolt unlock` to upgrade your v1 vaults to v2",
                )
            } else {
                fail(
                    ErrorCode::NotInitialized,
                    "this device is not set up; run `deadbolt init` or `deadbolt join`",
                )
            });
        };
        session.ensure_usable()?;
        let result = f(session);
        if session.append_uncertain {
            // The old membership may have been revoked on disk. Quarantine
            // synchronously, before another request or startup retry can run.
            self.refresh(session);
            self.ready.send_replace(false);
            session.sync_task.take();
            session.health_task.take();
            self.cancel_biometric_prompt();
            self.interrupt_op();
            self.watchers.locked();
            // Keep the failed handle until explicit lock/unlock: recovery must
            // close the node/store and authenticate/replay, never reuse it.
            session.ensure_usable()?;
        }
        // Publish even if `f` failed: it may have committed earlier changes.
        if !session.changes.is_empty() {
            self.watchers.changed(&std::mem::take(&mut session.changes));
        }
        result
    }

    /// Updates the membership gate (by transport key: every other member,
    /// and removed devices, which may only push membership) and closes open
    /// sync connections to devices no held vault knows any more.
    pub(crate) fn refresh(&self, session: &Session) {
        *self.members.write().unwrap_or_else(|e| e.into_inner()) = session
            .admitted_nets()
            .iter()
            .map(|net| *net.as_bytes())
            .collect();
        *self
            .approve_members
            .write()
            .unwrap_or_else(|e| e.into_inner()) = session
            .active_approval_nets()
            .iter()
            .map(|net| *net.as_bytes())
            .collect();
        self.introductions.store(
            session.vaults.values().any(|v| v.is_member(&session.id)),
            Ordering::SeqCst,
        );
        let closed = session.node.enforce_membership();
        if closed > 0 {
            info!(closed, "closed sync connections to removed devices");
        }
        if session.unavailable.is_empty()
            && !session.vaults.is_empty()
            && !session.vaults.values().any(|v| v.is_member(&session.id))
        {
            drop(session.store.clear_biometric());
            #[cfg(windows)]
            super::biometric::windows::delete_mode_b_volatile_secret(&self.paths.data);
            self.biometric_was_enrolled.store(false, Ordering::SeqCst);
            *lock(&self.biometric_slot) = None;
        }
    }

    pub(super) fn biometric_status(&self) -> biometric::BiometricStatus {
        #[cfg(test)]
        if let Some(override_val) = *lock(&self.touch_id_available_override) {
            return biometric::BiometricStatus {
                enclave: override_val,
                biometrics: override_val,
                console_unlocked: override_val,
                boot_uuid: override_val.then_some([0x5a; 16]),
            };
        }
        biometric::cached_status()
    }

    pub(super) async fn refresh_biometric_status(&self) -> biometric::BiometricStatus {
        #[cfg(test)]
        if let Some(override_val) = *lock(&self.touch_id_available_override) {
            return biometric::BiometricStatus {
                enclave: override_val,
                biometrics: override_val,
                console_unlocked: override_val,
                boot_uuid: override_val.then_some([0x5a; 16]),
            };
        }
        let data_dir = self.paths.data.clone();
        tokio::task::spawn_blocking(move || biometric::refresh_status_for(&data_dir))
            .await
            .unwrap_or_default()
    }

    pub(super) fn is_touch_id_available(&self) -> bool {
        self.biometric_status().is_available()
    }

    pub(super) fn status(&self) -> Status {
        // DELETABLE(v1-migrate): a v1 store counts as set up (and locked).
        let v1_store = super::v1_store(&self.paths.data);
        let initialized = crate::disk::is_initialized(&self.paths.data) || v1_store;
        let bio = self.biometric_status();
        let touch_id_available = bio.is_available();
        let enclave_available = bio.is_session_available();
        // One read for every setting: the daemon's `status` is where clients
        // learn what Settings holds, so `config.toml` has one owner.
        let config = Config::load(&self.paths.config).unwrap_or_default();
        let unlock_method = config.unlock_method();
        let passphrase_after_secs = config
            .passphrase_after()
            .ok()
            .flatten()
            .map(|d| d.as_secs());
        let touch_id_enabled =
            touch_id_available && unlock_method == crate::protocol::UnlockMethod::TouchId;
        let session_enabled =
            enclave_available && unlock_method == crate::protocol::UnlockMethod::DeviceSession;
        let now = session::now();
        let slot = *lock(&self.biometric_slot);
        let was_enrolled = slot.is_some() || self.biometric_was_enrolled.load(Ordering::SeqCst);
        let touch_id_ready = touch_id_enabled
            && initialized
            && slot.is_some_and(|m| {
                m.is_ready_for(
                    biometric::SlotMode::Biometry,
                    passphrase_after_secs,
                    None,
                    now,
                )
            });
        let touch_id_reset = touch_id_enabled && initialized && was_enrolled && !touch_id_ready;
        let session_ready = session_enabled
            && initialized
            && slot.is_some_and(|m| {
                m.is_ready_for(
                    biometric::SlotMode::DeviceSession,
                    passphrase_after_secs,
                    bio.boot_uuid,
                    now,
                )
            });
        let quick_unlock_ready = touch_id_ready || session_ready;
        let quick_unlock_reset = (touch_id_enabled || session_enabled)
            && initialized
            && was_enrolled
            && !quick_unlock_ready;

        let guard = lock(&self.session);
        let session = guard.as_ref().filter(|s| !s.append_uncertain);
        let connected: HashSet<DeviceId> = session
            .map(|s| s.connected_devices(s.node.connected_peers()))
            .unwrap_or_default();
        let peers = session.map(|s| s.peer_set()).unwrap_or_default();
        let idle = lock(&self.idle);
        let unlocked = session.is_some();
        // While unlocked, the countdown in force is the one an unlock asked
        // for (a one-off timeout included); locked, it's what the file says
        // the next unlock will use.
        let unlock_timeout_secs = if unlocked {
            idle.timeout.map(|timeout| timeout.as_secs())
        } else {
            config
                .unlock_timeout()
                .ok()
                .flatten()
                .map(|timeout| timeout.as_secs())
        };
        Status {
            pid: std::process::id(),
            version: version(),
            protocol: protocol(),
            program: std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string()),
            home: self.paths.data.display().to_string(),
            initialized,
            unlocked,
            locks_in_secs: idle
                .deadline
                .filter(|_| unlocked)
                .map(|d| d.saturating_duration_since(Instant::now()).as_secs()),
            unlock_timeout_secs,
            lock_on_sleep: config.lock_on_sleep(),
            lock_on_screen_lock: config.lock_on_screen_lock(),
            breach_checks_enabled: config.breach_checks(),
            clipboard_clear_secs: config.clipboard_clear_secs(),
            auto_approve_vaults: config.auto_approve_vaults.clone(),
            device: session.map(|s| s.device_info(&s.id, &connected)),
            vaults: session.map(|s| s.vault_infos()).unwrap_or_default(),
            peers_online: session
                .map(|s| peers.iter().filter(|p| s.online(p, &connected)).count())
                .unwrap_or_default(),
            peers: peers.len(),
            touch_id_available,
            enclave_available,
            unlock_method,
            passphrase_after_secs,
            touch_id_enabled,
            touch_id_ready,
            touch_id_reset,
            quick_unlock_ready,
            quick_unlock_reset,
            v1_store,
            // Filled in for the connection that asked (`handle`).
            caller: caller::nobody(),
            update: lock(&self.update).clone(),
            telemetry_endpoint: telemetry::active_endpoint().map(|to| to.to_string()),
            telemetry_dropped: telemetry::dropped(),
        }
    }

    pub(super) fn touch(&self) {
        let mut idle = lock(&self.idle);
        idle.deadline = idle.timeout.and_then(|t| Instant::now().checked_add(t));
    }

    /// Whether the idle timeout ran out with nothing in flight. A cheap
    /// look first, so the periodic check never waits on the transition.
    fn idle_expired(&self) -> bool {
        let idle = lock(&self.idle);
        idle.deadline.is_some_and(|d| Instant::now() >= d) && self.busy.load(Ordering::SeqCst) == 0
    }

    /// Locks if the idle timeout ran out. Called from a task of its own, so
    /// waiting for an unlock or lock in progress never stalls the daemon's
    /// accept loop; the wait is re-checked once it holds the transition.
    pub(super) async fn check_idle(&self) {
        if !self.idle_expired() {
            return;
        }
        let transition = self.transition.lock().await;
        if !self.idle_expired() {
            // A request started (busy) or a touch moved the deadline while
            // this waited.
            return;
        }
        info!("idle timeout; locking");
        self.interrupt_op();
        self.close_session(&transition).await;
        self.cancel_biometric_prompt();
    }

    /// Moves the idle deadline back by time that passed while the computer
    /// slept with `lock_on_sleep` off: the clock it counts with stops
    /// while asleep, so sleep would otherwise not count against it. Past
    /// the deadline it expires, and the next check locks. Only for the
    /// session `epoch` saw: a sleep that ended between a lock and a fresh
    /// unlock must not shorten the new session's timeout. `session` is read
    /// before `idle`, the order `status` takes them.
    pub(super) fn advance_idle(&self, slept: Duration, epoch: u64) {
        let session = lock(&self.session);
        if session.as_ref().map(|s| s.epoch) != Some(epoch) {
            return;
        }
        let mut idle = lock(&self.idle);
        if let Some(deadline) = idle.deadline {
            idle.deadline = Some(deadline.checked_sub(slept).unwrap_or_else(Instant::now));
        }
    }

    /// The idle timeout `timeout_secs` asks for: `Some(0)` is never, `None`
    /// the configured one.
    pub(super) fn requested_timeout(&self, timeout_secs: Option<u64>) -> Result<Option<Duration>> {
        Ok(match timeout_secs {
            Some(0) => None,
            Some(secs) if secs > crate::config::UNLOCK_TIMEOUT_MAX_SECS => bail!(
                "an idle timeout is at most {} days, not {secs} seconds",
                crate::config::UNLOCK_TIMEOUT_MAX_SECS / 86_400
            ),
            Some(secs) => Some(Duration::from_secs(secs)),
            None => match Config::load(&self.paths.config)
                .and_then(|config| config.unlock_timeout())
            {
                Ok(timeout) => timeout,
                Err(_) => {
                    // A broken config.toml must never lock someone out of
                    // their own vault; log without quoting file contents and
                    // fall back to the default idle timeout.
                    tracing::warn!("config.toml unreadable during unlock; using default timeout");
                    Some(Duration::from_secs(
                        crate::protocol::DEFAULT_UNLOCK_TIMEOUT_SECS,
                    ))
                }
            },
        })
    }

    pub(super) fn set_timeout(&self, timeout_secs: Option<u64>) -> Result<()> {
        let timeout = self.requested_timeout(timeout_secs)?;
        self.apply_timeout(timeout);
        Ok(())
    }

    /// Starts the idle countdown with a timeout already resolved
    /// ([`Daemon::requested_timeout`]).
    pub(super) fn apply_timeout(&self, timeout: Option<Duration>) {
        let mut idle = lock(&self.idle);
        idle.timeout = timeout;
        idle.deadline = timeout.and_then(|t| Instant::now().checked_add(t));
    }

    /// Sets the idle timeout `timeout_secs` asks for if it's no longer than
    /// the current one, returning whether it did. An unlock request while
    /// unlocked may always shorten it; only a verified passphrase or finger
    /// may lengthen it or make it never.
    pub(super) fn tighten_timeout(&self, timeout_secs: Option<u64>) -> Result<bool> {
        let timeout = self.requested_timeout(timeout_secs)?;
        let mut idle = lock(&self.idle);
        let tighter = match (timeout, idle.timeout) {
            (_, None) => true,
            (Some(new), Some(current)) => new <= current,
            (None, Some(_)) => false,
        };
        if tighter {
            idle.timeout = timeout;
            idle.deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        }
        Ok(tighter)
    }
}
