//! Daemon enrollment and settings transitions for quick unlock (Touch ID,
//! Windows Hello, With this Mac / With this PC).

use std::sync::atomic::Ordering;

use anyhow::{Context, Result, bail};
use tracing::info;

use super::super::{Daemon, ErrorCode, biometric, fail, session, set_up};
use crate::config::Config;
use crate::lock;

impl Daemon {
    pub(in super::super) async fn clear_enrolled_slot(&self) -> Result<()> {
        self.biometric_was_enrolled.store(false, Ordering::SeqCst);
        self.remember_slot(None);
        let clear_open = {
            let guard = lock(&self.session);
            guard.as_ref().map(|s| {
                #[cfg(windows)]
                drop(biometric::windows::persist_anchor(&s.store, None));
                s.store.clear_biometric()
            })
        };
        match clear_open {
            Some(res) => {
                res.context("clearing quick unlock key slot")?;
            }
            None if crate::disk::is_initialized(&self.paths.data) => {
                let dir = self.paths.data.clone();
                tokio::task::spawn_blocking(move || crate::disk::clear_biometric(&dir))
                    .await?
                    .context("clearing quick unlock key slot")?;
            }
            None => {}
        }
        #[cfg(windows)]
        {
            let dir = self.paths.data.clone();
            let ledger = self.paths.vbs_keys_ledger();
            drop(
                tokio::task::spawn_blocking(move || {
                    biometric::windows::delete_mode_b_volatile_secret(&dir);
                    biometric::windows::sweep_vbs_ledger(&ledger, None)
                })
                .await,
            );
        }
        Ok(())
    }

    async fn enroll_method<'a>(
        &'a self,
        mode: biometric::SlotMode,
        transition: tokio::sync::MutexGuard<'a, ()>,
    ) -> Result<(biometric::SealedBiometric, tokio::sync::MutexGuard<'a, ()>)> {
        let bio = self.refresh_biometric_status().await;
        match mode {
            biometric::SlotMode::Biometry if !bio.is_available() => {
                bail!(if cfg!(windows) {
                    "Windows Hello is not available on this PC (requires TPM 2.0 and Windows Hello)"
                } else {
                    "Touch ID is not available on this Mac"
                });
            }
            biometric::SlotMode::DeviceSession if !bio.is_session_available() => {
                bail!(if cfg!(windows) {
                    "With this PC requires VBS or TPM 2.0 with BitLocker enabled on both the vault and system drives"
                } else {
                    "With this Mac unlock requires a Mac with a Secure Enclave"
                });
            }
            _ => {}
        }
        let session_info = {
            let guard = lock(&self.session);
            guard.as_ref().map(|s| {
                #[cfg(windows)]
                {
                    (s.epoch, s.store.win_hello_refresh_key())
                }
                #[cfg(not(windows))]
                {
                    s.epoch
                }
            })
        };
        let Some(session_info) = session_info else {
            return Err(if set_up(&self.paths.data) {
                fail(ErrorCode::Locked, "locked: run `deadbolt unlock`")
            } else {
                fail(
                    ErrorCode::NotInitialized,
                    "this device is not set up; run `deadbolt init` or `deadbolt join`",
                )
            });
        };
        let now = session::now();
        #[cfg(windows)]
        {
            let (epoch, refresh_key) = session_info;
            match mode {
                biometric::SlotMode::Biometry => {
                    // Release `self.transition` while interactive Windows Hello
                    // is on screen so Lock/Stop never deadlock, then re-acquire
                    // and verify `session.epoch` did not change before commit.
                    let cancel = biometric::CancelHandle::new();
                    *lock(&self.enroll_cancel) = Some(cancel.clone());
                    drop(transition);
                    let seal_cancel = cancel.clone();
                    let sealed_res = tokio::task::spawn_blocking(move || {
                        biometric::windows::seal_mode_a(
                            &refresh_key,
                            now,
                            &seal_cancel,
                            biometric::PROMPT_TIMEOUT,
                        )
                    })
                    .await;
                    *lock(&self.enroll_cancel) = None;
                    let sealed = sealed_res??;
                    let transition = self.transition.lock().await;
                    let same_session = lock(&self.session)
                        .as_ref()
                        .is_some_and(|s| s.epoch == epoch);
                    if !same_session || cancel.is_cancelled() {
                        if let Some(anchor) = sealed.win_hello_anchor
                            && let Ok(spec) = biometric::windows::HelperSpec::production()
                        {
                            drop(
                                tokio::task::spawn_blocking(move || {
                                    biometric::windows::delete_credential_best_effort(
                                        &spec,
                                        &anchor.cred_name,
                                    );
                                })
                                .await,
                            );
                        }
                        return Err(biometric::UnlockError::Cancelled.into());
                    }
                    Ok((sealed, transition))
                }
                biometric::SlotMode::DeviceSession => {
                    let dir = self.paths.data.clone();
                    let ledger = self.paths.vbs_keys_ledger();
                    let sealed = tokio::task::spawn_blocking(move || {
                        biometric::windows::seal_mode_b(&dir, &ledger, now)
                    })
                    .await??;
                    Ok((sealed, transition))
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = session_info;
            let sealed =
                tokio::task::spawn_blocking(move || biometric::seal_new_for(mode, now)).await??;
            Ok((sealed, transition))
        }
    }

    fn commit_enrolled_slot(
        &self,
        sealed: &biometric::SealedBiometric,
        save_config: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.with(|s| {
            s.store
                .set_biometric(&sealed.key, &sealed.token)
                .context("saving quick unlock key slot")?;
            #[cfg(windows)]
            biometric::windows::persist_anchor(&s.store, sealed.win_hello_anchor.as_ref())?;
            save_config()
        })?;
        #[cfg(windows)]
        {
            if !biometric::windows::is_mode_b_tpm_token(&sealed.token) {
                biometric::windows::delete_mode_b_volatile_secret(&self.paths.data);
            }
            let keep = biometric::windows::mode_b_vbs_key_name(&sealed.token);
            let _ = biometric::windows::sweep_vbs_ledger(
                &self.paths.vbs_keys_ledger(),
                keep.as_deref(),
            );
        }
        self.remember_slot(Some(sealed.meta));
        Ok(())
    }

    pub(in super::super) async fn set_touch_id(&self, enabled: bool) -> Result<()> {
        self.cancel_biometric_prompt();
        let transition = self.transition.lock().await;
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        if enabled {
            let (sealed, _transition) = self
                .enroll_method(biometric::SlotMode::Biometry, transition)
                .await?;
            self.commit_enrolled_slot(&sealed, || {
                crate::config::set_touch_id(&self.paths.config, true)
                    .context("updating config.toml")
            })?;
            self.watchers.settings();
            Ok(())
        } else {
            self.clear_enrolled_slot().await?;
            crate::config::set_touch_id(&self.paths.config, false)
                .context("updating config.toml")?;
            self.watchers.settings();
            Ok(())
        }
    }

    /// Changes what Settings holds, in `config.toml`, and applies a new idle
    /// timeout or quick-unlock method to the open vault at once.
    pub(in super::super) async fn set_settings(
        &self,
        patch: crate::config::SettingsPatch,
    ) -> Result<()> {
        if patch.is_empty() {
            bail!("no setting to change");
        }
        self.cancel_biometric_prompt();
        let mut transition = self.transition.lock().await;
        self.with(|_| Ok(()))?;
        let timeout = patch
            .unlock_timeout_secs
            .map(|secs| self.requested_timeout(Some(secs)))
            .transpose()?;
        let current = Config::load(&self.paths.config)?;
        let target_method = patch
            .unlock_method
            .unwrap_or_else(|| current.unlock_method());
        let session_label = if cfg!(windows) {
            "With this PC"
        } else {
            "With this Mac"
        };
        if target_method == crate::protocol::UnlockMethod::DeviceSession
            && patch.lock_on_sleep == Some(false)
        {
            bail!("lock on sleep must stay on while {session_label} is enabled");
        }
        if target_method == crate::protocol::UnlockMethod::DeviceSession
            && patch.lock_on_screen_lock == Some(false)
        {
            bail!("lock on screen lock must stay on while {session_label} is enabled");
        }
        if let Some(secs) = patch.passphrase_after_secs {
            crate::config::validate_passphrase_after_secs(target_method, secs)?;
        }
        let sealed = match patch.unlock_method {
            Some(crate::protocol::UnlockMethod::Passphrase) => {
                self.clear_enrolled_slot().await?;
                None
            }
            Some(method) => match biometric::SlotMode::of(method) {
                Some(mode) => {
                    let (s, t) = self.enroll_method(mode, transition).await?;
                    transition = t;
                    Some(s)
                }
                None => None,
            },
            None => None,
        };
        if let Some(sealed) = sealed {
            self.commit_enrolled_slot(&sealed, || {
                crate::config::set_settings(&self.paths.config, patch)
                    .context("updating config.toml")
            })?;
        } else {
            crate::config::set_settings(&self.paths.config, patch)?;
        }
        if let Some(timeout) = timeout {
            self.apply_timeout(timeout);
        }
        self.watchers.settings();
        let enabled_screen_lock = patch.lock_on_screen_lock == Some(true)
            || patch.unlock_method == Some(crate::protocol::UnlockMethod::DeviceSession);
        if enabled_screen_lock && self.is_screen_locked() {
            info!("locking: lock_on_screen_lock enabled while screen is locked");
            self.interrupt_op();
            self.close_session(&transition).await;
            self.cancel_biometric_prompt();
        }
        Ok(())
    }
}
