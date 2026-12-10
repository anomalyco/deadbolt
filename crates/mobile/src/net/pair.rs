//! Four-word iroh pairing (`deadbolt/pair/4`) for the mobile core.
//!
//! Wire-compatible with `crates/cli/src/daemon/pairing.rs`: a device in the
//! vault shows a code (Add device), publishes its address under the code's
//! rendezvous key, and the new device dials it with the code it was given;
//! using the code is the whole approval. Both sides verify the other's
//! transport key against the `DeviceCard` in the vault before any vault data
//! is trusted.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use deadbolt_core::VaultId;
use deadbolt_net::application::{self, Offer, WelcomeReplay, Welcomed};
use deadbolt_net::{
    HandlerError, Inviter, Joiner, PairingCode, PairingContext, PairingListener, PairingOptions,
};
use tokio::sync::watch;

use super::state::EngineState;
use crate::remote::{run_async, shared_runtime};
use crate::session::vaults::vault_info_of;
use crate::session::{MobileSession, SessionState, resolve_now};
use crate::types::{MobileDeviceInfo, MobileError, MobileVaultInfo, Result};

fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

/// Why a pairing failed, in the terms a person at either device can act on.
pub(crate) fn pair_error(error: deadbolt_net::Error) -> MobileError {
    use deadbolt_net::Error;
    match error {
        Error::PairingExpired
        | Error::PairingCodeMismatch
        | Error::PairingCodeUsed
        | Error::PairingNotFound
        | Error::OwnCode
        | Error::PairingCancelled
        | Error::InvalidCode(_) => MobileError::InvalidInput {
            message: error.to_string(),
        },
        Error::Remote(message) => MobileError::Forbidden { message },
        other => MobileError::Network {
            message: other.to_string(),
        },
    }
}

/// Why a join failed, in the words the person at the new device can act on
/// (the daemon's `explain_join`), kept in the [`pair_error`] categories.
pub(crate) fn join_error(error: deadbolt_net::Error) -> MobileError {
    use deadbolt_net::Error;
    let message = match &error {
        Error::PairingNotFound => {
            "no device is showing that code: check it, or add this device again (codes work for 5 minutes)"
        }
        Error::PairingCodeUsed => {
            "that code was already used. If it wasn't you, someone else may have used it: add this device again"
        }
        Error::PairingCodeMismatch => "the code didn't match: add this device again",
        Error::PairingExpired => {
            "the code expired: add this device again (codes work for 5 minutes)"
        }
        Error::OwnCode => "that code is from this device; type it on the device you are adding",
        Error::Remote(message) => {
            return MobileError::Forbidden {
                message: format!("the other device refused: {message}"),
            };
        }
        _ => return pair_error(error),
    };
    MobileError::InvalidInput {
        message: message.into(),
    }
}

/// A running Add device on this device: the code to show, when it expires,
/// and the wait for a new device to use it.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobilePairingHandle {
    code: String,
    expires_unix: u64,
    vault: VaultId,
    session: Weak<SessionState>,
    listener: Mutex<Option<PairingListener>>,
    cancel: watch::Sender<bool>,
    added: Mutex<Option<MobileDeviceInfo>>,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobilePairingHandle {
    /// The four-word code to display, e.g. `violin-garden-tiger-lamp`.
    pub fn code(&self) -> String {
        self.code.clone()
    }

    /// Unix seconds after which the code no longer works.
    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }

    /// Blocks until a new device enters the code, admits it into the vault,
    /// and returns it. Cancelled immediately by `cancel()` or `lock()`.
    pub fn wait_for_device(&self) -> Result<MobileDeviceInfo> {
        if let Some(info) = self
            .added
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(info);
        }
        let session = self.session.upgrade().ok_or(MobileError::Locked)?;
        if *session.cancel.borrow() {
            return Err(MobileError::Locked);
        }
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                message: "pairing already completed or in progress".into(),
            })?;
        let mut session_cancel = session.cancel.subscribe();
        let mut own_cancel = self.cancel.subscribe();
        let inviter = Arc::new(SessionInviter {
            state: session.clone(),
            vault: self.vault,
            added: Mutex::new(None),
        });
        let inviter_for_task = inviter.clone();
        run_async(async move {
            tokio::select! {
                result = listener.complete(inviter_for_task.as_ref()) => {
                    result.map(|_| ()).map_err(pair_error)
                }
                _ = session_cancel.changed() => Err(MobileError::Locked),
                _ = own_cancel.changed() => Err(MobileError::InvalidInput {
                    message: "pairing was cancelled".into(),
                }),
            }
        })?;
        let info = inviter
            .added
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| MobileError::Corrupt {
                message: "pairing finished without adding the device".into(),
            })?;
        *self.added.lock().unwrap_or_else(PoisonError::into_inner) = Some(info.clone());
        Ok(info)
    }

    /// Ends this code now. The waiting join returns an error.
    pub fn cancel(&self) {
        self.cancel.send_replace(true);
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop_listener(listener);
    }
}

/// A dropped `PairingListener` publishes its final record through
/// `tokio::spawn`, so it must be dropped inside the runtime, never on the
/// caller's thread (which may be a plain UniFFI thread).
fn drop_listener(listener: Option<PairingListener>) {
    let Some(listener) = listener else {
        return;
    };
    match shared_runtime() {
        Ok(runtime) => {
            drop(runtime.spawn(async move {
                drop(listener);
            }));
        }
        Err(_) => std::mem::forget(listener),
    }
}

impl Drop for MobilePairingHandle {
    fn drop(&mut self) {
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop_listener(listener);
    }
}

/// New-device side callbacks. Every callback takes the session lock only
/// synchronously, never across an await.
struct SessionJoiner {
    state: Weak<SessionState>,
    offer: Mutex<Option<Offer>>,
    joined: Mutex<Option<MobileVaultInfo>>,
}

impl Joiner for SessionJoiner {
    type Welcome = WelcomeReplay;

    async fn join(
        &self,
        _ctx: &PairingContext,
        offer_bytes: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, HandlerError> {
        let (offer, vault) =
            application::read_offer(&offer_bytes).map_err(|e| handler_error(format!("{e:#}")))?;
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let state = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = state.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        if s.engine.contains_vault(&vault) {
            return Err(handler_error("this device already holds the offered vault"));
        }
        let addr = super::current_addr(&state);
        let blob = application::join_blob(
            &s.engine.keys(),
            &s.engine.meta.device_name,
            inviter,
            &vault,
            addr,
        )
        .map_err(|e| handler_error(format!("{e:#}")))?;
        *self.offer.lock().unwrap_or_else(PoisonError::into_inner) = Some(offer);
        Ok(blob)
    }

    async fn receive(
        &self,
        ctx: &PairingContext,
        welcome: WelcomeReplay,
    ) -> std::result::Result<(), HandlerError> {
        let offer = self
            .offer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| handler_error("no offer to verify"))?;
        let state = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = state.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        let keys = s.engine.keys();
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let welcomed = application::verify_welcome(&keys, inviter, offer, welcome)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        application::check_transport(&welcomed.vault, &inviter, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let vault = welcomed.vault.id();
        let Welcomed {
            vault: adopted,
            inviter,
            inviter_name,
            inviter_addr,
            peers,
        } = welcomed;
        s.engine
            .add_vault(adopted)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        s.engine
            .learn(&inviter, Some(&inviter_name), inviter_addr, peers);
        if let Err(error) = s.engine.save_peers() {
            tracing::warn!(%error, "saving learned peers failed");
        }
        super::refresh_membership(&state, &s.engine);
        // The welcome committed this device's Add and card: push them to the
        // inviter (and every other member) without waiting for anti-entropy.
        state.push_changes();
        let info = vault_info_of(s, s.engine.vault_info(&vault))
            .map_err(|e| handler_error(format!("{e}")))?;
        *self.joined.lock().unwrap_or_else(PoisonError::into_inner) = Some(info);
        Ok(())
    }
}

/// Existing-device side callbacks: offer the vault, then commit the joiner's
/// `Add`/`DeviceCard` and stream the welcome.
struct SessionInviter {
    state: Arc<SessionState>,
    vault: VaultId,
    added: Mutex<Option<MobileDeviceInfo>>,
}

impl Inviter for SessionInviter {
    async fn offer(&self, ctx: &PairingContext) -> std::result::Result<Vec<u8>, HandlerError> {
        let mut guard = self.state.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        let addr = super::current_addr(&self.state);
        application::offer(&EngineState(&mut s.engine), self.vault, &ctx.remote, addr)
            .map_err(|e| handler_error(format!("{e:#}")))
    }

    async fn welcome(
        &self,
        ctx: &PairingContext,
        join: Vec<u8>,
    ) -> std::result::Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let device = application::join_device(&join, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let (history, info) = {
            let mut guard = self.state.guard();
            let s = guard
                .as_mut()
                .ok_or_else(|| handler_error("session locked"))?;
            let history = application::welcome(
                &mut EngineState(&mut s.engine),
                self.vault,
                device,
                &join,
                None,
            )
            .map_err(|e| handler_error(format!("{e:#}")))?;
            super::refresh_membership(&self.state, &s.engine);
            // The joiner's Add and card are committed: push the vault (and
            // the membership that admits it) to every peer now.
            self.state.push_changes();
            let info = s.engine.device_info(&device, &HashSet::new());
            (
                history,
                MobileDeviceInfo {
                    id: info.id,
                    name: info.name,
                    is_this_device: info.this,
                    last_seen: info.last_seen,
                },
            )
        };
        *self.added.lock().unwrap_or_else(PoisonError::into_inner) = Some(info);
        let weak = Arc::downgrade(&self.state);
        Ok(history.outgoing(move |history| {
            let state = weak
                .upgrade()
                .ok_or_else(|| handler_error("session locked"))?;
            let mut guard = state.guard();
            let s = guard
                .as_mut()
                .ok_or_else(|| handler_error("session locked"))?;
            history
                .next(&EngineState(&mut s.engine), true)
                .map_err(|e| handler_error(format!("{e:#}")))
        }))
    }
}

impl SessionState {
    /// Shows a fresh four-word code for `vault` (the default with `None`)
    /// on the running node.
    pub(crate) async fn start_add(
        self: &Arc<Self>,
        vault: Option<String>,
        options: PairingOptions,
    ) -> Result<Arc<MobilePairingHandle>> {
        let vault = {
            let guard = self.guard();
            let s = guard.as_ref().ok_or(MobileError::Locked)?;
            let id = s
                .engine
                .resolve(vault.as_deref())
                .map_err(MobileError::from_anyhow)?;
            if !s.engine.vault(&id).is_member(&s.engine.id) {
                return Err(MobileError::Forbidden {
                    message: "this device is no longer a member of that vault".into(),
                });
            }
            id
        };
        self.ensure_network().await?;
        let net = self.net_arc()?;
        let code = PairingCode::generate().map_err(|error| MobileError::Io {
            message: error.to_string(),
        })?;
        let listener = net
            .node
            .start_pairing(&code, options)
            .await
            .map_err(pair_error)?;
        let expires_unix = resolve_now(0).saturating_add(options.ttl.as_secs());
        let (cancel, _) = watch::channel(false);
        Ok(Arc::new(MobilePairingHandle {
            code: code.to_string(),
            expires_unix,
            vault,
            session: Arc::downgrade(self),
            listener: Mutex::new(Some(listener)),
            cancel,
            added: Mutex::new(None),
        }))
    }

    /// Joins the vault of the device showing `code`.
    pub(crate) async fn join_with_code(
        self: &Arc<Self>,
        code: String,
        options: PairingOptions,
    ) -> Result<MobileVaultInfo> {
        let code: PairingCode = code.trim().parse().map_err(|error: deadbolt_net::Error| {
            MobileError::InvalidInput {
                message: error.to_string(),
            }
        })?;
        self.ensure_network().await?;
        let net = self.net_arc()?;
        let joiner = SessionJoiner {
            state: Arc::downgrade(self),
            offer: Mutex::new(None),
            joined: Mutex::new(None),
        };
        net.node
            .pair(&code, options, &joiner)
            .await
            .map_err(join_error)?;
        joiner
            .joined
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| MobileError::Corrupt {
                message: "pairing finished without adopting a vault".into(),
            })
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Add device: shows a fresh four-word code for `vault` (the default
    /// vault when `None`) and waits for a new device to use it.
    pub fn start_iroh_add(&self, vault: Option<String>) -> Result<Arc<MobilePairingHandle>> {
        self.start_iroh_add_with_options(vault, PairingOptions::default())
    }

    /// Joins the vault of the device showing `code`. Returns the vault.
    pub fn join_iroh(&self, code: String) -> Result<MobileVaultInfo> {
        self.join_iroh_with_options(code, PairingOptions::default())
    }
}

impl MobileSession {
    /// Rust-only variant with deterministic timeouts for tests.
    pub fn start_iroh_add_with_options(
        &self,
        vault: Option<String>,
        options: PairingOptions,
    ) -> Result<Arc<MobilePairingHandle>> {
        let state = self.state.clone();
        run_async(async move { state.start_add(vault, options).await })
    }

    /// Rust-only variant with deterministic timeouts for tests.
    pub fn join_iroh_with_options(
        &self,
        code: String,
        options: PairingOptions,
    ) -> Result<MobileVaultInfo> {
        let state = self.state.clone();
        run_async(async move { state.join_with_code(code, options).await })
    }
}
