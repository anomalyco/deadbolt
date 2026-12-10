//! Five-word iroh pairing (`deadbolt/pair/3`) for the mobile core.
//!
//! Wire-compatible with `crates/cli/src/daemon/pairing.rs`: the joiner shows a
//! code, publishes its address under the code's rendezvous key, and the
//! inviter dials it. Both sides verify the other's transport key against the
//! `DeviceCard` in the vault before any vault data is trusted.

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

/// A running five-word pairing on this device: the code to show, when it
/// expires, and the wait for an existing device to join it.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobilePairingHandle {
    code: String,
    expires_unix: u64,
    session: Weak<SessionState>,
    listener: Mutex<Option<PairingListener>>,
    cancel: watch::Sender<bool>,
    joined: Mutex<Option<MobileVaultInfo>>,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobilePairingHandle {
    /// The five-word code to display, e.g. `violin-garden-tiger-lamp-zoo`.
    pub fn code(&self) -> String {
        self.code.clone()
    }

    /// Unix seconds after which the code no longer works.
    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }

    /// Blocks until an existing device enters the code, adopts the vault, and
    /// returns its info. Cancelled immediately by `cancel()` or `lock()`.
    pub fn wait_for_join(&self) -> Result<MobileVaultInfo> {
        if let Some(info) = self
            .joined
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
        let joiner = Arc::new(SessionJoiner {
            state: self.session.clone(),
            offer: Mutex::new(None),
            joined: Mutex::new(None),
        });
        let joiner_for_task = joiner.clone();
        run_async(async move {
            tokio::select! {
                result = listener.complete(joiner_for_task.as_ref()) => {
                    result.map(|_| ()).map_err(pair_error)
                }
                _ = session_cancel.changed() => Err(MobileError::Locked),
                _ = own_cancel.changed() => Err(MobileError::InvalidInput {
                    message: "pairing was cancelled".into(),
                }),
            }
        })?;
        let info = joiner
            .joined
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| MobileError::Corrupt {
                message: "pairing finished without adopting a vault".into(),
            })?;
        *self.joined.lock().unwrap_or_else(PoisonError::into_inner) = Some(info.clone());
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
    /// Starts a new five-word pairing on the running node.
    pub(crate) async fn start_join(
        self: &Arc<Self>,
        options: PairingOptions,
    ) -> Result<Arc<MobilePairingHandle>> {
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
            session: Arc::downgrade(self),
            listener: Mutex::new(Some(listener)),
            cancel,
            joined: Mutex::new(None),
        }))
    }

    /// Pairs this device into `vault` with the device holding `code`.
    pub(crate) async fn pair_with_code(
        self: &Arc<Self>,
        code: String,
        vault: Option<String>,
        options: PairingOptions,
    ) -> Result<MobileDeviceInfo> {
        let code: PairingCode = code.trim().parse().map_err(|error: deadbolt_net::Error| {
            MobileError::InvalidInput {
                message: error.to_string(),
            }
        })?;
        self.ensure_network().await?;
        let net = self.net_arc()?;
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
        let inviter = SessionInviter {
            state: self.clone(),
            vault,
            added: Mutex::new(None),
        };
        net.node
            .pair(&code, options, &inviter)
            .await
            .map_err(pair_error)?;
        inviter
            .added
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| MobileError::Corrupt {
                message: "pairing finished without adding the device".into(),
            })
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Shows a fresh five-word code and waits for an existing device to pair.
    pub fn start_iroh_join(&self) -> Result<Arc<MobilePairingHandle>> {
        self.start_iroh_join_with_options(PairingOptions::default())
    }

    /// Admits the device showing `code` into `vault` (the default vault when
    /// `None`). Returns the newly added device.
    pub fn approve_iroh_pairing(
        &self,
        code: String,
        vault: Option<String>,
    ) -> Result<MobileDeviceInfo> {
        self.approve_iroh_pairing_with_options(code, vault, PairingOptions::default())
    }
}

impl MobileSession {
    /// Rust-only variant with deterministic timeouts for tests.
    pub fn start_iroh_join_with_options(
        &self,
        options: PairingOptions,
    ) -> Result<Arc<MobilePairingHandle>> {
        let state = self.state.clone();
        run_async(async move { state.start_join(options).await })
    }

    /// Rust-only variant with deterministic timeouts for tests.
    pub fn approve_iroh_pairing_with_options(
        &self,
        code: String,
        vault: Option<String>,
        options: PairingOptions,
    ) -> Result<MobileDeviceInfo> {
        let state = self.state.clone();
        run_async(async move { state.pair_with_code(code, vault, options).await })
    }
}
