//! First run through a join: the vault arrives before this device is set up.
//!
//! The mobile port of the daemon's "Welcome & passphrase last"
//! (`crates/cli/src/daemon/pairing.rs` `Fresh`, `Home::Memory`): a fresh
//! device key pairs on a node of its own that refuses every sync, the welcome
//! is verified and held in memory, and the store is created on that same key
//! only when the device's passphrase arrives ([`MobilePendingJoin::finish`]).
//! Cancelling or dropping before then saves nothing. The inviter has already
//! committed this device's `Add`, so an abandoned join leaves a member that
//! was never seen, which Remove takes out like any other; a failed attempt
//! retried on the same object keeps its key, so the inviter's retried welcome
//! adds no second `Add`.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use deadbolt_core::v2::DeviceKeys;
use deadbolt_net::application::{self, Addr, Offer, WelcomeReplay, Welcomed};
use deadbolt_net::{
    Blob, HandlerError, Joiner, Node, NodeConfig, PairingCode, PairingContext, PairingOptions,
    PeerId, SyncHandler,
};
use deadbolt_proto::peer::clean_name;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::pair::join_error;
use crate::pair::{self, JoinCleanupState, PreparedMultiJoin, QrInvite};
use crate::remote::run_async;
use crate::session::{
    DECIDE_PASS_BUDGET, MobileSession, check_new_passphrase, device_label, outbox,
    pair_pass_budget, resolve_now,
};
use crate::store::{KdfParams, random_key};
use crate::types::{MobileError, MobilePairPreview, MobilePendingJoinInfo, Result};

fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

fn cancelled() -> MobileError {
    MobileError::InvalidInput {
        message: "the join was cancelled; nothing was saved on this device".into(),
    }
}

/// What a join brought, held until the passphrase.
enum Arrived {
    /// Four words over iroh: one vault.
    Code(Box<Welcomed>),
    /// A `dbjoin1:` invite: the vaults picked from it.
    Invite(Box<PreparedMultiJoin>),
}

impl Arrived {
    fn info(&self) -> MobilePendingJoinInfo {
        match self {
            Arrived::Code(welcomed) => MobilePendingJoinInfo {
                vaults: vec![clean_name(welcomed.vault.name())],
                inviter_name: clean_name(&welcomed.inviter_name),
            },
            Arrived::Invite(prepared) => MobilePendingJoinInfo {
                vaults: prepared
                    .vaults
                    .iter()
                    .map(|v| clean_name(v.vault.name()))
                    .collect(),
                inviter_name: clean_name(&prepared.inviter_name),
            },
        }
    }
}

/// A join on a device that isn't set up yet: its key, its name and, once
/// paired, the vault it received, all in memory. Dropping it discards them.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobilePendingJoin {
    seed: Zeroizing<[u8; 32]>,
    name: String,
    arrived: Mutex<Option<Arrived>>,
    running: AtomicBool,
    cancel: watch::Sender<bool>,
}

/// Clears `running` when a join attempt ends, however it ends.
struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobilePendingJoin {
    /// A fresh device key for a device named `device_name`. Nothing is
    /// written anywhere.
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn new(device_name: String) -> Result<Arc<Self>> {
        let (cancel, _) = watch::channel(false);
        Ok(Arc::new(Self {
            seed: random_key()?,
            name: device_label(&device_name),
            arrived: Mutex::new(None),
            running: AtomicBool::new(false),
            cancel,
        }))
    }

    /// Joins the vault of the device showing the four-word `code`, holding
    /// it in memory. Blocks until the vault arrives or the join fails; a
    /// failed join can be tried again on this same object.
    pub fn join_iroh(&self, code: String) -> Result<MobilePendingJoinInfo> {
        self.join_iroh_with_options(code, PairingOptions::default(), NodeConfig::new)
    }

    /// Checks a `dbjoin1:` invite and lists the vaults it offers, without
    /// sending anything.
    pub fn inspect_qr_invite(
        &self,
        qr_payload: String,
        now_unix: u64,
    ) -> Result<MobilePairPreview> {
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let held = HashSet::new();
        run_async(async move {
            tokio::time::timeout(
                DECIDE_PASS_BUDGET,
                pair::inspect_invite(&qr_payload, &held, now),
            )
            .await
            .map_err(|_| MobileError::Network {
                message: "network request timed out".into(),
            })?
        })
    }

    /// Joins the vaults picked from a `dbjoin1:` invite, holding them in
    /// memory. Blocks like [`Self::join_iroh`].
    pub fn accept_qr_invite(
        &self,
        qr_payload: String,
        selected_vault_ids: Vec<String>,
        now_unix: u64,
    ) -> Result<MobilePendingJoinInfo> {
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let selected = pair::parse_selected_vaults(&selected_vault_ids)?;
        let invite = QrInvite::decode(&qr_payload)?;
        let _running = self.start()?;
        let keys = DeviceKeys::from_seed(&self.seed);
        let name = self.name.clone();
        let cleanup = Arc::new(JoinCleanupState::from_invite(&invite));
        let mut cancel = self.cancel.subscribe();
        let budget = pair_pass_budget();
        let task_cleanup = cleanup.clone();
        let result = run_async(async move {
            if *cancel.borrow_and_update() {
                return Err(cancelled());
            }
            let prepare =
                pair::prepare_accept_invite(invite, selected, keys, name, now, task_cleanup);
            tokio::select! {
                result = tokio::time::timeout(budget, prepare) => {
                    result.map_err(|_| MobileError::Network {
                        message: "the join timed out".into(),
                    })?
                }
                _ = cancel.changed() => Err(cancelled()),
            }
        });
        cleanup.run_if_needed();
        self.arrive(Arrived::Invite(Box::new(result?)))
    }

    /// Whether a vault has arrived and waits for this device's passphrase.
    pub fn has_arrived(&self) -> bool {
        self.lock_arrived().is_some()
    }

    /// Sets this device up with `passphrase` on the key that joined, stores
    /// what arrived, and returns the unlocked session. A passphrase that's
    /// too short or weak is refused and the vault keeps waiting.
    pub fn finish(&self, data_dir: String, passphrase: String) -> Result<Arc<MobileSession>> {
        let passphrase = Zeroizing::new(passphrase);
        self.finish_with_params(Path::new(&data_dir), None, &passphrase, KdfParams::DEFAULT)
    }

    /// [`Self::finish`] for the split private/shared layout.
    pub fn finish_split(
        &self,
        private_dir: String,
        shared_dir: String,
        passphrase: String,
    ) -> Result<Arc<MobileSession>> {
        let passphrase = Zeroizing::new(passphrase);
        self.finish_with_params(
            Path::new(&private_dir),
            Some(Path::new(&shared_dir)),
            &passphrase,
            KdfParams::DEFAULT,
        )
    }

    /// Ends a running join and discards what arrived. Nothing was saved.
    pub fn cancel(&self) {
        self.cancel.send_replace(true);
        self.lock_arrived().take();
    }
}

impl MobilePendingJoin {
    fn lock_arrived(&self) -> std::sync::MutexGuard<'_, Option<Arrived>> {
        self.arrived.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self) -> Result<Running<'_>> {
        if *self.cancel.borrow() {
            return Err(cancelled());
        }
        if self.lock_arrived().is_some() {
            return Err(MobileError::Conflict {
                message: "a vault already arrived; choose this device's passphrase".into(),
            });
        }
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(MobileError::Conflict {
                message: "a join is already running".into(),
            });
        }
        Ok(Running(&self.running))
    }

    fn arrive(&self, arrived: Arrived) -> Result<MobilePendingJoinInfo> {
        let mut slot = self.lock_arrived();
        if *self.cancel.borrow() {
            return Err(cancelled());
        }
        let info = arrived.info();
        *slot = Some(arrived);
        Ok(info)
    }

    /// Rust-only: [`Self::join_iroh`] with test timeouts and a node built by
    /// `config` from this device's transport key (`NodeConfig::local_only`).
    pub fn join_iroh_with_options(
        &self,
        code: String,
        options: PairingOptions,
        config: impl FnOnce([u8; 32]) -> NodeConfig,
    ) -> Result<MobilePendingJoinInfo> {
        let code: PairingCode = code.trim().parse().map_err(|error: deadbolt_net::Error| {
            MobileError::InvalidInput {
                message: error.to_string(),
            }
        })?;
        let _running = self.start()?;
        let keys = DeviceKeys::from_seed(&self.seed);
        let config = config(*keys.net_key().to_bytes());
        let name = self.name.clone();
        let mut cancel = self.cancel.subscribe();
        let welcomed = run_async(async move {
            if *cancel.borrow_and_update() {
                return Err(cancelled());
            }
            let node = Node::spawn(config, Arc::new(|_: &PeerId| false), NoSync)
                .await
                .map_err(super::network_error)?;
            node.online(super::RELAY_WAIT).await;
            let joiner = FreshJoiner {
                keys,
                name,
                addr: Addr::from(node.addr()),
                offer: Mutex::new(None),
                welcomed: Mutex::new(None),
            };
            let result = tokio::select! {
                result = node.pair(&code, options, &joiner) => result.map(|_| ()).map_err(join_error),
                _ = cancel.changed() => Err(cancelled()),
            };
            // A device that isn't set up needs its node only to pair.
            node.shutdown().await;
            result?;
            joiner
                .welcomed
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .ok_or_else(|| MobileError::Corrupt {
                    message: "pairing finished without a vault".into(),
                })
        })?;
        self.arrive(Arrived::Code(Box::new(welcomed)))
    }

    /// Rust-only: [`Self::finish`] with explicit `KdfParams`.
    pub fn finish_with_params(
        &self,
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<Arc<MobileSession>> {
        check_new_passphrase(passphrase)?;
        let mut slot = self.lock_arrived();
        if *self.cancel.borrow() {
            return Err(cancelled());
        }
        if slot.is_none() {
            return Err(MobileError::InvalidInput {
                message: "no vault has arrived yet".into(),
            });
        }
        let session = MobileSession::create_with_seed(
            private_dir,
            shared_dir,
            passphrase,
            &self.name,
            params,
            &self.seed,
        )?;
        let arrived = slot.take().ok_or_else(cancelled)?;
        drop(slot);
        session.adopt(arrived)?;
        Ok(session)
    }
}

impl MobileSession {
    /// Stores what a pending join received, then lets the scheduler push
    /// this device's card to the inviter as soon as the network starts.
    fn adopt(&self, arrived: Arrived) -> Result<()> {
        let mut s = self.lock_inner()?;
        match arrived {
            Arrived::Code(welcomed) => {
                let Welcomed {
                    vault,
                    inviter,
                    inviter_name,
                    inviter_addr,
                    peers,
                } = *welcomed;
                s.engine
                    .add_vault(vault)
                    .map_err(MobileError::from_anyhow)?;
                s.engine
                    .learn(&inviter, Some(&inviter_name), inviter_addr, peers);
                if let Err(error) = s.engine.save_peers() {
                    tracing::warn!(%error, "saving learned peers failed");
                }
            }
            Arrived::Invite(prepared) => {
                let now = resolve_now(0);
                let added = pair::install_accepted_invites(&mut s.engine, *prepared)?;
                for vault in added {
                    drop(outbox::repack_vault(&mut s, vault, now));
                }
            }
        }
        drop(s);
        self.state.push_changes();
        Ok(())
    }
}

/// The node of a device that isn't set up refuses every sync.
struct NoSync;

impl SyncHandler for NoSync {
    type ReceiveState = ();

    async fn heads(&self, _: PeerId) -> std::result::Result<Vec<u8>, HandlerError> {
        Err("this device is not set up".into())
    }

    async fn missing_for(
        &self,
        _: PeerId,
        _: Vec<u8>,
    ) -> std::result::Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        Err("this device is not set up".into())
    }

    async fn receive(
        &self,
        _: PeerId,
        _: Vec<Blob>,
        _: &mut (),
        _: bool,
    ) -> std::result::Result<(), HandlerError> {
        Err("this device is not set up".into())
    }
}

/// New-device side of a pairing before set up: consents with the fresh key
/// and keeps the verified welcome.
struct FreshJoiner {
    keys: DeviceKeys,
    name: String,
    addr: Addr,
    offer: Mutex<Option<Offer>>,
    welcomed: Mutex<Option<Welcomed>>,
}

impl Joiner for FreshJoiner {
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
        let blob = application::join_blob(
            &self.keys,
            &self.name,
            inviter,
            &vault,
            Some(self.addr.clone()),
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
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let welcomed = application::verify_welcome(&self.keys, inviter, offer, welcome)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        application::check_transport(&welcomed.vault, &inviter, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        *self.welcomed.lock().unwrap_or_else(PoisonError::into_inner) = Some(welcomed);
        Ok(())
    }
}
