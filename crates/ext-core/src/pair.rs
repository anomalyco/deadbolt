//! Four-word pairing (`deadbolt/pair/4`), wire-compatible with the daemon's
//! and the phone's: a device in the vault shows a code (Add device), and the
//! new device types it (Join). Using the code is the whole approval.
//!
//! A device that isn't set up joins on a node of its own with a fresh device
//! key, and keeps that key and the vault it received in memory ([`Fresh`])
//! until its passphrase is chosen; only then is anything stored, so a join
//! abandoned before the passphrase saves nothing here (the inviter has
//! already admitted it: a member that was never seen, which Devices removes
//! like any other).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use deadbolt_core::VaultId;
use deadbolt_core::v2::DeviceKeys;
use deadbolt_engine::Engine;
use deadbolt_net::application::{self, Addr, Offer, WelcomeReplay, Welcomed, clean_name};
use deadbolt_net::{
    Blob, HandlerError, Inviter, Joiner, Node, PairingCode, PairingContext, PairingListener,
    PairingOptions, PeerId, SyncHandler,
};
use deadbolt_proto::daemon::DeviceInfo;
use serde::Serialize;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::files::Files;
use crate::kdf::KdfParams;
use crate::net::{EngineState, handler_error};
use crate::session::{Session, Shared, WallClock, lock};
use crate::store::ExtStore;
use crate::{Events, NetConfig};

/// What a failed add tells the person at this device.
fn explain_add(error: deadbolt_net::Error) -> anyhow::Error {
    use deadbolt_net::Error;
    match error {
        Error::PairingExpired => anyhow!("The code expired. Codes work for 5 minutes."),
        Error::PairingCodeMismatch => anyhow!(
            "A device tried a wrong code, so this one no longer works. If that wasn’t you, someone may be trying to get in."
        ),
        Error::Remote(message) => anyhow!("The new device refused: {message}"),
        other => other.into(),
    }
}

/// What a failed join tells the person at the new device.
fn explain_join(error: deadbolt_net::Error) -> anyhow::Error {
    use deadbolt_net::Error;
    match error {
        Error::PairingNotFound => anyhow!(
            "No device is showing that code. Check it, or show a new one (codes work for 5 minutes)."
        ),
        Error::PairingCodeUsed => anyhow!(
            "That code was already used. If it wasn’t you, someone else may have used it: show a new one."
        ),
        Error::PairingCodeMismatch => {
            anyhow!("The code didn’t match. Show a new one and try again.")
        }
        Error::OwnCode => {
            anyhow!("That code is from this device. Type it on the device you’re adding.")
        }
        Error::InvalidCode(_) => {
            anyhow!("That isn’t a code. It’s four words, like violin garden tiger lamp.")
        }
        Error::Remote(message) => anyhow!("The other device refused: {message}"),
        other => other.into(),
    }
}

/// The code this device shows while Add device waits.
pub(crate) struct Adding {
    vault: VaultId,
    listener: Option<PairingListener>,
    cancel: watch::Sender<bool>,
}

impl Drop for Adding {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    pub code: String,
    /// Unix seconds after which the code no longer works.
    pub expires: u64,
}

struct ExistingDevice {
    session: Arc<Session>,
    vault: VaultId,
    added: Mutex<Option<DeviceInfo>>,
}

impl Inviter for ExistingDevice {
    async fn offer(&self, ctx: &PairingContext) -> Result<Vec<u8>, HandlerError> {
        let addr = self.session.current_addr();
        let mut engine = self.session.engine();
        engine.ensure_usable().map_err(handler_error)?;
        application::offer(&EngineState(&mut engine), self.vault, &ctx.remote, addr)
            .map_err(|e| handler_error(format!("{e:#}")))
    }

    async fn welcome(
        &self,
        ctx: &PairingContext,
        join: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let device = application::join_device(&join, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let (history, info, changes) = {
            let mut engine = self.session.engine();
            engine.ensure_usable().map_err(handler_error)?;
            let history = application::welcome(
                &mut EngineState(&mut engine),
                self.vault,
                device,
                &join,
                None,
            )
            .map_err(|e| handler_error(format!("{e:#}")))?;
            self.session.refresh_membership(&engine);
            let info = engine.device_info(&device, &HashSet::new());
            (history, info, std::mem::take(&mut engine.changes))
        };
        // The new device's Add is this device's frame: durable before it goes.
        self.session.durable().await;
        self.session.tell_changes(&changes);
        self.session.push_changes();
        *lock(&self.added) = Some(info);
        let session = Arc::downgrade(&self.session);
        Ok(history.outgoing(move |history| {
            let session = session.upgrade().ok_or_else(|| handler_error("locked"))?;
            let mut engine = session.engine();
            history
                .next(&EngineState(&mut engine), true)
                .map_err(|e| handler_error(format!("{e:#}")))
        }))
    }
}

impl Session {
    /// Add device: shows a fresh code for `vault` (the default with none).
    pub async fn start_add(self: &Arc<Self>, vault: Option<String>) -> Result<Shown> {
        let vault = self.read(|engine| -> Result<VaultId> {
            let id = engine.resolve(vault.as_deref())?;
            if !engine.vault(&id).is_member(&engine.id) {
                return Err(anyhow!("this device is no longer a member of that vault"));
            }
            Ok(id)
        })?;
        self.ensure_network().await?;
        let net = self.net().ok_or_else(|| anyhow!("locked"))?;
        let code = PairingCode::generate()?;
        let options = PairingOptions::default();
        let listener = net
            .node
            .start_pairing(&code, options)
            .await
            .map_err(explain_add)?;
        let expires = crate::session::WallClock
            .now_secs()
            .saturating_add(options.ttl.as_secs());
        *lock(&self.adding) = Some(Adding {
            vault,
            listener: Some(listener),
            cancel: watch::channel(false).0,
        });
        Ok(Shown {
            code: code.to_string(),
            expires,
        })
    }

    /// Waits for a new device to use the code shown, and admits it.
    pub async fn wait_add(self: &Arc<Self>) -> Result<DeviceInfo> {
        let (vault, listener, mut cancelled) = {
            let mut adding = lock(&self.adding);
            let adding = adding
                .as_mut()
                .ok_or_else(|| anyhow!("no code is showing"))?;
            let listener = adding
                .listener
                .take()
                .ok_or_else(|| anyhow!("already waiting for that code"))?;
            (adding.vault, listener, adding.cancel.subscribe())
        };
        let inviter = ExistingDevice {
            session: self.clone(),
            vault,
            added: Mutex::new(None),
        };
        let result = tokio::select! {
            result = listener.complete(&inviter) => result.map(drop).map_err(explain_add),
            _ = cancelled.wait_for(|c| *c) => Err(anyhow!("cancelled")),
            () = self.closing() => Err(anyhow!("locked")),
        };
        lock(&self.adding).take();
        result?;
        lock(&inviter.added)
            .take()
            .ok_or_else(|| anyhow!("pairing finished without adding the device"))
    }

    /// Ends the code showing, if any.
    pub fn cancel_add(&self) {
        lock(&self.adding).take();
    }
}

/// A device that joined before it was set up: its key, its name and the
/// vault it received, in memory until the passphrase. Dropping it forgets
/// them all.
pub struct Fresh {
    seed: Zeroizing<[u8; 32]>,
    name: String,
    welcomed: Welcomed,
}

/// What the person sees once the vault has arrived.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Arrived {
    pub vault: String,
    pub inviter: String,
}

impl Fresh {
    pub fn arrived(&self) -> Arrived {
        Arrived {
            vault: clean_name(self.welcomed.vault.name()),
            inviter: clean_name(&self.welcomed.inviter_name),
        }
    }

    /// Sets the device up with this key and stores the vault. Blocking (Argon2).
    pub fn persist(
        self,
        files: &Files,
        passphrase: &[u8],
        params: KdfParams,
        events: Events,
        net_config: NetConfig,
    ) -> Result<Arc<Session>> {
        let store = Arc::new(ExtStore::init(files, passphrase, &self.seed, params)?);
        let mut engine = Engine::create(
            Box::new(Shared(store.clone())),
            Box::new(WallClock),
            &self.name,
        )?;
        let Welcomed {
            vault,
            inviter,
            inviter_name,
            inviter_addr,
            peers,
        } = self.welcomed;
        engine.add_vault(vault)?;
        engine.learn(&inviter, Some(&inviter_name), inviter_addr, peers);
        if let Err(error) = engine.save_peers() {
            tracing::warn!(%error, "saving learned peers failed");
        }
        engine.changes = Default::default();
        Ok(Session::new(store, engine, events, net_config))
    }
}

/// The node of a device that isn't set up refuses every sync.
struct NoSync;

impl SyncHandler for NoSync {
    type ReceiveState = ();

    async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
        Err("this device is not set up".into())
    }
    async fn missing_for(
        &self,
        _: PeerId,
        _: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        Err("this device is not set up".into())
    }
    async fn receive(
        &self,
        _: PeerId,
        _: Vec<Blob>,
        _: &mut (),
        _: bool,
    ) -> Result<(), HandlerError> {
        Err("this device is not set up".into())
    }
}

struct NewDevice {
    keys: DeviceKeys,
    name: String,
    addr: Addr,
    offer: Mutex<Option<Offer>>,
    welcomed: Mutex<Option<Welcomed>>,
}

impl Joiner for NewDevice {
    type Welcome = WelcomeReplay;

    async fn join(&self, _: &PairingContext, offer: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        let (offer, vault) =
            application::read_offer(&offer).map_err(|e| handler_error(format!("{e:#}")))?;
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let join = application::join_blob(
            &self.keys,
            &self.name,
            inviter,
            &vault,
            Some(self.addr.clone()),
        )
        .map_err(|e| handler_error(format!("{e:#}")))?;
        *lock(&self.offer) = Some(offer);
        Ok(join)
    }

    async fn receive(
        &self,
        ctx: &PairingContext,
        welcome: WelcomeReplay,
    ) -> Result<(), HandlerError> {
        let offer = lock(&self.offer).take().ok_or("no offer")?;
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let welcomed = application::verify_welcome(&self.keys, inviter, offer, welcome)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        application::check_transport(&welcomed.vault, &inviter, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        *lock(&self.welcomed) = Some(welcomed);
        Ok(())
    }
}

/// Joins the vault of the device showing `code` as a new device named
/// `name`, holding what arrives in memory.
pub async fn join_fresh(
    code: &str,
    name: &str,
    net_config: &NetConfig,
    options: PairingOptions,
) -> Result<Fresh> {
    let code: PairingCode = code.trim().parse().map_err(explain_join)?;
    let name = clean_name(name);
    if name.is_empty() {
        return Err(anyhow!("the device name cannot be empty"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| anyhow!("rng: {e}"))?;
    let keys = DeviceKeys::from_seed(&seed);
    let config = net_config(*keys.net_key().to_bytes());
    let node = Node::spawn(config, Arc::new(|_: &PeerId| false), NoSync).await?;
    node.online(std::time::Duration::from_secs(5)).await;
    let device = NewDevice {
        keys,
        name: name.clone(),
        addr: Addr::from(node.addr()),
        offer: Mutex::default(),
        welcomed: Mutex::default(),
    };
    let result = node.pair(&code, options, &device).await;
    node.shutdown().await;
    result.map_err(explain_join)?;
    let welcomed = lock(&device.welcomed)
        .take()
        .ok_or_else(|| anyhow!("pairing finished without a vault"))?;
    Ok(Fresh {
        seed,
        name,
        welcomed,
    })
}
