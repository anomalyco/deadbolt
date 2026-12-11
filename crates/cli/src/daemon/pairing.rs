//! Pairing blobs and the [`Joiner`]/[`Inviter`] implementations.
//!
//! ```text
//! offer   = JSON Offer   {vault id, vault name, inviter name + address}
//! join    = JSON JoinBlob {consent signature (bound to the inviter), device name + address}
//! welcome = [JSON WelcomeMeta {hints about the other members}, entry*]   (genesis first)
//! ```
//!
//! Both run only after the two devices proved the code to each other
//! (`deadbolt_net::pair`). A device that isn't set up joins on a node of its
//! own with a fresh device key, and keeps that key and the vault it received
//! in memory ([`Fresh`]) until the client sends a passphrase; only then is the
//! store created. The inviter commits the `Add` before it sends the welcome, so
//! a join abandoned at the passphrase leaves a member that was never seen,
//! which `devices remove` takes out like any other.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::disk::KdfParams;
use crate::lock;
use anyhow::{Context, Result, anyhow, bail};
use deadbolt_core::v2::DeviceKeys;
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_net::application;
pub(super) use deadbolt_net::application::{Offer, Welcomed};
use deadbolt_net::{
    Blob, HandlerError, Inviter, Joiner, Node, PairingCode, PairingContext, PairingOptions, PeerId,
    SyncHandler,
};
use tracing::info;
use zeroize::Zeroizing;

use super::session::{Addr, Loaded, clean_name};
use super::{Conversation, Daemon, short_id};
use crate::protocol::{CallerInfo, DeviceInfo, Event, QrPairMode, Reply, Secret, VaultInfo};

fn handler_error(error: anyhow::Error) -> HandlerError {
    format!("{error:#}").into()
}

/// The offer to the device whose pairing connection runs on transport key
/// `peer`.
pub(super) fn offer(
    s: &Loaded,
    vault: VaultId,
    peer: &PeerId,
    addr: Option<Addr>,
) -> Result<Vec<u8>> {
    s.ensure_usable()?;
    Ok(application::offer(s, vault, peer, addr)?)
}

pub(super) fn read_offer(offer: &[u8]) -> Result<(Offer, VaultId)> {
    application::read_offer(offer).context("reading the offer")
}

pub(super) fn join_blob(
    keys: &DeviceKeys,
    device_name: &str,
    inviter: DeviceId,
    vault: &VaultId,
    addr: Option<Addr>,
) -> Result<Vec<u8>> {
    Ok(application::join_blob(
        keys,
        device_name,
        inviter,
        vault,
        addr,
    )?)
}

pub(super) fn welcome(
    s: &mut Loaded,
    vault: VaultId,
    device: DeviceId,
    join: &[u8],
    fallback_addr: Option<Addr>,
) -> Result<(application::OutgoingHistory, DeviceInfo)> {
    s.ensure_usable()?;
    let blobs = application::welcome(s, vault, device, join, fallback_addr)?;
    Ok((blobs, s.device_info(&device, &HashSet::new())))
}

fn inviter_info(welcomed: &Welcomed) -> DeviceInfo {
    DeviceInfo {
        id: welcomed.inviter.to_string(),
        name: Some(clean_name(&welcomed.inviter_name)).filter(|n| !n.is_empty()),
        this: false,
        connected: true,
        last_seen: None,
    }
}

pub(super) fn verify_welcome(
    keys: &DeviceKeys,
    inviter: DeviceId,
    offer: Offer,
    welcome: application::WelcomeReplay,
) -> Result<Welcomed> {
    Ok(application::verify_welcome(keys, inviter, offer, welcome)?)
}

/// [`verify_welcome`] from the inviter on transport key `peer`: the device
/// the offer names, whose card in the welcomed vault must name `peer`.
pub(super) fn verify_welcome_from(
    keys: &DeviceKeys,
    peer: &PeerId,
    offer: Offer,
    welcome: application::WelcomeReplay,
) -> Result<Welcomed> {
    let inviter = offer.inviter()?;
    let welcomed = verify_welcome(keys, inviter, offer, welcome)?;
    application::check_transport(&welcomed.vault, &inviter, peer)?;
    Ok(welcomed)
}

/// Stores a checked welcome.
pub(super) fn adopt(s: &mut Loaded, welcomed: Welcomed) -> Result<VaultInfo> {
    let Welcomed {
        vault,
        inviter,
        inviter_name,
        inviter_addr,
        peers,
    } = welcomed;
    let id = vault.id();
    s.add_vault(vault)?;
    s.learn(&inviter, Some(&inviter_name), inviter_addr, peers);
    if let Err(error) = s.save_peers() {
        tracing::warn!(vault = %id, %error, "saving learned peers failed");
    }
    Ok(s.vault_info(&id))
}

#[cfg(test)]
pub(super) fn test_replay(
    s: &Loaded,
    mut history: application::OutgoingHistory,
) -> application::WelcomeReplay {
    use deadbolt_net::WelcomeSink;
    let mut replay = application::WelcomeReplay::default();
    while let Some(blob) = history.next(s, true).unwrap() {
        replay.push(blob).unwrap();
    }
    replay
}

#[cfg(test)]
pub(super) fn apply_welcome(
    s: &mut Loaded,
    inviter: DeviceId,
    offer: Offer,
    welcome: application::WelcomeReplay,
) -> Result<VaultInfo> {
    let welcomed = verify_welcome(&s.keys(), inviter, offer, welcome)?;
    adopt(s, welcomed)
}

/// A device that joined before it was set up: its key, its name and the
/// vault it received, held in memory until a passphrase arrives. Dropping it
/// discards them.
pub(super) struct Fresh {
    seed: Zeroizing<[u8; 32]>,
    name: String,
    welcomed: Welcomed,
}

impl Fresh {
    /// Creates the store with this key and stores the vault. Blocking (Argon2).
    pub(super) fn persist(
        self,
        dir: &Path,
        passphrase: &Secret,
        params: KdfParams,
    ) -> Result<(Loaded, VaultInfo)> {
        let mut loaded = Loaded::setup_with(
            dir,
            passphrase.expose().as_bytes(),
            &self.name,
            params,
            &self.seed,
        )?;
        let vault = adopt(&mut loaded, self.welcomed)?;
        Ok((loaded, vault))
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

/// Where the joining device keeps what it gets.
enum Home<'a> {
    /// The unlocked store: the welcome is stored as it arrives.
    Store(&'a Arc<Daemon>),
    /// Nothing yet: the device key the node runs on and this device's name.
    Memory(Box<Memory>),
}

struct Memory {
    seed: Zeroizing<[u8; 32]>,
    name: String,
    addr: Addr,
}

struct NewDevice<'a> {
    home: Home<'a>,
    offer: Mutex<Option<Offer>>,
    welcomed: Mutex<Option<Welcomed>>,
    /// With a store: the vault as stored, and the device that invited this one.
    joined: Mutex<Option<(VaultInfo, DeviceInfo)>>,
}

impl Joiner for NewDevice<'_> {
    type Welcome = application::WelcomeReplay;
    async fn join(&self, _: &PairingContext, offer: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        let (offer, vault) = read_offer(&offer).map_err(handler_error)?;
        let inviter = offer.inviter().map_err(|e| handler_error(e.into()))?;
        let join = match &self.home {
            Home::Store(daemon) => daemon.with(|s| {
                if s.contains_vault(&vault) {
                    bail!("this device already holds vault {}", offer.vault_name);
                }
                join_blob(
                    &s.keys(),
                    &s.meta.device_name,
                    inviter,
                    &vault,
                    Some(s.own_addr()),
                )
            }),
            Home::Memory(memory) => join_blob(
                &DeviceKeys::from_seed(&memory.seed),
                &memory.name,
                inviter,
                &vault,
                Some(memory.addr.clone()),
            ),
        }
        .map_err(handler_error)?;
        *lock(&self.offer) = Some(offer);
        Ok(join)
    }

    async fn receive(
        &self,
        ctx: &PairingContext,
        welcome: application::WelcomeReplay,
    ) -> Result<(), HandlerError> {
        let offer = lock(&self.offer).take().ok_or("no offer")?;
        let keys = match &self.home {
            Home::Store(daemon) => daemon.with(|s| Ok(s.keys())).map_err(handler_error)?,
            Home::Memory(memory) => DeviceKeys::from_seed(&memory.seed),
        };
        let welcomed =
            verify_welcome_from(&keys, &ctx.remote, offer, welcome).map_err(handler_error)?;
        match &self.home {
            Home::Store(daemon) => {
                let inviter = inviter_info(&welcomed);
                let vault = daemon
                    .with(|s| {
                        let info = adopt(s, welcomed)?;
                        daemon.refresh(s);
                        Ok(info)
                    })
                    .map_err(handler_error)?;
                *lock(&self.joined) = Some((vault, inviter));
            }
            Home::Memory(_) => {
                *lock(&self.welcomed) = Some(welcomed);
            }
        }
        Ok(())
    }
}

/// What a failed add tells the person at the existing device.
fn explain_add(error: deadbolt_net::Error) -> anyhow::Error {
    use deadbolt_net::Error;
    match error {
        Error::PairingExpired => anyhow!("the code expired (codes work for 5 minutes)"),
        Error::PairingCodeMismatch => anyhow!(
            "a device tried a wrong code, so this one no longer works. If that wasn't you, \
             someone may be trying to get in"
        ),
        Error::Remote(message) => anyhow!("the new device refused: {message}"),
        other => other.into(),
    }
}

/// What a failed join tells the person at the new device.
fn explain_join(error: deadbolt_net::Error) -> anyhow::Error {
    use deadbolt_net::Error;
    match error {
        Error::PairingNotFound => anyhow!(
            "no device is showing that code: check it, or add this device again (codes work \
             for 5 minutes)"
        ),
        Error::PairingCodeUsed => anyhow!(
            "that code was already used. If it wasn't you, someone else may have used it: add \
             this device again"
        ),
        Error::PairingCodeMismatch => anyhow!("the code didn't match: add this device again"),
        Error::OwnCode => {
            anyhow!("that code is from this device; type it on the device you are adding")
        }
        Error::Remote(message) => anyhow!("the other device refused: {message}"),
        other => other.into(),
    }
}

async fn fresh_node(daemon: &Daemon, seed: &[u8; 32]) -> Result<Node> {
    let config = daemon.node_config(super::session::node_key(seed))?;
    Ok(Node::spawn(config, Arc::new(|_: &PeerId| false), NoSync).await?)
}

/// `deadbolt join <code>`: join the vault of the device showing `code`.
pub async fn join(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    code: String,
    device_name: Option<String>,
    passphrase: Option<Secret>,
) -> Result<Reply> {
    let code: PairingCode = code.parse()?;
    let _pairing = daemon
        .pairing
        .try_lock()
        .map_err(|_| anyhow!("another pairing is already running on this device"))?;
    let set_up = crate::disk::is_initialized(&daemon.paths.data);
    // DELETABLE(v1-migrate): joining would hide a v1 store.
    if !set_up {
        super::refuse_v1_setup(&daemon.paths.data)?;
    }
    // A locked device fails here, before anything is looked for, so the
    // client can unlock and ask again.
    let (node, home) = if set_up {
        (daemon.with(|s| Ok(s.node.clone()))?, None)
    } else {
        if passphrase.as_ref().is_some_and(|p| p.expose().is_empty()) {
            bail!("the passphrase cannot be empty");
        }
        let name = clean_name(&device_name.unwrap_or_else(|| crate::prompt::device_name(None)));
        if name.is_empty() {
            bail!("the device name cannot be empty");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice())?;
        let node = fresh_node(daemon, &seed).await?;
        (node.clone(), Some((node, seed, name)))
    };
    let (fresh_node, home) = match home {
        None => (None, Home::Store(daemon)),
        Some((node, seed, name)) => (
            Some(node.clone()),
            Home::Memory(Box::new(Memory {
                seed,
                name,
                addr: Addr::from(node.addr()),
            })),
        ),
    };
    let device = NewDevice {
        home,
        offer: Mutex::default(),
        welcomed: Mutex::default(),
        joined: Mutex::default(),
    };
    let result = tokio::select! {
        result = node.pair(&code, find_options(), &device) => result.map_err(explain_join),
        _ = conv.closed() => Err(anyhow!("cancelled")),
    };
    // A device that isn't set up needs its node only to pair.
    if let Some(node) = &fresh_node {
        node.shutdown().await;
    }
    result?;
    let NewDevice {
        home,
        welcomed,
        joined,
        ..
    } = device;
    let vault = match home {
        Home::Store(_) => {
            let (vault, inviter) = joined
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .ok_or_else(|| anyhow!("pairing finished without a vault"))?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the vault is stored; the reply reports it even if the event can't go"
            )]
            let _ = conv
                .event(Event::Joined {
                    vault: vault.name.clone(),
                    inviter,
                    passphrase: false,
                })
                .await;
            vault
        }
        Home::Memory(memory) => {
            let Memory { seed, name, .. } = *memory;
            let welcomed = welcomed
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .ok_or_else(|| anyhow!("pairing finished without a vault"))?;
            let event = Event::Joined {
                vault: clean_name(welcomed.vault.name()),
                inviter: inviter_info(&welcomed),
                passphrase: passphrase.is_none(),
            };
            let fresh = Fresh {
                seed,
                name,
                welcomed,
            };
            let passphrase = match passphrase {
                Some(passphrase) => {
                    conv.event(event).await?;
                    passphrase
                }
                None => match conv.ask(event).await {
                    Some(answer) if answer.answer => answer
                        .passphrase
                        .ok_or_else(|| anyhow!("the answer carried no passphrase"))?,
                    _ => bail!("cancelled: nothing was saved on this device"),
                },
            };
            daemon.setup_joined(fresh, passphrase).await?
        }
    };
    // The vault's id, not its name: a name someone chose is theirs.
    info!(vault = %short_id(&vault.id), "joined vault");
    daemon.push_changes();
    Ok(Reply::Vault { vault })
}

struct ExistingDevice<'a> {
    daemon: &'a Arc<Daemon>,
    vault: VaultId,
    added: Mutex<Option<DeviceInfo>>,
}

impl Inviter for ExistingDevice<'_> {
    async fn offer(&self, ctx: &PairingContext) -> Result<Vec<u8>, HandlerError> {
        self.daemon
            .with_data(|s| offer(s, self.vault, &ctx.remote, Some(s.own_addr())))
            .map_err(handler_error)
    }

    async fn welcome(
        &self,
        ctx: &PairingContext,
        join: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let device =
            application::join_device(&join, &ctx.remote).map_err(|e| handler_error(e.into()))?;
        let (blobs, info) = self
            .daemon
            .with_data(|s| {
                let (blobs, info) = welcome(s, self.vault, device, &join, None)?;
                self.daemon.refresh(s);
                Ok((blobs, info))
            })
            .map_err(handler_error)?;
        *lock(&self.added) = Some(info);
        Ok(blobs.outgoing(|h| {
            self.daemon
                .with_data(|s| Ok(h.next(&**s, true)?))
                .map_err(handler_error)
        }))
    }
}

/// How long `join` looks for the device showing the code. A debug build's
/// tests look for a missing device only briefly.
fn find_options() -> PairingOptions {
    PairingOptions {
        find_timeout: crate::config::test_env("DEADBOLT_TEST_PAIR_FIND_SECS")
            .and_then(|secs| secs.parse().ok())
            .map_or(
                deadbolt_net::DEFAULT_FIND_TIMEOUT,
                std::time::Duration::from_secs,
            ),
        ..PairingOptions::default()
    }
}

/// `deadbolt devices add`: show a code (and, for a phone, a QR invite) and
/// admit the first device to use either into `vault`, with no approval
/// after: the code is the consent. Records the admission in Activity.
pub async fn add(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    caller: &CallerInfo,
    vault: Option<String>,
    mode: QrPairMode,
) -> Result<Reply> {
    let _pairing = daemon
        .pairing
        .try_lock()
        .map_err(|_| anyhow!("another pairing is already running on this device"))?;
    tokio::select! {
        result = daemon.wait_ready() => result?,
        _ = conv.closed() => bail!("cancelled"),
    }
    let (node, vault) = daemon.with_data(|s| {
        let id = s.resolve(vault.as_deref())?;
        let held = s.vault(&id);
        if !held.is_member(&s.id) {
            bail!("this device is no longer a member of {}", held.name());
        }
        Ok((s.node.clone(), id))
    })?;
    let ttl = crate::config::test_env("DEADBOLT_TEST_PAIR_TTL_SECS")
        .and_then(|secs| secs.parse().ok())
        .map_or(
            deadbolt_net::DEFAULT_PAIRING_TTL,
            std::time::Duration::from_secs,
        );
    let code = PairingCode::generate()?;
    let listener = node
        .start_pairing(
            &code,
            PairingOptions {
                ttl,
                ..PairingOptions::default()
            },
        )
        .await?;
    conv.event(Event::Code {
        code: code.to_string(),
        expires_unix: crate::config::now() + ttl.as_secs(),
    })
    .await?;
    drop(code);
    let inviter = ExistingDevice {
        daemon,
        vault,
        added: Mutex::default(),
    };
    let typed = async {
        listener.complete(&inviter).await.map_err(explain_add)?;
        let device = lock(&inviter.added)
            .take()
            .ok_or_else(|| anyhow!("pairing finished without adding the device"))?;
        let vault = daemon.with(|s| Ok(s.vault_info(&vault)))?;
        Ok::<_, anyhow::Error>((device, vault))
    };
    // A phone's QR invite runs beside the code. One that can't start (no
    // local network, no remote) leaves the code alone.
    let scanned = async {
        match crate::mobile_pair::qr_admit(daemon, conv, vec![vault.to_string()], false, mode).await
        {
            Ok((device, vaults)) => {
                let vault = vaults
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow!("the phone joined no vault"))?;
                Ok::<_, anyhow::Error>((device, vault))
            }
            Err(error) => {
                tracing::warn!("the QR invite ended: {error:#}");
                std::future::pending().await
            }
        }
    };
    let (device, vault) = tokio::select! {
        added = typed => added?,
        added = scanned => added?,
        _ = conv.closed() => bail!("cancelled"),
    };
    info!(
        vault = %short_id(&vault.id),
        device = %short_id(&device.id),
        "added device"
    );
    daemon.record(deadbolt_engine::activity::admitted(
        caller.clone(),
        crate::config::now(),
        vault.id.clone(),
        device.name.clone().unwrap_or_else(|| short_id(&device.id)),
    ));
    daemon.push_changes();
    Ok(Reply::Device { vault, device })
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadbolt_net::{Error as NetError, NodeConfig, PairingStream};
    #[cfg(unix)]
    use tokio::sync::{mpsc, watch};

    const KDF: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    async fn test_daemon(dir: &std::path::Path, name: &str) -> Arc<Daemon> {
        let loaded = Loaded::setup(dir, b"test", name, KDF).unwrap();
        let daemon = Daemon::new(super::super::tests::test_paths(dir), true, KDF);
        daemon.ready.send_replace(true);
        let node = Node::spawn(
            NodeConfig::local_only(loaded.node_key()),
            Arc::new(|_: &PeerId| false),
            super::super::sync::Handler(daemon.clone()),
        )
        .await
        .unwrap();
        *daemon.session.lock().unwrap() = Some(super::super::session::Session::new(
            loaded,
            node,
            daemon.next_epoch(),
        ));
        daemon
    }

    fn code() -> PairingCode {
        "violin-garden-tiger-lamp".parse().unwrap()
    }

    /// Runs the pairing exchange over an in-memory stream.
    async fn exchange(
        inviter: &impl Inviter,
        inviter_id: PeerId,
        joiner: &impl Joiner,
        joiner_id: PeerId,
    ) -> (deadbolt_net::Result<()>, deadbolt_net::Result<()>) {
        let (left, right) = tokio::io::duplex(64 * 1024);
        // The inviter shows the code and listens; the joiner dials with it.
        let listen = PairingStream::new(
            inviter_id,
            joiner_id,
            &code(),
            [5; 32],
            [9; 32],
            true,
            [1; 32],
        );
        let dial = PairingStream::new(
            joiner_id,
            inviter_id,
            &code(),
            [5; 32],
            [9; 32],
            false,
            [2; 32],
        );
        tokio::join!(
            async move {
                let (mut r, mut w) = tokio::io::split(left);
                listen
                    .prove(&mut w, &mut r)
                    .await?
                    .invite(&mut w, &mut r, 1 << 20, inviter)
                    .await
                    .map(|_| ())
            },
            async move {
                let (mut r, mut w) = tokio::io::split(right);
                dial.join(&mut w, &mut r, 1 << 20, joiner).await.map(|_| ())
            }
        )
    }

    /// The daemon's transport key: what a pairing connection names it by.
    fn id(daemon: &Daemon) -> PeerId {
        daemon
            .with(|s| Ok(*s.keys().net_public().as_bytes()))
            .unwrap()
    }

    fn dev(daemon: &Daemon) -> DeviceId {
        daemon.with(|s| Ok(s.id)).unwrap()
    }

    #[tokio::test]
    async fn a_set_up_device_joins_and_stores_the_vault() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let b = test_daemon(b_dir.path(), "beta").await;
        let vault = a.with(|s| s.create_vault("personal")).unwrap();
        let inviter = ExistingDevice {
            daemon: &a,
            vault,
            added: Mutex::default(),
        };
        let joiner = NewDevice {
            home: Home::Store(&b),
            offer: Mutex::default(),
            welcomed: Mutex::default(),
            joined: Mutex::default(),
        };
        let (invited, joined) = exchange(&inviter, id(&a), &joiner, id(&b)).await;
        invited.unwrap();
        joined.unwrap();
        assert_eq!(
            inviter
                .added
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .name
                .as_deref(),
            Some("beta")
        );
        let (info, by) = joiner.joined.lock().unwrap().take().unwrap();
        assert_eq!(info.name, "personal");
        assert_eq!(by.name.as_deref(), Some("alpha"));
        assert!(b.with(|s| Ok(s.vaults.contains_key(&vault))).unwrap());
        a.lock().await;
        b.lock().await;
    }

    /// Before its passphrase, a new device holds its key and the vault in
    /// memory only: nothing is on disk until `persist`, and dropping the join
    /// leaves nothing behind.
    #[tokio::test]
    async fn a_new_device_keeps_the_vault_in_memory_until_its_passphrase() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let vault = a.with(|s| s.create_vault("personal")).unwrap();
        let peer =
            deadbolt_core::Author::new(deadbolt_core::v2::DeviceKeys::from_seed(&[0x63; 32]), 0);
        let peer_addr = Addr {
            relay: None,
            direct: vec!["127.0.0.1:4567".parse().unwrap()],
        };
        a.with(|s| {
            let consent = peer.join_consent(&vault, &s.id);
            s.update(vault, |v, author| {
                Ok(v.add(author, peer.id(), peer.keys().kem_public(), consent)?)
            })?;
            s.learn(
                &peer.id(),
                Some("gamma"),
                Some(peer_addr.clone()),
                Default::default(),
            );
            s.save_peers()
        })
        .unwrap();
        for keep in [false, true] {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice()).unwrap();
            let b_keys = deadbolt_core::v2::DeviceKeys::from_seed(&seed);
            let b_id = *b_keys.net_public().as_bytes();
            let b_dev = b_keys.device_id();
            let inviter = ExistingDevice {
                daemon: &a,
                vault,
                added: Mutex::default(),
            };
            let joiner = NewDevice {
                home: Home::Memory(Box::new(Memory {
                    seed,
                    name: "beta".into(),
                    addr: Addr::default(),
                })),
                offer: Mutex::default(),
                welcomed: Mutex::default(),
                joined: Mutex::default(),
            };
            let (invited, joined) = exchange(&inviter, id(&a), &joiner, b_id).await;
            invited.unwrap();
            joined.unwrap();
            let store = b_dir.path().join(if keep { "kept" } else { "dropped" });
            assert!(!store.exists());
            let NewDevice { home, welcomed, .. } = joiner;
            let Home::Memory(memory) = home else {
                unreachable!()
            };
            let Memory { seed, name, .. } = *memory;
            let fresh = Fresh {
                seed,
                name,
                welcomed: welcomed.into_inner().unwrap().unwrap(),
            };
            if keep {
                let (loaded, info) = fresh.persist(&store, &Secret::new("pass"), KDF).unwrap();
                assert_eq!(info.name, "personal");
                assert_eq!(loaded.id, b_dev);
                assert_eq!(
                    loaded.peer(&peer.id()).unwrap().hint.addr.as_ref(),
                    Some(&peer_addr)
                );
                drop(loaded);
                let reopened = Loaded::open(&store, b"pass").unwrap();
                assert!(reopened.vaults.contains_key(&vault));
                assert_eq!(
                    reopened.peer(&peer.id()).unwrap().hint.addr.as_ref(),
                    Some(&peer_addr)
                );
                assert_eq!(reopened.meta.device_name, "beta");
                assert_eq!(
                    reopened.peer(&dev(&a)).unwrap().hint.name.as_deref(),
                    Some("alpha")
                );
            } else {
                drop(fresh);
                assert!(!store.exists());
                // The inviter admitted it; it shows as never seen until removed.
                let device = b_dev;
                assert!(a.with(|s| Ok(s.vault(&vault).is_member(&device))).unwrap());
                a.with(|s| s.update(vault, |v, key| Ok(v.remove(key, device)?)))
                    .unwrap();
            }
        }
        a.lock().await;
    }

    /// A set-up device whose earlier join was admitted but never stored on its
    /// side (it crashed, or was cancelled after the inviter committed) can pair
    /// again; a removed one can't.
    #[tokio::test]
    async fn an_unfinished_join_can_be_retried_but_a_removed_device_cannot_rejoin() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let b = test_daemon(b_dir.path(), "beta").await;
        let vault = a.with(|s| s.create_vault("personal")).unwrap();
        let (a_id, b_id) = (id(&a), id(&b));
        let b_dev = dev(&b);
        let a_dev = dev(&a);

        // The inviter commits b's Add, but b never stores the welcome.
        let join = b
            .with(|s| join_blob(&s.keys(), "beta", a_dev, &vault, None))
            .unwrap();
        a.with(|s| welcome(s, vault, b_dev, &join, None)).unwrap();
        let entries = a.with(|s| Ok(s.vault(&vault).frames().count())).unwrap();

        let inviter = ExistingDevice {
            daemon: &a,
            vault,
            added: Mutex::default(),
        };
        let joiner = NewDevice {
            home: Home::Store(&b),
            offer: Mutex::default(),
            welcomed: Mutex::default(),
            joined: Mutex::default(),
        };
        let (invited, joined) = exchange(&inviter, a_id, &joiner, b_id).await;
        invited.unwrap();
        joined.unwrap();
        assert!(b.with(|s| Ok(s.vaults.contains_key(&vault))).unwrap());
        // No second Add.
        assert_eq!(
            a.with(|s| Ok(s.vault(&vault).frames().count())).unwrap(),
            entries
        );

        a.with(|s| s.update(vault, |v, key| Ok(v.remove(key, b_dev)?)))
            .unwrap();
        let err = a
            .with(|s| welcome(s, vault, b_dev, &join, None))
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "that device was removed from personal and can't rejoin it"
        );
        let inviter = ExistingDevice {
            daemon: &a,
            vault,
            added: Mutex::default(),
        };
        let other = test_daemon(tempfile::tempdir().unwrap().path(), "gamma").await;
        let joiner = NewDevice {
            home: Home::Store(&other),
            offer: Mutex::default(),
            welcomed: Mutex::default(),
            joined: Mutex::default(),
        };
        // The removed key pairing again is refused before any offer goes out.
        let (invited, _) = exchange(&inviter, a_id, &joiner, b_id).await;
        assert!(
            matches!(&invited, Err(NetError::Handler(m)) if m.to_string().contains("removed")),
            "{invited:?}"
        );
        a.lock().await;
        b.lock().await;
        other.lock().await;
    }

    /// The inviter writes a joiner's `Add` and then its `DeviceCard`. A
    /// crash between the two leaves a member with no card; the retried
    /// welcome writes the card instead of skipping it with the `Add`.
    #[tokio::test]
    async fn a_retried_welcome_writes_the_card_an_interrupted_one_missed() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let b = test_daemon(b_dir.path(), "beta").await;
        let vault = a.with(|s| s.create_vault("personal")).unwrap();
        let a_dev = dev(&a);
        let b_dev = dev(&b);
        let (kem, net, consent, join) = b
            .with(|s| {
                let keys = s.keys();
                let consent = deadbolt_core::v2::sign_join_consent(&keys, &vault, &a_dev);
                let join = join_blob(&keys, "beta", a_dev, &vault, None)?;
                Ok((keys.kem_public(), keys.net_public(), consent, join))
            })
            .unwrap();
        // Only the Add landed.
        a.with(|s| s.update(vault, |v, key| Ok(v.add(key, b_dev, kem, consent)?)))
            .unwrap();
        let card = |a: &Daemon| {
            a.with(|s| Ok(s.vault(&vault).device_label(&b_dev).map(str::to_owned)))
                .unwrap()
        };
        assert_eq!(card(&a), None);
        let frames = a.with(|s| Ok(s.vault(&vault).frames().count())).unwrap();

        a.with(|s| welcome(s, vault, b_dev, &join, None)).unwrap();
        assert_eq!(card(&a), Some("beta".to_owned()));
        assert_eq!(
            a.with(|s| Ok(s.vault(&vault).device_net(&b_dev))).unwrap(),
            Some(net)
        );
        // The card, and no second Add.
        assert_eq!(
            a.with(|s| Ok(s.vault(&vault).frames().count())).unwrap(),
            frames + 1
        );
        // Complete now: another retry writes nothing.
        a.with(|s| welcome(s, vault, b_dev, &join, None)).unwrap();
        assert_eq!(
            a.with(|s| Ok(s.vault(&vault).frames().count())).unwrap(),
            frames + 1
        );
        a.lock().await;
        b.lock().await;
    }

    /// A welcome that admits the joiner but wraps no epoch key it can open
    /// (here, wrapped to the wrong KEM key) would store a vault this device
    /// can never read: it's refused.
    #[tokio::test]
    async fn a_welcome_the_joiner_cannot_read_is_refused() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let b = test_daemon(b_dir.path(), "beta").await;
        let vault = a.with(|s| s.create_vault("personal")).unwrap();
        let a_dev = dev(&a);
        let b_dev = dev(&b);
        let b_net = id(&b);
        let wrong = DeviceKeys::from_seed(&[9; 32]).kem_public();
        let (consent, join) = b
            .with(|s| {
                let keys = s.keys();
                // Consent to the wrong KEM key, signed as the joiner.
                let mut consent = deadbolt_core::v2::sign_join_consent(&keys, &vault, &a_dev);
                consent.consent = deadbolt_core::v2::sign(
                    keys.sign_key(),
                    &deadbolt_core::v2::join_consent_message(
                        &vault,
                        &a_dev,
                        &keys.device_id(),
                        &wrong,
                        &keys.net_public(),
                    ),
                );
                Ok((consent, join_blob(&keys, "beta", a_dev, &vault, None)?))
            })
            .unwrap();
        a.with(|s| s.update(vault, |v, key| Ok(v.add(key, b_dev, wrong, consent)?)))
            .unwrap();
        let (offered, replay) = a
            .with(|s| {
                let (offered, _) = read_offer(&offer(s, vault, &b_net, None)?)?;
                let (history, _) = welcome(s, vault, b_dev, &join, None)?;
                Ok((offered, test_replay(s, history)))
            })
            .unwrap();
        let err = b
            .with(|s| verify_welcome(&s.keys(), a_dev, offered, replay))
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("gives this device no key"),
            "{err:#}"
        );
        a.lock().await;
        b.lock().await;
    }

    #[tokio::test]
    async fn bad_offers_are_refused_before_consent() {
        struct BadInviter(Vec<u8>);
        impl Inviter for BadInviter {
            async fn offer(&self, _: &PairingContext) -> Result<Vec<u8>, HandlerError> {
                Ok(self.0.clone())
            }
            async fn welcome(
                &self,
                _: &PairingContext,
                _: Vec<u8>,
            ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
                unreachable!("the joiner must refuse before sending its consent")
            }
        }

        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let a = test_daemon(a_dir.path(), "alpha").await;
        let b = test_daemon(b_dir.path(), "beta").await;
        let held = b.with(|s| s.create_vault("mine")).unwrap();
        let other = a.with(|s| s.create_vault("work")).unwrap();
        let named = |vault: String, name: &str| {
            serde_json::to_vec(&Offer {
                v: 3,
                vault,
                vault_name: name.into(),
                device: dev(&a).to_string(),
                name: "alpha".into(),
                addr: None,
            })
            .unwrap()
        };
        for bad in [
            b"not-json".to_vec(),
            named(other.to_string(), "work\x1b[31m"),
            named("not-a-vault-id".into(), "work"),
            named(held.to_string(), "mine"),
        ] {
            let joiner = NewDevice {
                home: Home::Store(&b),
                offer: Mutex::default(),
                welcomed: Mutex::default(),
                joined: Mutex::default(),
            };
            let (_, joined) = exchange(&BadInviter(bad), id(&a), &joiner, id(&b)).await;
            assert!(matches!(joined, Err(NetError::Handler(_))), "{joined:?}");
        }
        a.lock().await;
        b.lock().await;
    }

    /// The daemon's side of a join, through a conversation: the passphrase is
    /// asked for only after pairing, and hanging up then discards everything.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_join_waits_for_its_passphrase_and_hanging_up_discards_it() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(super::super::tests::test_paths(dir.path()), true, KDF);
        let (socket, _client) = tokio::net::UnixStream::pair().unwrap();
        let (_, write) = socket.into_split();
        let (closed, closed_rx) = watch::channel(false);
        let (_answers, answers) = mpsc::channel(1);
        let conv = Conversation {
            write: tokio::sync::Mutex::new(write),
            answers: tokio::sync::Mutex::new(answers),
            closed: closed_rx,
        };
        closed.send_replace(true);
        let error = join(
            &daemon,
            &conv,
            "violin-garden-tiger-lamp".into(),
            Some("beta".into()),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "cancelled");
        assert!(!crate::disk::is_initialized(dir.path()));
    }
}
