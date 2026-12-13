//! Bridges between the mobile engine and `deadbolt-net`'s application layer:
//! the sync/pairing `State` adapter, the membership gate, and peer addresses.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use deadbolt_core::v2::NetPublic;
use deadbolt_core::{Author, DeviceId, Vault, VaultId, VaultWrite};
use deadbolt_engine::Engine;
use deadbolt_net::application::{self, Addr, Hint};
use deadbolt_net::{Membership, PeerAddr, PeerId};

/// The engine as the application layer's `State`: exactly the daemon's
/// semantics (commit before publishing, persist peers after learning).
pub(crate) struct EngineState<'a>(pub &'a mut Engine);

impl application::State for EngineState<'_> {
    type Error = anyhow::Error;

    fn device_id(&self) -> DeviceId {
        self.0.id
    }

    fn device_name(&self) -> &str {
        &self.0.meta.device_name
    }

    fn vaults(&self) -> impl Iterator<Item = &Vault> {
        self.0.vaults.values()
    }

    fn hints_for(&self, peer: &DeviceId) -> BTreeMap<String, Hint> {
        self.0.hints_for(peer)
    }

    fn update<T>(
        &mut self,
        id: VaultId,
        change: impl FnOnce(&mut VaultWrite<'_>, &Author) -> Result<T, application::Error>,
    ) -> Result<T, Self::Error> {
        self.0
            .update(id, |vault, author| Ok(change(vault, author)?))
    }

    fn learn(
        &mut self,
        peer: &DeviceId,
        name: &str,
        addr: Option<Addr>,
        hints: BTreeMap<String, Hint>,
    ) -> Result<(), Self::Error> {
        self.0.learn(peer, Some(name), addr, hints);
        self.0.save_peers()
    }

    fn received(&mut self, peer: &DeviceId) -> Result<(), Self::Error> {
        let now = self.0.now();
        self.0.peer_mut(peer).last_seen = Some(now);
        self.0.save_peers()
    }
}

/// The two member sets the transport gate consults, refreshed from the engine
/// after membership changes: `sync` also admits removed devices (so a lost
/// removal race can be repaired), `approve` strictly active members only.
#[derive(Default)]
pub(crate) struct MobileMembership {
    sync: RwLock<HashSet<PeerId>>,
    approve: RwLock<HashSet<PeerId>>,
    /// This device is an active member of at least one held vault; only such
    /// a device takes introductions.
    has_vault: AtomicBool,
}

impl MobileMembership {
    pub(crate) fn refresh(&self, engine: &Engine) {
        let sync: HashSet<PeerId> = engine
            .admitted_nets()
            .iter()
            .map(NetPublic::as_bytes)
            .copied()
            .collect();
        let approve: HashSet<PeerId> = engine
            .active_approval_nets()
            .iter()
            .map(NetPublic::as_bytes)
            .copied()
            .collect();
        *self.sync.write().unwrap_or_else(PoisonError::into_inner) = sync;
        *self.approve.write().unwrap_or_else(PoisonError::into_inner) = approve;
        self.has_vault.store(
            engine.vaults.values().any(|v| v.is_member(&engine.id)),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn is_admitted(&self, id: &PeerId) -> bool {
        self.sync
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
    }

    pub(crate) fn may_approve(&self, id: &PeerId) -> bool {
        self.approve
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id)
    }
}

impl Membership for MobileMembership {
    fn is_member(&self, id: &[u8; 32]) -> bool {
        self.is_admitted(id)
    }

    fn can_approve(&self, id: &[u8; 32]) -> bool {
        self.may_approve(id)
    }

    /// A member admitted while this device was away may hold no card here
    /// yet (its inviter went away before relaying it). Let it present the
    /// membership frames that admit it, under the node's tight introduction
    /// budget; the handler accepts nothing else from an unknown key. Like the
    /// daemon, only a device that is a member somewhere takes introductions.
    fn admits_introductions(&self) -> bool {
        self.has_vault.load(Ordering::Relaxed)
    }
}

/// Where to dial `device`: its card's transport key plus the address learned
/// from its `Hello`/`JoinBlob` (or an empty address, so iroh resolves the
/// key through its relay/pkarr lookup when only the `NetPublic` is known).
pub(crate) fn peer_addr_for(engine: &Engine, device: &DeviceId) -> Option<PeerAddr> {
    let net = engine.net_of(device)?;
    let addr = engine
        .peer(device)
        .and_then(|peer| peer.hint.addr.clone())
        .unwrap_or_default();
    Some(PeerAddr::of(*net.as_bytes(), &addr))
}
