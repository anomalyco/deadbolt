//! Vault application envelopes shared by the native and browser devices.
//!
//! Transport authenticates the peer. This module applies the vault membership
//! rules; adapters own durable transactions, address books and readiness. No
//! data is sent or accepted until the caller's membership barrier is open.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use data_encoding::HEXLOWER;
use deadbolt_core::v2::{
    DeviceKeys, EpochGraph, EpochId, EpochKeyring, Frame, FrameId, FrameKind, JoinConsent,
    KemPublic, LogKind, MemberOp, NetPublic,
};
use deadbolt_core::{Author, DeviceId, Heads, Signature, Vault, VaultId, VaultWrite, valid_name};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::{Blob, PeerAddr, PeerId};

mod introduce;

use introduce::introduction;
pub use introduce::{
    MAX_INTRODUCTION_BYTES, MAX_INTRODUCTION_FRAMES, introduce, introduction_hello,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Core(#[from] deadbolt_core::Error),
    #[error(transparent)]
    Decode(#[from] deadbolt_core::DecodeError),
    #[error(transparent)]
    Frame(#[from] deadbolt_core::v2::FrameError),
    #[error("invalid hex encoding")]
    Hex,
    #[error("{0}")]
    Protocol(&'static str),
    #[error("vault not held")]
    VaultNotHeld,
    #[error("this device is no longer a member of {0}")]
    NotMember(String),
    #[error("that device was removed from {0} and can't rejoin it")]
    Removed(String),
}

pub use deadbolt_proto::peer::{Addr, Hint, clean_name};

impl From<PeerAddr> for Addr {
    fn from(addr: PeerAddr) -> Self {
        Self {
            relay: addr.relay_url,
            direct: addr.direct_addrs,
        }
    }
}

impl PeerAddr {
    /// The address `addr` gives the device `id`.
    pub fn of(id: PeerId, addr: &Addr) -> Self {
        Self {
            id,
            relay_url: addr.relay.clone(),
            direct_addrs: addr.direct.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub v: u32,
    pub name: String,
    pub addr: Option<Addr>,
    #[serde(default)]
    pub peers: BTreeMap<String, Hint>,
    pub vaults: BTreeMap<String, String>,
    /// Vaults that removed the receiver, each with the sender's membership
    /// heads alone: the receiver may push membership frames there (its
    /// removal may have lost to its own concurrent one) and is sent only the
    /// membership up to its removal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub members: BTreeMap<String, String>,
    /// The sender doesn't know the receiver's transport key: it holds no
    /// `Add` for it yet. The receiver may introduce itself with the
    /// membership frames that admit it ([`introduce`]), and nothing else.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub introduce: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Offer {
    pub v: u32,
    pub vault: String,
    pub vault_name: String,
    /// The inviter's device id (`D_sign`): transport runs on its `D_net`, so
    /// the connection alone doesn't name it. The welcome must hold a card for
    /// it naming the connection's key ([`check_transport`]).
    pub device: String,
    pub name: String,
    pub addr: Option<Addr>,
}

impl Offer {
    /// The device the offer says invites.
    pub fn inviter(&self) -> Result<DeviceId, Error> {
        Ok(DeviceId::from_bytes(unhex(&self.device)?))
    }
}

#[derive(Serialize, Deserialize)]
pub struct JoinBlob {
    pub v: u32,
    /// The joiner's device id (`D_sign`), which `consent` is signed by.
    pub device: String,
    pub consent: String,
    /// The joiner's transport key's signature binding it to `device`.
    pub net_proof: String,
    /// The joiner's KEM public key, which epoch keys are wrapped to.
    pub kem: String,
    /// The joiner's transport key, for its `DeviceCard`.
    pub net: String,
    pub name: String,
    pub addr: Option<Addr>,
}

#[derive(Serialize, Deserialize)]
pub struct WelcomeMeta {
    pub v: u32,
    pub peers: BTreeMap<String, Hint>,
}

/// The only application I/O seam. `update` must validate privately, commit its
/// new frames durably, then publish them. A precommit error leaves the vault
/// unchanged; an uncertain commit must invalidate the live view until replay.
/// Enforce membership even if a later vault or address-book write fails: an
/// earlier vault may already have committed.
pub trait State {
    type Error: From<Error>;

    fn device_id(&self) -> DeviceId;
    fn device_name(&self) -> &str;
    fn vaults(&self) -> impl Iterator<Item = &Vault>;
    fn hints_for(&self, peer: &DeviceId) -> BTreeMap<String, Hint>;
    fn update<T>(
        &mut self,
        id: VaultId,
        change: impl FnOnce(&mut VaultWrite<'_>, &Author) -> Result<T, Error>,
    ) -> Result<T, Self::Error>;
    /// Learn and persist the peer's direct metadata and indirect hints.
    fn learn(
        &mut self,
        peer: &DeviceId,
        name: &str,
        addr: Option<Addr>,
        hints: BTreeMap<String, Hint>,
    ) -> Result<(), Self::Error>;
    /// Record a completed receive (e.g. the native address book's last-seen).
    fn received(&mut self, peer: &DeviceId) -> Result<(), Self::Error>;
}

fn unhex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Hex)
}

pub fn hello(s: &impl State, peer: &DeviceId, addr: Option<Addr>) -> Result<Vec<u8>, Error> {
    let vaults = s
        .vaults()
        .filter(|v| v.is_member(peer))
        .map(|v| (v.id().to_string(), HEXLOWER.encode(&v.heads().encode())))
        .collect();
    let members = s
        .vaults()
        .filter(|v| !v.is_member(peer) && v.was_removed(peer))
        .map(|v| {
            let heads = v.heads().members_only();
            (v.id().to_string(), HEXLOWER.encode(&heads.encode()))
        })
        .collect();
    Ok(serde_json::to_vec(&Hello {
        v: 1,
        name: s.device_name().into(),
        addr,
        peers: s.hints_for(peer),
        vaults,
        members,
        introduce: false,
    })?)
}

/// The frames one log of a vault owes a peer, chosen when the exchange
/// starts and sent in stream order. Frames are never taken out of a vault
/// once committed, so each id is still there when its turn comes.
pub struct Missing(VecDeque<FrameId>);

impl Missing {
    /// Everything of `log` past `heads`.
    fn of(vault: &Vault, heads: &Heads, log: LogKind) -> Self {
        Self(
            vault
                .missing(heads, log)
                .into_iter()
                .map(Frame::id)
                .collect(),
        )
    }

    /// What of `log` `peer` lacks and this device `me` may send it:
    /// never anything that depends on a removal of `peer` this device holds
    /// (the membership after it, the data under the epochs they minted),
    /// the removal itself excepted, so a removed peer learns it was removed
    /// and nothing more. A removal this device placed and found void
    /// withholds nothing, unless `me` or `peer` is removed here: then
    /// every held removal of `peer` counts, since this view may be stale.
    /// A device removed itself relays no one's frames, only its own (its
    /// removal may have lost a race).
    fn for_peer(
        vault: &Vault,
        heads: &Heads,
        log: LogKind,
        peer: &DeviceId,
        me: &DeviceId,
    ) -> Self {
        let relays = vault.is_member(me);
        let withheld = withheld_from(vault, peer, !relays || !vault.is_member(peer));
        Self(
            vault
                .missing(heads, log)
                .into_iter()
                .filter(|f| !withheld.contains(&f.id()))
                .filter(|f| relays || f.header().author == *me)
                .map(Frame::id)
                .collect(),
        )
    }

    fn next(&mut self, vault: &Vault) -> Result<Option<Blob>, Error> {
        let Some(id) = self.0.pop_front() else {
            return Ok(None);
        };
        let frame = vault
            .frame(&id)
            .ok_or(Error::Protocol("a selected frame is gone"))?;
        Ok(Some(Blob::new(frame.encode())))
    }
}

/// What `peer` must never be sent: the frames depending on a removal of it
/// (counted or unplaced; any held one when `strict`) and the data sealed
/// under the epochs those frames and the removal minted.
fn withheld_from(vault: &Vault, peer: &DeviceId, strict: bool) -> BTreeSet<FrameId> {
    let m = vault.membership();
    let removals: BTreeSet<FrameId> = vault
        .frames()
        .filter(|f| {
            f.member_body()
                .and_then(|b| b.op.as_ref())
                .is_some_and(|op| matches!(op, MemberOp::Remove { device, .. } if device == peer))
        })
        .map(Frame::id)
        .filter(|id| strict || m.authorized_frames.contains(id) || m.unplaced_frames.contains(id))
        .collect();
    if removals.is_empty() {
        return BTreeSet::new();
    }
    let mut out = descendants(vault, &removals);
    let epochs: BTreeSet<EpochId> = out
        .iter()
        .chain(&removals)
        .map(|id| EpochId::from_frame_id(*id))
        .collect();
    out.extend(
        vault
            .frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Data)
            .filter(|f| epochs.contains(&f.header().epoch))
            .map(Frame::id),
    );
    out
}

/// The membership frames that depend, directly or not, on one of `roots`
/// (the roots themselves excluded).
fn descendants(vault: &Vault, roots: &BTreeSet<FrameId>) -> BTreeSet<FrameId> {
    let members: Vec<&Frame> = vault
        .frames()
        .filter(|f| f.header().kind == FrameKind::Member)
        .collect();
    let mut seen = roots.clone();
    loop {
        let before = seen.len();
        for f in &members {
            if !seen.contains(&f.id())
                && f.member_body()
                    .is_some_and(|b| b.deps.iter().any(|d| seen.contains(d)))
            {
                seen.insert(f.id());
            }
        }
        if seen.len() == before {
            break;
        }
    }
    seen.retain(|id| !roots.contains(id));
    seen
}

/// Snapshot selection is made under the state lock. A pull reacquires that
/// lock only long enough to check current authority and encode one frame.
pub struct OutgoingHistory {
    peer: DeviceId,
    meta: Option<Blob>,
    logs: VecDeque<(VaultId, Missing)>,
    scope: HistoryScope,
    /// Vaults that removed the peer, queued with only the membership up to
    /// its removal ([`Missing::for_peer`]).
    removal_only: BTreeSet<VaultId>,
}

enum HistoryScope {
    Pairing,
    Sync {
        negotiated: BTreeSet<VaultId>,
        data: bool,
    },
}

impl OutgoingHistory {
    /// Sends nothing: what a peer this device can't name is owed.
    pub fn nothing(peer: DeviceId) -> Self {
        Self {
            peer,
            meta: None,
            logs: VecDeque::new(),
            scope: HistoryScope::Sync {
                negotiated: BTreeSet::new(),
                data: false,
            },
            removal_only: BTreeSet::new(),
        }
    }

    pub fn next(&mut self, s: &impl State, ready: bool) -> Result<Option<Blob>, Error> {
        while let Some((id, cursor)) = self.logs.front_mut() {
            if !ready && !matches!(self.scope, HistoryScope::Sync { data: false, .. }) {
                return Err(Error::Protocol("waiting for membership sync"));
            }
            let v = s
                .vaults()
                .find(|v| v.id() == *id)
                .ok_or(Error::VaultNotHeld)?;
            if !v.is_member(&self.peer) && !self.removal_only.contains(id) {
                self.omit_revoked(s)?;
                continue;
            }
            if matches!(self.scope, HistoryScope::Pairing) && !v.is_member(&s.device_id()) {
                return Err(Error::Protocol("history transfer no longer authorized"));
            }
            if let Some(meta) = self.meta.take() {
                return Ok(Some(meta));
            }
            if let Some(frame) = cursor.next(v)? {
                return Ok(Some(frame));
            }
            self.logs.pop_front();
        }
        Ok(None)
    }

    // Slow path under the same state lock as next(). Drop *both* phases of
    // each revoked vault, even if later membership resolution changes again.
    // A missing vault or unexplained loss of admission isn't proof of
    // removal; leave those errors fatal.
    fn omit_revoked(&mut self, s: &impl State) -> Result<(), Error> {
        let denied = || Error::Protocol("history transfer no longer authorized");
        let HistoryScope::Sync { negotiated, .. } = &mut self.scope else {
            return Err(denied());
        };
        let mut removed = BTreeMap::new();
        let mut held = 0;
        for v in s.vaults().filter(|v| negotiated.contains(&v.id())) {
            held += 1;
            if !v.is_member(&self.peer) && !self.removal_only.contains(&v.id()) {
                if !v.was_removed(&self.peer) {
                    return Err(denied());
                }
                removed.insert(v.id(), ());
            }
        }
        if held != negotiated.len() {
            return Err(Error::VaultNotHeld);
        }
        // With no vault left that admits the peer the stream simply ends: a
        // removal relayed mid-stream (by this peer or another) is ordinary.
        self.logs.retain(|(id, _)| !removed.contains_key(id));
        negotiated.retain(|id| !removed.contains_key(id));
        Ok(())
    }

    pub fn outgoing<'a>(
        mut self,
        mut pull: impl FnMut(&mut Self) -> Result<Option<Blob>, crate::HandlerError> + Send + 'a,
    ) -> crate::Outgoing<'a> {
        Box::new(std::iter::from_fn(move || pull(&mut self).transpose()))
    }
}

pub fn missing_for<S: State>(
    s: &mut S,
    peer: &DeviceId,
    bytes: &[u8],
    ready: bool,
) -> Result<OutgoingHistory, S::Error> {
    let hello: Hello = serde_json::from_slice(bytes).map_err(Error::from)?;
    if hello.v != 1 {
        return Err(Error::Protocol("unsupported sync envelope").into());
    }
    if s.vaults().any(|v| v.is_member(peer)) {
        s.learn(peer, &hello.name, hello.addr, hello.peers)?;
    }
    let me = s.device_id();
    if hello.introduce {
        return Ok(introduction(s, peer));
    }
    let mut logs = VecDeque::new();
    let mut data = Vec::new();
    let mut removal_only = BTreeSet::new();
    for (id, heads) in &hello.vaults {
        let Ok(id) = unhex::<32>(id).map(VaultId::from_bytes) else {
            continue;
        };
        let Some(vault) = s.vaults().find(|v| v.id() == id) else {
            continue;
        };
        let bytes = HEXLOWER.decode(heads.as_bytes()).map_err(|_| Error::Hex)?;
        let heads = Heads::decode(&bytes).map_err(Error::from)?;
        let member = Missing::for_peer(vault, &heads, LogKind::Member, peer, &me);
        if !vault.is_member(peer) {
            // A removed peer that doesn't know yet: tell it, nothing more.
            if vault.was_removed(peer) {
                logs.push_back((id, member));
                removal_only.insert(id);
            }
            continue;
        }
        logs.push_back((id, member));
        // A device removed itself sends no data.
        if ready && vault.is_member(&me) {
            data.push((
                id,
                Missing::for_peer(vault, &heads, LogKind::Data, peer, &me),
            ));
        }
    }
    // A vault that removed the peer's sender only takes membership frames:
    // send what of the membership it lacks, never data.
    for (id, heads) in &hello.members {
        let Ok(id) = unhex::<32>(id).map(VaultId::from_bytes) else {
            continue;
        };
        if hello.vaults.contains_key(&id.to_string()) {
            continue;
        }
        let Some(vault) = s.vaults().find(|v| v.id() == id && v.is_member(peer)) else {
            continue;
        };
        let bytes = HEXLOWER.decode(heads.as_bytes()).map_err(|_| Error::Hex)?;
        let heads = Heads::decode(&bytes).map_err(Error::from)?;
        logs.push_back((
            id,
            Missing::for_peer(vault, &heads, LogKind::Member, peer, &me),
        ));
    }
    let negotiated = logs.iter().map(|(id, _)| *id).collect();
    logs.extend(data);
    Ok(OutgoingHistory {
        peer: *peer,
        meta: None,
        logs,
        scope: HistoryScope::Sync {
            negotiated,
            data: ready,
        },
        removal_only,
    })
}

/// The most membership frames one sync connection takes from a peer a vault
/// removed across all its streams: enough for any honest removal race, too few
/// to flood the vault.
pub const MAX_FROM_REMOVED: usize = 1024;

/// Incoming frame state for a sync connection's active stream: `removed` stays
/// scoped to one stream (the vaults whose removal of the peer this stream
/// delivered, so pre-removal data in later batches of the same stream still
/// lands), while `from_removed` and `exhausted` persist across streams on the
/// same connection via [`ReceiveStream::next_stream`].
#[derive(Debug, Default)]
pub struct ReceiveStream {
    removed: BTreeSet<VaultId>,
    from_removed: BTreeMap<VaultId, usize>,
    exhausted: bool,
    /// An introduction's frames, held until `DONE` and judged whole, and
    /// their size.
    introduction: Vec<Frame>,
    introduced: usize,
}

impl ReceiveStream {
    /// Clears per-stream removal exceptions before the next stream on the same
    /// connection, keeping the connection's cumulative `from_removed` counts.
    pub fn next_stream(&mut self) {
        self.removed.clear();
        self.introduction.clear();
    }

    /// Whether a removed peer attempted to deliver more than
    /// [`MAX_FROM_REMOVED`] membership frames across streams on this connection.
    pub fn from_removed_exhausted(&self) -> bool {
        self.exhausted
    }
}

/// Skip malformed frames, not the valid removals beside them, and commit
/// independently per vault.
///
/// A vault takes frames only from a member or a device it removed. From a
/// removed one it takes membership alone (its removal may have lost to its
/// own concurrent one), at most [`MAX_FROM_REMOVED`] frames a stream, and
/// never data. The one exception: the stream that delivers the peer's own
/// removal may still bring data, in that batch or a later one of the same
/// stream. Which of it counts is the fold's call (a removal names the last of
/// the device's frames that does), so data the peer wrote after its removal
/// never counts.
pub fn receive<S: State>(
    s: &mut S,
    peer: &DeviceId,
    entries: Vec<Blob>,
    ready: bool,
    stream: &mut ReceiveStream,
) -> Result<usize, S::Error> {
    let mut grouped: BTreeMap<VaultId, Vec<Frame>> = BTreeMap::new();
    for bytes in entries {
        let frame = match Frame::decode(&bytes) {
            Ok(frame) => frame,
            Err(error) => {
                warn!(peer = %peer, "undecodable frame: {error}");
                continue;
            }
        };
        let h = frame.header();
        let data = h.kind.log_kind() == LogKind::Data;
        let admits = s
            .vaults()
            .any(|v| v.id() == h.vault && (v.is_member(peer) || v.was_removed(peer)));
        if !admits || (data && !ready) {
            continue;
        }
        grouped.entry(h.vault).or_default().push(frame);
    }
    let mut added = 0;
    for (id, frames) in grouped {
        let removed_here = stream.removed.contains(&id);
        let taken = stream.from_removed.get(&id).copied().unwrap_or(0);
        let (count, removed, took, overflow) = s.update(id, |vault, author| {
            let kem = author.keys().kem_key();
            let before = vault.is_member(peer);
            let (mut members, mut data): (Vec<Frame>, Vec<Frame>) = frames
                .into_iter()
                .partition(|f| f.header().kind.log_kind() == LogKind::Member);
            let mut took = 0;
            let mut overflow = false;
            if !before && !removed_here {
                let remaining = MAX_FROM_REMOVED.saturating_sub(taken);
                if members.len() > remaining {
                    overflow = true;
                    members.truncate(remaining);
                }
                took = members.len();
                // Drop conflicting twins at sequences already pinned to another frame so a
                // removed peer cannot inject retroactive forks or synthesize fraud proofs.
                members.retain(|f| {
                    let h = f.header();
                    !vault
                        .membership()
                        .is_pinned_member_conflict(&h.author, h.seq, &f.id())
                });
            }
            let mut added = match vault.apply(kem, members) {
                Ok(n) => n,
                Err(error) => {
                    debug!(peer = %peer, "rejected frames: {error}");
                    0
                }
            };
            let removed = before && !vault.is_member(peer);
            if !(vault.is_member(peer) || removed || removed_here) {
                data.clear();
            }
            if !data.is_empty() {
                match vault.apply(kem, data) {
                    Ok(n) => added += n,
                    Err(error) => debug!(peer = %peer, "rejected frames: {error}"),
                }
            }
            // What arrived may leave a member without a key it needs (rule
            // E6): rewrap it in the same commit. A checkpoint that arrived is
            // judged before this device's next write acks it.
            if added > 0 {
                if let Err(error) = vault.fulfill_reader_duty(author) {
                    debug!(peer = %peer, "reader duty: {error}");
                }
                if ready
                    && vault.is_member(&author.id())
                    && let Err(error) = vault.judge_checkpoints(author)
                {
                    debug!(peer = %peer, "judging checkpoints: {error}");
                }
            }
            Ok((added, removed, took, overflow))
        })?;
        added += count;
        if removed {
            stream.removed.insert(id);
        }
        if took > 0 {
            *stream.from_removed.entry(id).or_default() += took;
        }
        if overflow {
            stream.exhausted = true;
        }
    }
    s.received(peer)?;
    if added > 0 {
        info!(peer = %peer, frames = added, "received");
    }
    Ok(added)
}

/// The offer to the device on the other end of a pairing connection, whose
/// transport key is `peer`. A key a removed device's card names is refused
/// before anything goes out; [`welcome`] checks the device itself.
pub fn offer(
    s: &impl State,
    vault: VaultId,
    peer: &PeerId,
    addr: Option<Addr>,
) -> Result<Vec<u8>, Error> {
    let held = s
        .vaults()
        .find(|v| v.id() == vault)
        .ok_or(Error::VaultNotHeld)?;
    if !held.is_member(&s.device_id()) {
        return Err(Error::NotMember(held.name().into()));
    }
    if let Some(device) = held.device_with_net(peer) {
        can_invite(held, &s.device_id(), &device)?;
    }
    Ok(serde_json::to_vec(&Offer {
        v: 3,
        vault: vault.to_string(),
        vault_name: held.name().into(),
        device: s.device_id().to_string(),
        name: s.device_name().into(),
        addr,
    })?)
}

pub fn read_offer(bytes: &[u8]) -> Result<(Offer, VaultId), Error> {
    let offer: Offer = serde_json::from_slice(bytes)?;
    if offer.v != 3 {
        return Err(Error::Protocol("unsupported pairing envelope"));
    }
    if !valid_name(&offer.vault_name) {
        return Err(Error::Protocol("invalid vault name"));
    }
    offer.inviter()?;
    let vault = VaultId::from_bytes(unhex(&offer.vault)?);
    Ok((offer, vault))
}

/// The device a join blob speaks for, after checking its transport key is
/// the pairing connection's (`peer`): transport authenticated `peer`, and
/// the blob binds the device to it.
pub fn join_device(bytes: &[u8], peer: &PeerId) -> Result<DeviceId, Error> {
    let join: JoinBlob = serde_json::from_slice(bytes)?;
    if join.v != 5 {
        return Err(Error::Protocol("unsupported pairing envelope"));
    }
    if unhex::<32>(&join.net)? != *peer {
        return Err(Error::Protocol(
            "the join names another transport key than the connection's",
        ));
    }
    Ok(DeviceId::from_bytes(unhex(&join.device)?))
}

/// Checks that the transport key `device` signed into its `Add` in `vault`
/// is `peer`, the key of the connection it spoke on.
pub fn check_transport(vault: &Vault, device: &DeviceId, peer: &PeerId) -> Result<(), Error> {
    match vault.device_net(device) {
        Some(net) if net.as_bytes() == peer => Ok(()),
        _ => Err(Error::Protocol(
            "the device's transport key is another than the connection's",
        )),
    }
}

pub fn join_blob(
    keys: &DeviceKeys,
    name: &str,
    inviter: DeviceId,
    vault: &VaultId,
    addr: Option<Addr>,
) -> Result<Vec<u8>, Error> {
    let consent = deadbolt_core::v2::sign_join_consent(keys, vault, &inviter);
    Ok(serde_json::to_vec(&JoinBlob {
        v: 5,
        device: keys.device_id().to_string(),
        consent: HEXLOWER.encode(consent.consent.as_bytes()),
        net_proof: HEXLOWER.encode(consent.net_proof.as_bytes()),
        kem: HEXLOWER.encode(keys.kem_public().as_bytes()),
        net: HEXLOWER.encode(keys.net_public().as_bytes()),
        name: name.into(),
        addr,
    })?)
}

/// Check both before offering and again at admission, since membership may
/// change while the pairing proof is in flight.
pub fn can_invite(vault: &Vault, inviter: &DeviceId, device: &DeviceId) -> Result<(), Error> {
    if !vault.is_member(inviter) {
        return Err(Error::NotMember(vault.name().into()));
    }
    if vault.was_removed(device) {
        return Err(Error::Removed(vault.name().into()));
    }
    Ok(())
}

/// Durably admit before sending secrets. Retrying an interrupted join returns
/// the same vault without another Add, writing only what the interrupted
/// attempt didn't (its `DeviceCard`, after a crash between the two frames);
/// a removed device can never rejoin.
pub fn welcome<S: State>(
    s: &mut S,
    vault: VaultId,
    device: DeviceId,
    bytes: &[u8],
    fallback_addr: Option<Addr>,
) -> Result<OutgoingHistory, S::Error> {
    let join: JoinBlob = serde_json::from_slice(bytes).map_err(Error::from)?;
    if join.v != 5 {
        return Err(Error::Protocol("unsupported pairing envelope").into());
    }
    if unhex::<32>(&join.device)? != *device.as_bytes() {
        return Err(Error::Protocol("the join speaks for another device").into());
    }
    let kem = KemPublic::from_bytes(unhex(&join.kem)?);
    let net = NetPublic::from_bytes(unhex(&join.net)?);
    let consent = JoinConsent {
        net,
        consent: Signature::from_bytes(unhex(&join.consent)?),
        net_proof: Signature::from_bytes(unhex(&join.net_proof)?),
    };
    let label = clean_name(&join.name);
    let (add, card) = {
        let held = s
            .vaults()
            .find(|v| v.id() == vault)
            .ok_or(Error::VaultNotHeld)?;
        can_invite(held, &s.device_id(), &device)?;
        (
            !held.is_member(&device),
            held.device_label(&device).is_none(),
        )
    };
    if add || card {
        s.update(vault, |v, author| {
            if add {
                v.add(author, device, kem, consent)?;
            }
            if card {
                v.card(author, device, net, &label)?;
            }
            // The Add wraps one epoch; the joiner needs every one that
            // counts (concurrent rotations), so rewrap the rest in the
            // same commit, before the welcome is read out.
            if let Err(error) = v.fulfill_reader_duty(author) {
                debug!(peer = %device, "reader duty: {error}");
            }
            Ok(())
        })?;
    }
    s.learn(
        &device,
        &join.name,
        join.addr.or(fallback_addr),
        BTreeMap::new(),
    )?;
    let meta = Blob::new(
        serde_json::to_vec(&WelcomeMeta {
            v: 2,
            peers: s.hints_for(&device),
        })
        .map_err(Error::from)?,
    );
    let held = s
        .vaults()
        .find(|v| v.id() == vault)
        .ok_or(Error::VaultNotHeld)?;
    let logs = [LogKind::Member, LogKind::Data]
        .into_iter()
        .map(|log| (vault, Missing::of(held, &Heads::default(), log)))
        .collect();
    Ok(OutgoingHistory {
        peer: device,
        meta: Some(meta),
        logs,
        scope: HistoryScope::Pairing,
        removal_only: BTreeSet::new(),
    })
}

/// Validated but not stored, so a fresh device can wait for its passphrase.
pub struct Welcomed {
    pub vault: Vault,
    pub inviter: DeviceId,
    pub inviter_name: String,
    pub inviter_addr: Option<Addr>,
    pub peers: BTreeMap<String, Hint>,
}

/// Private replay until DONE. A cut, invalid signature/dependency, wrong
/// offered vault or missing final admission cannot publish a partial vault.
#[derive(Default)]
pub struct WelcomeReplay {
    meta: Option<WelcomeMeta>,
    frames: Vec<Frame>,
}

impl crate::WelcomeSink for WelcomeReplay {
    fn push(&mut self, blob: Blob) -> Result<(), crate::HandlerError> {
        if self.meta.is_none() {
            let meta: WelcomeMeta = serde_json::from_slice(&blob)?;
            if meta.v != 2 {
                return Err(Error::Protocol("unsupported pairing envelope").into());
            }
            self.meta = Some(meta);
        } else {
            if self.frames.len() >= deadbolt_core::MAX_FRAMES {
                return Err(deadbolt_core::Error::TooManyFrames.into());
            }
            self.frames.push(Frame::decode(&blob).map_err(Error::from)?);
        }
        Ok(())
    }
}

pub fn verify_welcome(
    keys: &DeviceKeys,
    inviter: DeviceId,
    offer: Offer,
    welcome: WelcomeReplay,
) -> Result<Welcomed, Error> {
    let meta = welcome.meta.ok_or(Error::Protocol("empty welcome"))?;
    let device = &keys.device_id();
    let vault = Vault::open(keys, welcome.frames)?;
    if vault.id().to_string() != offer.vault {
        return Err(Error::Protocol("the welcome is for another vault"));
    }
    if !vault.is_member(device) || !vault.is_member(&inviter) {
        return Err(Error::Protocol("the welcome does not admit this device"));
    }
    // A store this device can't read can't be repaired by this device:
    // refuse it before it's stored rather than keep a vault of sealed frames.
    let graph = EpochGraph::build(vault.id(), vault.frames(), vault.membership());
    let mut keyring = EpochKeyring::new();
    let report = graph.unlock(device, keys.kem_key(), &mut keyring);
    if keyring.is_empty() {
        return Err(Error::Protocol("the welcome gives this device no key"));
    }
    if !report.bad_epochs().is_empty() {
        return Err(Error::Protocol(
            "the welcome holds a key this device can't open",
        ));
    }
    Ok(Welcomed {
        vault,
        inviter,
        inviter_name: offer.name,
        inviter_addr: offer.addr,
        peers: meta.peers,
    })
}
