//! Introductions: a member this device holds no `Add` for yet (its inviter
//! went away before relaying it) presents the membership frames that admit
//! it, and nothing else, under tight limits.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use deadbolt_core::v2::{Frame, FrameId, LogKind, MemberOp};
use deadbolt_core::{DeviceId, Heads, Vault, VaultId};
use tracing::{debug, info};

use super::{
    Error, Hello, HistoryScope, Missing, OutgoingHistory, ReceiveStream, State, withheld_from,
};
use crate::{Blob, PeerId};

/// The heads blob for a peer whose transport key no held vault knows: no
/// name, address, vault or heads, only the request that it introduce
/// itself. Only a device that is a member somewhere takes introductions.
pub fn introduction_hello(s: &impl State) -> Result<Vec<u8>, Error> {
    if !s.vaults().any(|v| v.is_member(&s.device_id())) {
        return Err(Error::Protocol("not a member"));
    }
    Ok(serde_json::to_vec(&Hello {
        v: 1,
        name: String::new(),
        addr: None,
        peers: BTreeMap::new(),
        vaults: BTreeMap::new(),
        members: BTreeMap::new(),
        introduce: true,
    })?)
}

/// What a member that doesn't know this device yet needs to admit it: in
/// every vault both are members of here, the membership frames this
/// device's own `Add` depends on (itself included), oldest first, minus
/// anything withheld from `peer`. No data: the peer can't admit this
/// connection until it has checked them.
pub(super) fn introduction(s: &impl State, peer: &DeviceId) -> OutgoingHistory {
    let me = s.device_id();
    let mut logs = VecDeque::new();
    for vault in s.vaults().filter(|v| v.is_member(&me) && v.is_member(peer)) {
        let adds: BTreeSet<FrameId> = vault
            .frames()
            .filter(|f| {
                f.member_body()
                    .and_then(|b| b.op.as_ref())
                    .is_some_and(|op| matches!(op, MemberOp::Add { device, .. } if *device == me))
            })
            .map(Frame::id)
            .collect();
        if adds.is_empty() {
            // The creator: every member already has its genesis.
            continue;
        }
        let closure = ancestors(vault, adds);
        let withheld = withheld_from(vault, peer, false);
        let frames: VecDeque<FrameId> = vault
            .missing(&Heads::default(), LogKind::Member)
            .into_iter()
            .map(Frame::id)
            .filter(|id| closure.contains(id) && !withheld.contains(id))
            .collect();
        // More than the peer takes from a stranger is refused there anyway.
        if frames.len() <= MAX_INTRODUCTION_FRAMES {
            logs.push_back((vault.id(), Missing(frames)));
        }
    }
    let negotiated = logs.iter().map(|(id, _)| *id).collect();
    OutgoingHistory {
        peer: *peer,
        meta: None,
        logs,
        scope: HistoryScope::Sync {
            negotiated,
            data: false,
        },
        removal_only: BTreeSet::new(),
    }
}

/// `roots` and every membership frame they depend on, directly or not.
fn ancestors(vault: &Vault, roots: BTreeSet<FrameId>) -> BTreeSet<FrameId> {
    let mut seen = BTreeSet::new();
    let mut queue: Vec<FrameId> = roots.into_iter().collect();
    while let Some(id) = queue.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(body) = vault.frame(&id).and_then(Frame::member_body) {
            queue.extend(body.deps.iter().copied());
        }
        // A device's own chain: each of its frames follows its previous one.
        if let Some(frame) = vault.frame(&id) {
            let prev = frame.header().prev;
            if prev != FrameId::ZERO {
                queue.push(prev);
            }
        }
    }
    seen
}

/// The most membership frames a peer this device can't name may present
/// to introduce itself ([`introduce`]), across every vault.
pub const MAX_INTRODUCTION_FRAMES: usize = 256;
/// The most bytes of frames it may present.
pub const MAX_INTRODUCTION_BYTES: usize = 1 << 20;

/// Frames from a peer whose transport key `net` no held vault knows (it
/// was admitted for an introduction only). They're held until `done`,
/// within [`MAX_INTRODUCTION_FRAMES`] and [`MAX_INTRODUCTION_BYTES`] across
/// the connection, and only membership frames of vaults this device is a
/// member of count. Each vault then applies them in a private transaction
/// that commits only if they admit a device with that transport key; frames
/// that don't are dropped with no trace. Returns how many vaults admitted
/// it: zero is an error, so the peer hears it was refused.
pub fn introduce<S: State>(
    s: &mut S,
    net: &PeerId,
    entries: Vec<Blob>,
    done: bool,
    stream: &mut ReceiveStream,
) -> Result<usize, S::Error> {
    let me = s.device_id();
    for bytes in entries {
        stream.introduced = stream.introduced.saturating_add(bytes.len());
        if stream.introduced > MAX_INTRODUCTION_BYTES
            || stream.introduction.len() >= MAX_INTRODUCTION_FRAMES
        {
            stream.exhausted = true;
            stream.introduction.clear();
            return Err(Error::Protocol("introduction too large").into());
        }
        let Ok(frame) = Frame::decode(&bytes) else {
            continue;
        };
        let h = frame.header();
        if h.kind.log_kind() == LogKind::Member
            && s.vaults().any(|v| v.id() == h.vault && v.is_member(&me))
        {
            stream.introduction.push(frame);
        }
    }
    if !done {
        return Ok(0);
    }
    let mut grouped: BTreeMap<VaultId, Vec<Frame>> = BTreeMap::new();
    for frame in std::mem::take(&mut stream.introduction) {
        grouped.entry(frame.header().vault).or_default().push(frame);
    }
    let mut admitted = 0;
    for (id, frames) in grouped {
        let result = s.update(id, |vault, author| {
            vault.apply(author.keys().kem_key(), frames)?;
            let Some(device) = vault.device_for_net(net) else {
                return Err(Error::Protocol(
                    "the introduction does not admit its sender",
                ));
            };
            if let Err(error) = vault.fulfill_reader_duty(author) {
                debug!(peer = %device, "reader duty: {error}");
            }
            Ok(device)
        });
        match result {
            Ok(device) => {
                info!(peer = %device, "admitted an introduced member");
                admitted += 1;
            }
            Err(_) => debug!("refused an introduction"),
        }
    }
    if admitted == 0 {
        return Err(Error::Protocol("not a member").into());
    }
    Ok(admitted)
}
