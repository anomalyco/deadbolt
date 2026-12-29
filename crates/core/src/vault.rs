//! A vault as one device holds it: every signed v2 [`Frame`] it has, the
//! epoch keys it can reach, and the fold of the data frames that count.
//!
//! Membership is the plaintext member log, resolved with no key
//! ([`v2::resolve`]). Data frames are sealed under epoch keys; this device
//! opens the ones whose epoch it can reach through a wrap to its KEM key or a
//! back-link, and folds every opened frame the membership counts. A frame it
//! can't open yet waits; a later wrap or back-link opens it.
//!
//! Writes happen in a transaction ([`Vault::transact`]): each one signs its
//! frames as this device, applies them, and hands them to a commit step that
//! makes them durable before anyone sees them. If the change or the commit
//! fails, the frames are taken back out.

mod checkpoint;
mod duty;
mod push;
mod remove;
mod sync;
mod view;
mod write;

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::id::{DeviceId, ItemId, VaultId};
use crate::v2::fold::FoldCache;
use crate::v2::{
    self, DataFrame, DeviceKeys, EpochGraph, EpochId, EpochKeyring, FoldContext, FoldedState,
    Frame, FrameId, FrameKind, FraudProof, KemSecret, LogKind, MemberOp, NetPublic, Pack,
    ParkingReason, ResolvedMembership, check_parking,
};

pub use checkpoint::{Checkpointed, PackSite};
pub use push::PushRegistration;
pub use sync::Heads;
pub use view::{Deleted, Item};
#[cfg(test)]
pub(crate) use write::MAX_REMOVED_UNAUTHORIZED;
pub use write::{Author, MAX_FRAME_LEN, VaultWrite, parking_message};

/// The most frames one vault accepts: a bound on what a member can make
/// every device hold.
pub const MAX_FRAMES: usize = 1 << 20;

/// What a frame changed, for telling watchers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Touch {
    pub items: bool,
    pub name: bool,
    pub devices: bool,
}

/// A vault on this device. See the module docs.
#[derive(Clone)]
pub struct Vault {
    id: VaultId,
    me: DeviceId,
    members: BTreeMap<FrameId, Frame>,
    data: BTreeMap<FrameId, Frame>,
    /// The lowest frame id at each log's stream position, so a new frame's
    /// twin (an equivocation) is found in one lookup instead of a scan of
    /// the whole log.
    slots: BTreeMap<(LogKind, DeviceId, u64), FrameId>,
    opened: BTreeMap<FrameId, DataFrame>,
    /// Header-only stand-ins for frames sealed under an epoch the membership
    /// placed but doesn't authorize, which this device can't open: they count
    /// for no one, and folding them keeps their author's later frames chained.
    unreadable: BTreeMap<FrameId, DataFrame>,
    proofs: Vec<FraudProof>,
    keyring: EpochKeyring,
    bad_epochs: BTreeSet<EpochId>,
    resolved: ResolvedMembership,
    graph: Option<EpochGraph>,
    adders: BTreeMap<DeviceId, DeviceId>,
    state: FoldedState,
    /// Cached causal closures and resolved tips for incremental data-only folds.
    fold_cache: Option<FoldCache>,
    /// Reserved item IDs for all admitted devices, including removed ones.
    push_records: BTreeSet<ItemId>,
    /// Devices this device has seen removed: the parking rule's memory.
    previously_removed: BTreeSet<DeviceId>,
    parked: Vec<ParkingReason>,
    /// The checkpoint pack the fold starts from, when one is installed:
    /// frames at or below its frontier may be gone (a recovered vault).
    base: Option<Pack>,
    /// The checkpoint frame `base` belongs to.
    base_checkpoint: Option<FrameId>,
    /// Checkpoints by others this session has judged (`judge_checkpoints`).
    judged: BTreeSet<FrameId>,
    /// Frames the open transaction added.
    staged: Vec<FrameId>,
}

impl Vault {
    fn empty(id: VaultId, me: DeviceId) -> Self {
        Self {
            id,
            me,
            members: BTreeMap::new(),
            data: BTreeMap::new(),
            slots: BTreeMap::new(),
            opened: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            proofs: Vec::new(),
            keyring: EpochKeyring::new(),
            bad_epochs: BTreeSet::new(),
            resolved: ResolvedMembership::default(),
            graph: None,
            adders: BTreeMap::new(),
            state: FoldedState::default(),
            fold_cache: None,
            push_records: BTreeSet::new(),
            previously_removed: BTreeSet::new(),
            parked: Vec::new(),
            base: None,
            base_checkpoint: None,
            judged: BTreeSet::new(),
            staged: Vec::new(),
        }
    }

    /// Rebuilds a vault from its frames, as the device `me`.
    pub fn open(me: &DeviceKeys, frames: impl IntoIterator<Item = Frame>) -> Result<Self, Error> {
        Self::open_as(me.device_id(), me.kem_key(), frames)
    }

    /// Rebuilds a vault as any principal holding `kem`: a device, or the
    /// recovery root during recovery.
    pub fn open_as(
        me: DeviceId,
        kem: &KemSecret,
        frames: impl IntoIterator<Item = Frame>,
    ) -> Result<Self, Error> {
        Self::open_as_prepared(me, kem, frames, |_| {})
    }

    /// Rebuilds a vault as the device `me`, letting `prepare` install a
    /// local checkpoint pack as the fold's base before the fold runs: it then
    /// reads the log once, from that pack, instead of folding from genesis
    /// and again from the pack. `prepare` sees a vault whose epoch keys are
    /// unlocked and whose data is opened, which is what opening a pack needs.
    pub fn open_prepared(
        me: &DeviceKeys,
        frames: impl IntoIterator<Item = Frame>,
        prepare: impl FnOnce(&mut Vault),
    ) -> Result<Self, Error> {
        Self::open_as_prepared(me.device_id(), me.kem_key(), frames, prepare)
    }

    fn open_as_prepared(
        me: DeviceId,
        kem: &KemSecret,
        frames: impl IntoIterator<Item = Frame>,
        prepare: impl FnOnce(&mut Vault),
    ) -> Result<Self, Error> {
        let frames: Vec<Frame> = frames.into_iter().collect();
        let genesis = frames
            .iter()
            .find(|f| {
                f.header().kind == FrameKind::Member
                    && f.header().seq == 0
                    && matches!(
                        f.member_body().and_then(|b| b.op.as_ref()),
                        Some(MemberOp::Create { .. })
                    )
            })
            .ok_or(Error::InvalidGenesis)?;
        let mut vault = Self::empty(genesis.header().vault, me);
        vault.insert(frames)?;
        vault.refresh_prepared(Some(kem), prepare);
        if vault.resolved.recovery_lineage.is_empty() {
            return Err(Error::InvalidGenesis);
        }
        Ok(vault)
    }

    /// Adds frames without refreshing. Returns the ids that were new.
    fn insert(&mut self, frames: impl IntoIterator<Item = Frame>) -> Result<Vec<FrameId>, Error> {
        let frames: Vec<Frame> = frames.into_iter().collect();
        // Refuse the whole slice before touching a log: a frame from another
        // vault, or one past `MAX_FRAMES`, must leave this vault as it was.
        let mut incoming = BTreeSet::new();
        for frame in &frames {
            let h = frame.header();
            if h.vault != self.id {
                return Err(Error::WrongVault {
                    expected: self.id,
                    found: h.vault,
                });
            }
            let id = frame.id();
            if !self.members.contains_key(&id) && !self.data.contains_key(&id) {
                incoming.insert(id);
            }
        }
        if self.members.len() + self.data.len() + incoming.len() > MAX_FRAMES {
            return Err(Error::TooManyFrames);
        }
        let mut new = Vec::new();
        for frame in frames {
            let h = frame.header();
            let id = frame.id();
            let log = match h.kind.log_kind() {
                LogKind::Member => &mut self.members,
                LogKind::Data => &mut self.data,
            };
            if log.contains_key(&id) {
                continue;
            }
            let kind = h.kind.log_kind();
            let slot = (kind, h.author, h.seq);
            let twin = self.slots.get(&slot).and_then(|first| match kind {
                LogKind::Member => self.members.get(first),
                LogKind::Data => self.data.get(first),
            });
            if let Some(twin) = twin
                && let Ok(proof) = FraudProof::from_frames(twin, &frame)
            {
                self.proofs.push(proof);
            }
            let first = self.slots.entry(slot).or_insert(id);
            *first = (*first).min(id);
            match kind {
                LogKind::Member => self.members.insert(id, frame),
                LogKind::Data => self.data.insert(id, frame),
            };
            new.push(id);
        }
        Ok(new)
    }

    /// Takes frames back out (a failed transaction), drops the fraud proofs
    /// and keys they brought, and refreshes.
    fn remove_frames(&mut self, ids: &[FrameId], keyring: EpochKeyring, proofs_len: usize) {
        for id in ids {
            let slot = self.members.get(id).or_else(|| self.data.get(id)).map(|f| {
                (
                    f.header().kind.log_kind(),
                    f.header().author,
                    f.header().seq,
                )
            });
            self.members.remove(id);
            self.data.remove(id);
            self.opened.remove(id);
            // The forgetting frame may have been its stream's lowest id: the
            // next lowest remaining at that position takes the slot back.
            if let Some(slot) = slot
                && self.slots.get(&slot) == Some(id)
            {
                let next = match slot.0 {
                    LogKind::Member => &self.members,
                    LogKind::Data => &self.data,
                }
                .values()
                .filter(|f| f.header().author == slot.1 && f.header().seq == slot.2)
                .map(|f| f.id())
                .min();
                match next {
                    Some(next) => self.slots.insert(slot, next),
                    None => self.slots.remove(&slot),
                };
            }
        }
        self.proofs.truncate(proofs_len);
        self.keyring = keyring;
        self.refresh(None);
    }

    /// Re-resolves membership, unlocks every epoch this device can reach,
    /// opens what it can and refolds. Without `kem` (this device's own
    /// writes, which wrap nothing new to it) only back-links are walked; the
    /// KEM secret is never kept between calls.
    fn refresh(&mut self, kem: Option<&KemSecret>) {
        self.refresh_prepared(kem, |_| {});
    }

    /// [`refresh`] with a hook between unlocking (when a pack's key is
    /// known) and the one fold: opening reads a stored pack there, so the
    /// fold starts from it.
    fn refresh_prepared(&mut self, kem: Option<&KemSecret>, prepare: impl FnOnce(&mut Self)) {
        let frames = self.members.values().chain(self.data.values());
        self.resolved = v2::resolve(&self.id, frames, &self.proofs);
        self.push_records = self
            .resolved
            .nets
            .keys()
            .map(|device| push::record_id(self.id, device))
            .collect();
        let graph = EpochGraph::build(self.id, self.members.values(), &self.resolved);
        match kem {
            Some(kem) => {
                let report = graph.unlock(&self.me, kem, &mut self.keyring);
                self.bad_epochs = report.bad_epochs();
            }
            None => {
                let report = graph.unlock_back_links(&mut self.keyring);
                self.bad_epochs.extend(report.bad_epochs());
            }
        }
        let unopened: Vec<_> = self
            .data
            .iter()
            .filter(|(id, _)| !self.opened.contains_key(id))
            .filter_map(|(id, f)| Some((*id, f, self.keyring.get(&f.header().epoch)?)))
            .collect();
        let opened = crate::par::map(&unopened, |(id, f, key)| {
            DataFrame::open(f, key).ok().map(|opened| (*id, opened))
        });
        self.opened.extend(opened.into_iter().flatten());
        self.unreadable = self
            .data
            .iter()
            .filter(|(id, _)| !self.opened.contains_key(id))
            .filter(|(_, f)| self.void_epoch(&f.header().epoch))
            .filter_map(|(id, f)| Some((*id, DataFrame::unreadable(f).ok()?)))
            .collect();
        self.graph = Some(graph);
        self.adders = v2::adders_from_frames(&self.resolved, self.members.values());
        prepare(self);
        self.fold();
        self.note_removed();
    }

    /// What a fold needs from this vault's membership: the context every
    /// membership-aware fold and checkpoint check takes.
    fn fold_ctx(&self) -> FoldContext<'_> {
        FoldContext {
            membership: &self.resolved,
            adders: &self.adders,
        }
    }

    /// Fast refresh when only `LogKind::Data` frames were inserted and no new
    /// fraud proofs appeared: data frames cannot alter membership or epochs, so
    /// skip `v2::resolve` and `EpochGraph::build`, open only the new frames,
    /// and apply them incrementally when possible.
    fn refresh_data_only(&mut self, new: &[FrameId]) {
        if new.is_empty() {
            return;
        }
        let mut added_opened = Vec::new();
        let mut added_unreadable = Vec::new();
        for &id in new {
            let Some(f) = self.data.get(&id) else {
                continue;
            };
            let epoch = f.header().epoch;
            let opened = self
                .keyring
                .get(&epoch)
                .and_then(|key| DataFrame::open(f, key).ok());
            if let Some(df) = opened {
                self.opened.insert(id, df);
                added_opened.push(id);
            } else if self.void_epoch(&epoch)
                && let Ok(df) = DataFrame::unreadable(f)
            {
                self.unreadable.insert(id, df);
                added_unreadable.push(id);
            }
        }
        if added_opened.is_empty() && added_unreadable.is_empty() {
            return;
        }
        let applied = if let Some(mut cache) = self.fold_cache.take() {
            let ctx = FoldContext {
                membership: &self.resolved,
                adders: &self.adders,
            };
            let new_frames: Vec<&DataFrame> = added_opened
                .iter()
                .filter_map(|id| self.opened.get(id))
                .chain(
                    added_unreadable
                        .iter()
                        .filter_map(|id| self.unreadable.get(id)),
                )
                .collect();
            let ok = cache.try_apply(&ctx, self.base.as_ref(), &mut self.state, &new_frames);
            if ok {
                self.fold_cache = Some(cache);
            }
            ok
        } else {
            false
        };
        if !applied || self.drop_untrusted_base() {
            self.fold();
        }
    }

    /// Folds the data log, from the installed base when there is one, then
    /// drops a base the fold itself found disputed (which may be the very
    /// fold it fed) and folds from genesis instead.
    fn fold(&mut self) {
        let ctx = self.fold_ctx();
        let (state, cache) = FoldCache::fold(&ctx, self.base.as_ref(), self.fold_inputs());
        self.state = state;
        self.fold_cache = Some(cache);
        if self.drop_untrusted_base() {
            let ctx = self.fold_ctx();
            let (state, cache) = FoldCache::fold(&ctx, None, self.fold_inputs());
            self.state = state;
            self.fold_cache = Some(cache);
        }
    }

    /// True iff `epoch`'s `Rotate` is placed in the membership DAG but not
    /// authorized: a losing or voided epoch, which never will count. One
    /// merely not placed yet may still, so its frames wait instead.
    fn void_epoch(&self, epoch: &EpochId) -> bool {
        self.resolved.dag_frames.contains(&epoch.as_frame_id())
            && !self.resolved.is_authorized_epoch(epoch)
    }

    /// What the fold sees: every opened frame, and a stand-in for each
    /// unreadable one under a void epoch.
    fn fold_inputs(&self) -> impl Iterator<Item = &DataFrame> {
        self.opened.values().chain(self.unreadable.values())
    }

    /// Parking-rule bookkeeping after a refresh. This device's own removal
    /// is never a reason to park: being reinstated (by the recovery root) is
    /// what it wants.
    fn note_removed(&mut self) {
        self.previously_removed.remove(&self.me);
        self.parked = check_parking(&self.previously_removed, &self.resolved).reasons;
        let me = self.me;
        self.previously_removed
            .extend(self.resolved.removed.keys().copied().filter(|d| *d != me));
    }

    fn graph(&self) -> &EpochGraph {
        #[expect(clippy::expect_used, reason = "every constructor refreshes")]
        self.graph.as_ref().expect("refreshed")
    }

    pub fn id(&self) -> VaultId {
        self.id
    }

    /// Who this vault was opened as.
    pub fn me(&self) -> DeviceId {
        self.me
    }

    /// The vault's name: its latest `VaultMeta`, or `"vault"` while none
    /// has been read.
    pub fn name(&self) -> &str {
        match self.state.vault_name() {
            Some(name) if crate::ops::valid_name(name) => name,
            _ => "vault",
        }
    }

    pub fn is_member(&self, device: &DeviceId) -> bool {
        self.resolved.is_active_device(device)
    }

    pub fn was_removed(&self, device: &DeviceId) -> bool {
        self.resolved.removed.contains_key(device)
    }

    /// Whether `device` can be named by a new `Remove` frame: admitted and not
    /// yet cut by a chosen `MemberOp::Remove` (includes data-fork-ejected devices).
    pub fn can_remove(&self, device: &DeviceId) -> bool {
        self.resolved.can_remove(device)
    }

    /// Current member devices, in id order. The recovery root is not one.
    pub fn members(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.resolved.devices.iter().copied()
    }

    /// Admitted ordinary devices not yet cut by a chosen `MemberOp::Remove`:
    /// devices ejected only by a `Data` fork first, then active members.
    pub fn removable_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.resolved.removable_devices()
    }

    /// The active recovery root, if the lineage isn't frozen.
    pub fn recovery_root(&self) -> Option<DeviceId> {
        self.resolved.active_recovery
    }

    pub fn membership(&self) -> &ResolvedMembership {
        &self.resolved
    }

    /// Why this device won't adopt the current membership's epochs, if it won't.
    pub fn parked(&self) -> &[ParkingReason] {
        &self.parked
    }

    /// Devices this device has seen removed.
    pub fn previously_removed(&self) -> &BTreeSet<DeviceId> {
        &self.previously_removed
    }

    /// Restores the parking rule's memory, saved from an earlier session.
    pub fn remember_removed(&mut self, devices: impl IntoIterator<Item = DeviceId>) {
        self.previously_removed.extend(devices);
        self.note_removed();
    }

    /// Accepts that `device` is back: the human confirmed a reinstatement.
    pub fn confirm_reinstated(&mut self, device: &DeviceId) {
        self.previously_removed.remove(device);
        self.parked = check_parking(&self.previously_removed, &self.resolved).reasons;
    }

    /// A device's label: its own word once it has written a card, its adder's
    /// before. Transport keys come from [`Vault::device_net`].
    pub fn device_label(&self, device: &DeviceId) -> Option<&str> {
        let card = &self.state.device_cards.get(device)?.winner()?.value;
        Some(card.label.as_str())
    }

    /// The transport key `device` signed into its `Add`, for a member or a
    /// removed device: never anyone else's word, so no card can claim it.
    pub fn device_net(&self, device: &DeviceId) -> Option<NetPublic> {
        self.resolved.nets.get(device).copied()
    }

    /// The member whose transport key is `net`.
    pub fn device_for_net(&self, net: &[u8; 32]) -> Option<DeviceId> {
        self.device_with_net(net).filter(|d| self.is_member(d))
    }

    /// The device, member or removed, whose transport key is `net`. Only
    /// the key's holder can bind it (its `Add` carries the key's signature),
    /// so two devices naming one key are one holder: a member wins.
    pub fn device_with_net(&self, net: &[u8; 32]) -> Option<DeviceId> {
        let mut found = self
            .resolved
            .nets
            .iter()
            .filter(|(_, pk)| pk.as_bytes() == net)
            .map(|(d, _)| *d);
        let first = found.next()?;
        Some(
            std::iter::once(first)
                .chain(found)
                .find(|d| self.is_member(d))
                .unwrap_or(first),
        )
    }

    /// Devices this vault's membership removed.
    pub fn removed_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.resolved.removed.keys().copied()
    }

    /// Every frame, membership first.
    pub fn frames(&self) -> impl Iterator<Item = &Frame> {
        self.members.values().chain(self.data.values())
    }

    pub fn frame(&self, id: &FrameId) -> Option<&Frame> {
        self.members.get(id).or_else(|| self.data.get(id))
    }

    pub fn proofs(&self) -> &[FraudProof] {
        &self.proofs
    }

    /// Data frames held but not opened: their epoch isn't reachable yet.
    pub fn sealed_count(&self) -> usize {
        self.data.len() - self.opened.len()
    }

    /// What `frame` changed.
    pub fn touched(&self, frame: &Frame) -> Touch {
        match frame.header().kind {
            FrameKind::Member => Touch {
                items: matches!(
                    frame.member_body().and_then(|b| b.op.as_ref()),
                    Some(MemberOp::Remove { .. })
                ),
                name: false,
                devices: true,
            },
            FrameKind::Checkpoint => Touch::default(),
            FrameKind::Data => {
                let Some(opened) = self.opened.get(&frame.id()) else {
                    return Touch::default();
                };
                let v2::DataBody::Data(p) = &opened.body else {
                    return Touch::default();
                };
                let mut touch = Touch::default();
                for op in &p.ops {
                    match op {
                        v2::DataOp::VaultMeta { .. } => touch.name = true,
                        v2::DataOp::DeviceCard { .. } => touch.devices = true,
                        v2::DataOp::Dispute { .. } => {}
                        _ => touch.items = true,
                    }
                }
                touch
            }
        }
    }

    /// An item, including deleted ones.
    pub fn item(&self, id: &ItemId) -> Option<Item> {
        let state = self.state.items.get(id).filter(|s| self.known(id, s))?;
        Some(view::item(*id, state))
    }

    /// One item, including deleted ones, with every file field's contents
    /// left out: the same projection [`Vault::items_without_files`] makes,
    /// for a caller that has the id already.
    pub fn item_without_files(&self, id: &ItemId) -> Option<Item> {
        let state = self.state.items.get(id).filter(|s| self.known(id, s))?;
        Some(view::item_without_files(*id, state))
    }

    /// Closest live item ids on either side of `id`, for unique display prefixes.
    pub fn live_neighbors(&self, id: ItemId) -> [Option<ItemId>; 2] {
        use std::ops::Bound::{Excluded, Unbounded};
        let live = |(id, s): &(&ItemId, &v2::ItemState)| self.known(id, s) && !s.deleted();
        [
            self.state
                .items
                .range(..id)
                .rev()
                .find(live)
                .map(|(id, _)| *id),
            self.state
                .items
                .range((Excluded(id), Unbounded))
                .find(live)
                .map(|(id, _)| *id),
        ]
    }

    /// Live items in id order, materialized one at a time.
    pub fn iter_items(&self) -> impl Iterator<Item = Item> + '_ {
        self.state
            .items
            .iter()
            .filter(|(id, s)| self.known(id, s) && !s.deleted())
            .map(|(id, s)| view::item(*id, s))
    }

    /// Live items in id order with every file field's contents left out: a
    /// listing, tag, health or autofill read wants a document's name and
    /// size, never its ten megabytes. Materialized one at a time, as
    /// [`Vault::iter_items`]; [`Vault::item`] gives one item whole.
    pub fn iter_items_without_files(&self) -> impl Iterator<Item = Item> + '_ {
        self.state
            .items
            .iter()
            .filter(|(id, s)| self.known(id, s) && !s.deleted())
            .map(|(id, s)| view::item_without_files(*id, s))
    }

    /// Live items of one kind in id order, without file contents: the kind
    /// is checked before anything is materialized, so every other kind's
    /// attachments are never cloned at all.
    pub fn iter_items_of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = Item> + 'a {
        self.state
            .items
            .iter()
            .filter(move |(id, s)| {
                self.known(id, s)
                    && !s.deleted()
                    && s.kind.winner().is_some_and(|w| w.value == kind)
            })
            .map(|(id, s)| view::item_without_files(*id, s))
    }

    /// Live logins for a page's registrable domain or a site sharing its
    /// credentials ([`crate::site::shared`]), in item-id order. Checks
    /// the URL fields before materializing anything else, and keeps no file
    /// contents: a fill reads a login's password, username or code.
    pub fn site_logins<'a>(
        &'a self,
        site: &'a crate::site::Site,
    ) -> impl Iterator<Item = Item> + 'a {
        self.state
            .items
            .iter()
            .filter(|(id, s)| {
                self.known(id, s)
                    && !s.deleted()
                    && s.kind.winner().is_some_and(|w| w.value == "login")
                    && site.matches(view::url_values(s))
            })
            .map(|(id, s)| view::item_without_files(*id, s))
    }

    /// All items that are not deleted, ordered by id.
    pub fn items(&self) -> Vec<Item> {
        self.iter_items().collect()
    }

    /// All live items without file contents, ordered by id.
    pub fn items_without_files(&self) -> Vec<Item> {
        self.iter_items_without_files().collect()
    }

    /// The tags of every live item, in id order: a tag list needs no field,
    /// no label and no item.
    pub fn iter_tags(&self) -> impl Iterator<Item = BTreeSet<String>> + '_ {
        self.state
            .items
            .iter()
            .filter(|(id, s)| self.known(id, s) && !s.deleted())
            .map(|(_, s)| view::tags(s))
    }

    /// Deleted items, newest first, then by id.
    pub fn deleted(&self) -> Vec<Deleted> {
        self.deleted_with(true)
    }

    /// Deleted items without file contents, newest first, then by id: what a
    /// trash listing shows, and what a restore finds by.
    pub fn deleted_without_files(&self) -> Vec<Deleted> {
        self.deleted_with(false)
    }

    fn deleted_with(&self, files: bool) -> Vec<Deleted> {
        let mut deleted: Vec<Deleted> = self
            .state
            .items
            .iter()
            .filter(|(id, s)| self.known(id, s) && s.deleted())
            .map(|(id, s)| Deleted {
                item: if files {
                    view::item(*id, s)
                } else {
                    view::item_without_files(*id, s)
                },
                at: view::deleted_at(s),
            })
            .collect();
        deleted.sort_by(|a, b| b.at.cmp(&a.at).then(a.item.id.cmp(&b.item.id)));
        deleted
    }

    /// Runs `change` against this vault, then `commit`s the frames it made.
    /// On an error from either, the vault is as it was.
    pub fn transact<T, E: From<Error>>(
        &mut self,
        change: impl FnOnce(&mut VaultWrite<'_>) -> Result<T, E>,
        commit: impl FnOnce(&Vault, &[&Frame]) -> Result<(), E>,
    ) -> Result<T, E> {
        self.staged.clear();
        let keyring = self.keyring.clone();
        let (result, proofs_len, judged) = {
            let mut write = VaultWrite::new(self);
            let proofs_len = write.proofs_len;
            let result = change(&mut write);
            (
                result,
                proofs_len,
                std::mem::take(&mut write.pending_judged),
            )
        };
        let staged = std::mem::take(&mut self.staged);
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                if !staged.is_empty() || self.proofs.len() > proofs_len {
                    self.remove_frames(&staged, keyring, proofs_len);
                }
                return Err(error);
            }
        };
        if staged.is_empty() {
            self.judged.extend(judged);
            return Ok(value);
        }
        let frames: Vec<&Frame> = staged.iter().filter_map(|id| self.frame(id)).collect();
        match commit(self, &frames) {
            Ok(()) => {
                self.judged.extend(judged);
                Ok(value)
            }
            Err(error) => {
                self.remove_frames(&staged, keyring, proofs_len);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::v2::RecoverySecret;

    /// 2023-11-14, a fixed now for tests.
    pub const NOW_MS: u64 = 1_700_000_000_000;

    pub fn author(seed: u8) -> Author {
        Author::new(DeviceKeys::from_seed(&[seed; 32]), NOW_MS)
    }

    pub fn recovery() -> RecoverySecret {
        RecoverySecret::from_bytes([0xee; 32])
    }

    pub fn vault(author: &Author, name: &str) -> (Vault, Vec<Frame>) {
        Vault::create(&recovery(), author, name, "test").unwrap()
    }

    /// Writes outside a host transaction, for tests.
    impl Vault {
        /// The epoch graph, membership and keys, for checking epoch rules.
        pub(crate) fn epoch_parts(&self) -> (&EpochGraph, &ResolvedMembership, &EpochKeyring) {
            (self.graph(), &self.resolved, &self.keyring)
        }

        pub(crate) fn create_item(
            &mut self,
            a: &Author,
            kind: &str,
            name: Option<String>,
            fields: impl IntoIterator<Item = (String, crate::Field)>,
        ) -> Result<(ItemId, FrameId), Error> {
            self.transact(|v| v.create_item(a, kind, name, fields), |_, _| Ok(()))
        }

        pub(crate) fn create_item_with(
            &mut self,
            a: &Author,
            kind: &str,
            name: Option<String>,
            fields: impl IntoIterator<Item = (String, crate::Field)>,
            favorite: bool,
            tags: impl IntoIterator<Item = String>,
        ) -> Result<(ItemId, FrameId), Error> {
            self.transact(
                |v| v.create_item_with(a, kind, name, fields, favorite, tags),
                |_, _| Ok(()),
            )
        }

        pub(crate) fn create_items(
            &mut self,
            a: &Author,
            ops: impl IntoIterator<Item = crate::DataOp>,
        ) -> Result<(Vec<ItemId>, Vec<FrameId>), Error> {
            self.transact(|v| v.create_items(a, ops), |_, _| Ok(()))
        }

        pub(crate) fn write(
            &mut self,
            a: &Author,
            ops: Vec<crate::DataOp>,
        ) -> Result<FrameId, Error> {
            self.transact(|v| v.write(a, ops), |_, _| Ok(()))
        }
    }
}

#[cfg(test)]
mod incremental_tests {
    use proptest::prelude::*;

    use super::testing::{author, vault};
    use super::*;
    use crate::{Change, DataOp, Field, FieldType};

    fn assert_matches_fresh(v: &Vault, a: &Author) {
        let fresh = Vault::open(a.keys(), v.frames().cloned()).unwrap();
        assert_eq!(
            v.state, fresh.state,
            "folded state diverged from fresh open"
        );
        assert_eq!(v.resolved, fresh.resolved, "membership diverged");
        assert_eq!(v.name(), fresh.name());
        assert_eq!(v.items(), fresh.items());
        assert_eq!(v.deleted(), fresh.deleted());
        assert_eq!(v.disputes(), fresh.disputes());
        // `resolved_data()` is relative to `base`; check against `v2::resolved_frames_from`.
        let ctx = v.fold_ctx();
        let expected_resolved = v2::resolved_frames_from(&ctx, v.base.as_ref(), v.fold_inputs());
        assert_eq!(v.resolved_data(), expected_resolved);
    }

    fn make_checkpoint(v: &mut Vault, a: &Author) -> Checkpointed {
        v.transact(
            |w| {
                w.checkpoint(a, |pack, _| {
                    let records = pack.split().map_err(|e| e.to_string())?;
                    let mut bytes = records.meta.to_vec();
                    for item in records.items {
                        bytes.extend_from_slice(&item.head);
                        bytes.extend_from_slice(&item.secret);
                    }
                    Ok(bytes)
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap()
    }

    #[test]
    fn incremental_writes_match_fresh_open_across_edits_deletes_and_checkpoints() {
        let a = author(1);
        let (mut v, _) = vault(&a, "personal");
        assert_matches_fresh(&v, &a);

        let mut ids = Vec::new();
        for i in 0..20 {
            let (id, _) = v
                .create_item(
                    &a,
                    "login",
                    Some(format!("Site {i}")),
                    [
                        (
                            "username".into(),
                            Field::new(FieldType::Text, format!("u{i}")),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, format!("p{i}")),
                        ),
                    ],
                )
                .unwrap();
            ids.push(id);
        }
        assert_matches_fresh(&v, &a);

        // Edit, tag, favorite, delete, restore, rename vault.
        v.write(
            &a,
            vec![
                DataOp::Edit {
                    item: ids[0],
                    change: Change::Name(Some("Updated 0".into())),
                },
                DataOp::Edit {
                    item: ids[0],
                    change: Change::Set {
                        field: "password".into(),
                        value: Field::new(FieldType::Secret, "new-secret"),
                    },
                },
                DataOp::Edit {
                    item: ids[1],
                    change: Change::Favorite(true),
                },
                DataOp::Edit {
                    item: ids[1],
                    change: Change::TagAdd("work".into()),
                },
                DataOp::Edit {
                    item: ids[2],
                    change: Change::Delete { at: None },
                },
            ],
        )
        .unwrap();
        assert_matches_fresh(&v, &a);

        v.write(
            &a,
            vec![DataOp::Edit {
                item: ids[2],
                change: Change::Restore,
            }],
        )
        .unwrap();
        v.transact(|w| w.rename(&a, "renamed"), |_, _| Ok::<_, Error>(()))
            .unwrap();
        assert_matches_fresh(&v, &a);

        // Install a checkpoint base and continue incremental writes on top of it.
        let cp = make_checkpoint(&mut v, &a);
        v.set_base(cp.frame, cp.pack.clone());
        assert_matches_fresh(&v, &a);

        for i in 20..40 {
            let (id, _) = v
                .create_item(
                    &a,
                    "login",
                    Some(format!("Site {i}")),
                    [(
                        "password".into(),
                        Field::new(FieldType::Secret, format!("p{i}")),
                    )],
                )
                .unwrap();
            ids.push(id);
        }
        v.write(
            &a,
            vec![
                DataOp::Edit {
                    item: ids[0],
                    change: Change::Name(Some("Post-checkpoint 0".into())),
                },
                DataOp::Edit {
                    item: ids[3],
                    change: Change::Delete { at: None },
                },
                DataOp::Edit {
                    item: ids[0],
                    change: Change::Remove {
                        field: "username".into(),
                    },
                },
            ],
        )
        .unwrap();
        assert_matches_fresh(&v, &a);

        // Fresh open with the same base installed must also agree identically.
        let prepared = Vault::open_prepared(a.keys(), v.frames().cloned(), |vault| {
            assert!(vault.install_base(cp.pack.clone()));
        })
        .unwrap();
        assert_eq!(v.state, prepared.state);
        assert_eq!(v.resolved_data(), prepared.resolved_data());
    }

    #[test]
    fn incremental_writes_with_membership_changes_and_multi_device_sync() {
        let a = author(1);
        let b = author(2);
        let (mut va, _) = vault(&a, "team");

        let (item_id, _) = va
            .create_item(
                &a,
                "login",
                Some("Shared".into()),
                [("password".into(), Field::new(FieldType::Secret, "v1"))],
            )
            .unwrap();

        // Add device B (membership frame -> full refresh).
        let consent = b.join_consent(&va.id(), &a.id());
        va.transact(
            |w| w.add(&a, b.id(), b.keys().kem_public(), consent),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
        assert_matches_fresh(&va, &a);

        // Open vault on B, then do concurrent edits on A and B.
        let mut vb = Vault::open(b.keys(), va.frames().cloned()).unwrap();
        va.write(
            &a,
            vec![DataOp::Edit {
                item: item_id,
                change: Change::Set {
                    field: "password".into(),
                    value: Field::new(FieldType::Secret, "from-a"),
                },
            }],
        )
        .unwrap();
        vb.write(
            &b,
            vec![DataOp::Edit {
                item: item_id,
                change: Change::Set {
                    field: "password".into(),
                    value: Field::new(FieldType::Secret, "from-b"),
                },
            }],
        )
        .unwrap();

        // Send B's frames out of order (create a second frame on B and send seq+1 first).
        let (_, _) = vb
            .create_item(&b, "note", Some("B note".into()), [])
            .unwrap();
        let b_missing: Vec<Frame> = vb
            .missing(&va.heads(), LogKind::Data)
            .into_iter()
            .cloned()
            .collect();
        assert_eq!(b_missing.len(), 2);
        // Apply second frame first (creates waiting state -> fallback), then first frame (unblocks).
        va.transact(
            |w| w.apply(a.keys().kem_key(), vec![b_missing[1].clone()]),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
        assert_matches_fresh(&va, &a);
        va.transact(
            |w| w.apply(a.keys().kem_key(), vec![b_missing[0].clone()]),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
        assert_matches_fresh(&va, &a);

        // Sync A's frames into B in order (hits incremental path).
        let a_missing: Vec<Frame> = va
            .missing(&vb.heads(), LogKind::Data)
            .into_iter()
            .cloned()
            .collect();
        vb.transact(
            |w| w.apply(b.keys().kem_key(), a_missing),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
        assert_eq!(va.state, vb.state);
        assert_matches_fresh(&vb, &b);

        // Remove B from A (membership change), then keep writing incrementally on A.
        va.transact(|w| w.remove(&a, b.id()), |_, _| Ok::<_, Error>(()))
            .unwrap();
        va.create_item(&a, "login", Some("After removal".into()), [])
            .unwrap();
        assert_matches_fresh(&va, &a);
    }

    #[test]
    fn incremental_rollback_restores_exact_state() {
        let a = author(1);
        let (mut v, _) = vault(&a, "rollback");
        let (id, _) = v.create_item(&a, "login", Some("Keep".into()), []).unwrap();

        let err: Result<(), Error> = v.transact(
            |w| {
                w.create_item(&a, "login", Some("Drop".into()), [])?;
                w.write(
                    &a,
                    vec![DataOp::Edit {
                        item: id,
                        change: Change::Delete { at: None },
                    }],
                )?;
                Ok(())
            },
            |_, _| Err(Error::Frame("simulated disk failure".into())),
        );
        assert!(err.is_err());
        assert_matches_fresh(&v, &a);
        assert_eq!(v.items().len(), 1);

        // Subsequent incremental write still matches fresh open.
        v.create_item(&a, "login", Some("After rollback".into()), [])
            .unwrap();
        assert_matches_fresh(&v, &a);
        assert_eq!(v.items().len(), 2);
    }

    #[derive(Debug, Clone)]
    enum Action {
        Create(u8),
        Edit(usize, u8),
        Delete(usize),
        Restore(usize),
        Rename(u8),
        Checkpoint,
    }

    fn action_strategy() -> impl Strategy<Value = Vec<Action>> {
        prop::collection::vec(
            prop_oneof![
                any::<u8>().prop_map(Action::Create),
                (0usize..16, any::<u8>()).prop_map(|(i, v)| Action::Edit(i, v)),
                (0usize..16).prop_map(Action::Delete),
                (0usize..16).prop_map(Action::Restore),
                any::<u8>().prop_map(Action::Rename),
                Just(Action::Checkpoint),
            ],
            1..30,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn prop_incremental_matches_fresh_open(actions in action_strategy()) {
            let a = author(7);
            let (mut v, _) = vault(&a, "prop");
            let mut ids: Vec<ItemId> = Vec::new();
            for action in actions {
                match action {
                    Action::Create(val) => {
                        let (id, _) = v
                            .create_item(
                                &a,
                                "login",
                                Some(format!("n{val}")),
                                [("password".into(), Field::new(FieldType::Secret, format!("s{val}")))],
                            )
                            .unwrap();
                        ids.push(id);
                    }
                    Action::Edit(idx, val) if !ids.is_empty() => {
                        let id = ids[idx % ids.len()];
                        v.write(
                            &a,
                            vec![DataOp::Edit {
                                item: id,
                                change: Change::Set {
                                    field: "password".into(),
                                    value: Field::new(FieldType::Secret, format!("e{val}")),
                                },
                            }],
                        )
                        .ok();
                    }
                    Action::Delete(idx) if !ids.is_empty() => {
                        let id = ids[idx % ids.len()];
                        v.write(
                            &a,
                            vec![DataOp::Edit {
                                item: id,
                                change: Change::Delete { at: None },
                            }],
                        )
                        .ok();
                    }
                    Action::Restore(idx) if !ids.is_empty() => {
                        let id = ids[idx % ids.len()];
                        v.write(
                            &a,
                            vec![DataOp::Edit {
                                item: id,
                                change: Change::Restore,
                            }],
                        )
                        .ok();
                    }
                    Action::Rename(val) => {
                        v.transact(
                            |w| w.rename(&a, format!("vault-{val}")),
                            |_, _| Ok::<_, Error>(()),
                        )
                        .ok();
                    }
                    Action::Checkpoint => {
                        let cp = make_checkpoint(&mut v, &a);
                        v.set_base(cp.frame, cp.pack);
                    }
                    _ => {}
                }
            }
            assert_matches_fresh(&v, &a);
        }
    }
}
