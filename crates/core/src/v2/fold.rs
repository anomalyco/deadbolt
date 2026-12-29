//! Deterministic folds of data frames: from genesis, from a checkpoint pack, and compaction.
//!
//! Every fold walks each author's data log as a gap-free `prev` chain, closes each frame's
//! clock transitively over the frames it names (see `causal`), and applies the ops of frames
//! the resolved membership counts. A frame naming a frame the fold cannot resolve waits.
//! Register merges are order-independent, so delivery order never matters.
//!
//! Two rules keep every peer's fold identical however much of a misbehaving stream it holds:
//! - A forked stream is cut at its lowest known fork seq (a fraud proof or two held frames at
//!   one seq), and a frame naming that stream at or above the cut names only what lies below
//!   it, since nothing valid will ever arrive there.
//! - A frame sealed under an epoch the membership does not authorize counts for nobody and
//!   names nothing, so a reader that cannot open it folds [`DataFrame::unreadable`] in its
//!   place and still chains the author's later frames.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::DeviceId;

use super::causal::{Book, Closure, SeenBy};
use super::checkpoint::CheckpointError;
use super::clock::VectorClock;
use super::crypto::FrameId;
use super::data::{DataBody, DataFrame, DataOp};
use super::frame::{Frame, FrameKind, MemberOp};
use super::membership::ResolvedMembership;
use super::pack::{Pack, PackMeta};
use super::state::{FoldedState, Shard};

/// What a fold needs from the membership plane.
#[derive(Debug, Clone, Copy)]
pub struct FoldContext<'a> {
    pub membership: &'a ResolvedMembership,
    /// Device to the author of the authorized `Add` that added it.
    pub adders: &'a BTreeMap<DeviceId, DeviceId>,
}

impl FoldContext<'_> {
    /// True iff the membership counts this data-log frame: its author at its seq, and the
    /// epoch it was sealed under.
    pub fn counts(&self, frame: &DataFrame) -> bool {
        self.membership.is_authorized_epoch(&frame.epoch)
            && self
                .membership
                .counts_data(&frame.author, frame.seq, frame.body.mheads())
    }

    /// A `DeviceCard` for `device` is valid from `device` itself or from its adder.
    pub fn card_ok(&self, author: &DeviceId, device: &DeviceId) -> bool {
        author == device || self.adders.get(device) == Some(author)
    }

    /// True iff every `DeviceCard` in the frame can be judged now: a third-party card needs
    /// a known adder, or a checkpoint could freeze a verdict a later `Add` would flip.
    fn decidable(&self, frame: &DataFrame) -> bool {
        let DataBody::Data(p) = &frame.body else {
            return true;
        };
        p.ops.iter().all(|op| match op {
            DataOp::DeviceCard { device, .. } => {
                *device == frame.author || self.adders.contains_key(device)
            }
            _ => true,
        })
    }
}

/// Maps each device to the author of the authorized `Add` frame that added it (lowest
/// `FrameId` if several).
pub fn adders_from_frames<'a>(
    membership: &ResolvedMembership,
    frames: impl IntoIterator<Item = &'a Frame>,
) -> BTreeMap<DeviceId, DeviceId> {
    let mut adds: Vec<(FrameId, DeviceId, DeviceId)> = frames
        .into_iter()
        .filter(|f| f.header().kind == FrameKind::Member)
        .filter(|f| membership.authorized_frames.contains(&f.id()))
        .filter_map(|f| match f.member_body()?.op.as_ref()? {
            MemberOp::Add { device, .. } => Some((f.id(), *device, f.header().author)),
            _ => None,
        })
        .collect();
    adds.sort();
    let mut out = BTreeMap::new();
    for (_, device, adder) in adds {
        out.entry(device).or_insert(adder);
    }
    out
}

/// Where an author's chain resumes: its next seq, the frame it must chain from, that frame's
/// closure, and the author's compacted frontier seq.
#[derive(Debug, Clone)]
struct Start {
    next: u64,
    prev: FrameId,
    closure: Closure,
    frontier: Option<u64>,
}

impl Default for Start {
    fn default() -> Self {
        Self {
            next: 0,
            prev: FrameId::ZERO,
            closure: Closure::default(),
            frontier: None,
        }
    }
}

type Chains<'f> = BTreeMap<DeviceId, Vec<(&'f DataFrame, Closure)>>;

fn starts_of(meta: &PackMeta) -> BTreeMap<DeviceId, Start> {
    meta.frontier
        .iter()
        .map(|(author, (seq, id))| {
            let mut closure = Closure {
                clock: meta.stream_clocks.get(author).cloned().unwrap_or_default(),
                ..Closure::default()
            };
            closure.note_pre(*author, *seq);
            let start = Start {
                next: seq.saturating_add(1),
                prev: *id,
                closure,
                frontier: Some(*seq),
            };
            (*author, start)
        })
        .collect()
}

/// The `(author, count)` streams a frame claims to have seen: a `Data` frame's `dclock`, or a
/// `Checkpoint` frame's frontier. A frame under an unauthorized epoch names nothing, so its
/// author's readers and non-readers close it alike.
fn refs(f: &DataFrame, membership: &ResolvedMembership) -> Vec<(DeviceId, u64)> {
    if !membership.is_authorized_epoch(&f.epoch) {
        return Vec::new();
    }
    match &f.body {
        DataBody::Data(p) => p.dclock.entries().to_vec(),
        DataBody::Checkpoint(c) => c
            .frontier
            .iter()
            .map(|(a, s, _)| (*a, s.saturating_add(1)))
            .collect(),
    }
}

/// What [`close`] needs besides the frame: where every stream starts, where forked streams are
/// cut, and the membership judging epochs.
struct Scope<'a> {
    starts: &'a BTreeMap<DeviceId, Start>,
    cuts: &'a BTreeMap<DeviceId, u64>,
    membership: &'a ResolvedMembership,
}

/// `f`'s closure, or `None` while some frame it names is neither compacted nor resolved (a
/// gap, a forged future count, or a cycle back through `f`). A count naming a forked stream at
/// or above its cut is clamped to the cut.
fn close(f: &DataFrame, scope: &Scope<'_>, done: &Chains<'_>) -> Option<Closure> {
    let starts = scope.starts;
    let mut closure = match done.get(&f.author).and_then(|c| c.last()) {
        Some((_, c)) => c.clone(),
        None => starts
            .get(&f.author)
            .map(|s| s.closure.clone())
            .unwrap_or_default(),
    };
    for (author, count) in refs(f, scope.membership) {
        let cut = scope.cuts.get(&author).copied();
        if cut == Some(0) {
            continue;
        }
        let count = cut.map_or(count, |cut| count.min(cut));
        let seq = count.checked_sub(1)?;
        closure.clock.raise(author, count);
        let start = starts.get(&author);
        if let Some(frontier) = start.and_then(|s| s.frontier)
            && seq <= frontier
        {
            closure.note_pre(author, seq);
            if seq == frontier
                && let Some(s) = start
            {
                closure.join(&s.closure);
            }
            continue;
        }
        let idx = seq.checked_sub(start.map_or(0, |s| s.next))?;
        let (_, named) = done.get(&author)?.get(usize::try_from(idx).ok()?)?;
        closure.join(named);
    }
    closure.clock.observe(f.author, f.seq);
    Some(closure)
}

/// Per author, the gap-free, fork-free `prev` chain from its start, each frame with its causal
/// closure, cut at the first frame that cannot be resolved yet. Frames at or below an author's
/// start are skipped. A stream is cut at its lowest known fork: the membership's
/// `data_fork_seq` (a fraud proof) or two different held frames at one seq. A peer holding one
/// sibling and the proof and a peer holding both siblings therefore fold alike.
fn chains<'f>(
    membership: &ResolvedMembership,
    frames: impl IntoIterator<Item = &'f DataFrame>,
    starts: &BTreeMap<DeviceId, Start>,
) -> Chains<'f> {
    chains_with_meta(membership, frames, starts).0
}

fn chains_with_meta<'f>(
    membership: &ResolvedMembership,
    frames: impl IntoIterator<Item = &'f DataFrame>,
    starts: &BTreeMap<DeviceId, Start>,
) -> (Chains<'f>, BTreeMap<DeviceId, u64>, bool) {
    let mut by_author: BTreeMap<DeviceId, BTreeMap<u64, Option<&'f DataFrame>>> = BTreeMap::new();
    let mut pinned_pool: BTreeMap<DeviceId, BTreeMap<FrameId, &'f DataFrame>> = BTreeMap::new();
    let mut cuts = membership.data_fork_seq.clone();
    for f in frames {
        if f.seq < starts.get(&f.author).map_or(0, |s| s.next) {
            continue;
        }
        // Frames at or below a removal's pinned data tip are resolved by walking the exact
        // `prev`-chain ending at the pinned `FrameId`, so unpinned twins never cut the stream.
        if let Some(&(pin_seq, _)) = membership.pinned_data.get(&f.author)
            && f.seq <= pin_seq
        {
            pinned_pool.entry(f.author).or_default().insert(f.id, f);
            continue;
        }
        let slot = by_author
            .entry(f.author)
            .or_default()
            .entry(f.seq)
            .or_insert(Some(f));
        if slot.is_some_and(|g| g.id != f.id) {
            *slot = None;
            let cut = cuts.entry(f.author).or_insert(f.seq);
            *cut = (*cut).min(f.seq);
        }
    }
    let empty = Start::default();
    let authors: BTreeSet<DeviceId> = by_author
        .keys()
        .chain(pinned_pool.keys())
        .copied()
        .collect();
    let mut has_waiting = false;
    let raw: BTreeMap<DeviceId, Vec<&'f DataFrame>> = authors
        .into_iter()
        .map(|author| {
            let start = starts.get(&author).unwrap_or(&empty);
            let (mut seq, mut prev) = (start.next, start.prev);
            let mut chain = Vec::new();
            if let Some(&(pin_seq, pin_id)) = membership.pinned_data.get(&author)
                && seq <= pin_seq
            {
                let Some(pool) = pinned_pool.get(&author) else {
                    has_waiting = true;
                    return (author, chain);
                };
                let mut cur_id = pin_id;
                let mut cur_seq = pin_seq;
                let mut back = Vec::new();
                let complete = loop {
                    let Some(&f) = pool.get(&cur_id) else {
                        break false;
                    };
                    if f.author != author || f.seq != cur_seq {
                        break false;
                    }
                    back.push(f);
                    if cur_seq == seq {
                        break f.prev == prev;
                    }
                    cur_id = f.prev;
                    cur_seq -= 1;
                };
                if !complete {
                    has_waiting = true;
                    return (author, chain);
                }
                back.reverse();
                chain.extend(back);
                seq = pin_seq.saturating_add(1);
                prev = pin_id;
            }
            let cut = cuts.get(&author).copied().unwrap_or(u64::MAX);
            if let Some(seqs) = by_author.get(&author) {
                let mut taken = 0usize;
                while seq < cut
                    && let Some(Some(f)) = seqs.get(&seq)
                {
                    if f.prev != prev {
                        break;
                    }
                    chain.push(*f);
                    prev = f.id;
                    seq += 1;
                    taken += 1;
                }
                let below_cut = seqs.range(..cut).count();
                if taken < below_cut {
                    has_waiting = true;
                }
            }
            (author, chain)
        })
        .collect();
    let scope = Scope {
        starts,
        cuts: &cuts,
        membership,
    };
    let mut done: Chains<'f> = raw.keys().map(|a| (*a, Vec::new())).collect();
    loop {
        let mut progress = false;
        for (author, chain) in &raw {
            while let Some(&f) = chain.get(done[author].len()) {
                let Some(closure) = close(f, &scope, &done) else {
                    break;
                };
                if let Some(c) = done.get_mut(author) {
                    c.push((f, closure));
                }
                progress = true;
            }
        }
        if !progress {
            if raw.iter().any(|(a, chain)| done[a].len() < chain.len()) {
                has_waiting = true;
            }
            return (done, cuts, has_waiting);
        }
    }
}

fn apply_chains(
    ctx: &FoldContext<'_>,
    state: &mut FoldedState,
    closures: &mut BTreeMap<(DeviceId, u64), Closure>,
    seen_by: &SeenBy,
    chains: &Chains<'_>,
) {
    for (f, closure) in chains.values().flatten() {
        closures.insert((f.author, f.seq), closure.clone());
    }
    let counted: Vec<_> = chains
        .values()
        .flatten()
        .filter_map(|(f, _)| match &f.body {
            DataBody::Data(p) if ctx.counts(f) => Some((f.dot(), p)),
            _ => None,
        })
        .collect();
    let book = Book::new(closures, seen_by);
    let ops: usize = counted.iter().map(|(_, p)| p.ops.len()).sum();
    // Unlock folds everything from empty: past a few thousand ops, fold
    // disjoint item shards on every core and take their union.
    if ops >= PARALLEL_OPS && *state == FoldedState::default() && !sequential() {
        let of = 16;
        let shards: Vec<Shard> = (0..of).map(|k| Shard { k, of }).collect();
        let parts = crate::par::map(&shards, |shard| {
            let mut part = FoldedState::default();
            for (dot, p) in &counted {
                part.apply(*dot, p, &book, |a, d| ctx.card_ok(a, d), *shard);
            }
            part
        });
        for part in parts {
            state.items.extend(part.items);
            if !part.vault_meta.is_empty()
                || !part.device_cards.is_empty()
                || !part.disputes.is_empty()
            {
                state.vault_meta = part.vault_meta;
                state.device_cards = part.device_cards;
                state.disputes = part.disputes;
            }
        }
        return;
    }
    for (dot, p) in &counted {
        state.apply(*dot, p, &book, |a, d| ctx.card_ok(a, d), Shard::ALL);
    }
}

/// Counted ops past which a fold from empty runs in parallel shards.
const PARALLEL_OPS: usize = 4096;

#[cfg(test)]
thread_local! {
    /// Forces this thread's folds to run in one pass, for comparing.
    pub(crate) static SEQUENTIAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn sequential() -> bool {
    #[cfg(test)]
    return SEQUENTIAL.get();
    #[cfg(not(test))]
    false
}

/// The data frames [`fold_from_scratch`] resolves causally: each author's
/// gap-free chain up to its first frame naming one that isn't held. What a
/// writer may claim to have seen (rule E7, [`super::honest_clock`]).
pub fn resolved_frames<'f>(
    membership: &ResolvedMembership,
    frames: impl IntoIterator<Item = &'f DataFrame>,
) -> BTreeSet<FrameId> {
    chains(membership, frames, &BTreeMap::new())
        .values()
        .flatten()
        .map(|(f, _)| f.id)
        .collect()
}

/// [`resolved_frames`] above `base`, a checkpoint pack the membership still counts: each
/// author's chain starts past the base's frontier, so a device without the covered frames (a
/// recovered one) resolves its tail. A base that no longer counts is ignored.
pub fn resolved_frames_from<'f>(
    ctx: &FoldContext<'_>,
    base: Option<&Pack>,
    frames: impl IntoIterator<Item = &'f DataFrame>,
) -> BTreeSet<FrameId> {
    let starts = base
        .filter(|b| check_still_valid(ctx, &b.meta).is_ok())
        .map(|b| starts_of(&b.meta))
        .unwrap_or_default();
    chains(ctx.membership, frames, &starts)
        .values()
        .flatten()
        .map(|(f, _)| f.id)
        .collect()
}

/// Folds every counted data frame from genesis.
pub fn fold_from_scratch<'f>(
    ctx: &FoldContext<'_>,
    frames: impl IntoIterator<Item = &'f DataFrame>,
) -> FoldedState {
    let chains = chains(ctx.membership, frames, &BTreeMap::new());
    let mut state = FoldedState::default();
    let seen_by = SeenBy::new();
    let mut closures = BTreeMap::new();
    apply_chains(ctx, &mut state, &mut closures, &seen_by, &chains);
    state
}

/// Folds from genesis applying only the frames in `apply` (each a prefix of its author's log),
/// with every clock closed over all of `frames`; `None` while any of them cannot be resolved.
pub(crate) fn fold_subset<'f>(
    ctx: &FoldContext<'_>,
    frames: impl IntoIterator<Item = &'f DataFrame>,
    apply: &BTreeSet<FrameId>,
) -> Option<FoldedState> {
    let mut chains = chains(ctx.membership, frames, &BTreeMap::new());
    let resolved = chains
        .values()
        .flatten()
        .filter(|(f, _)| apply.contains(&f.id))
        .count();
    if resolved != apply.len() {
        return None;
    }
    let seen_by = SeenBy::new();
    let mut closures = BTreeMap::new();
    for (f, closure) in chains.values().flatten() {
        closures.insert((f.author, f.seq), closure.clone());
    }
    for chain in chains.values_mut() {
        chain.retain(|(f, _)| apply.contains(&f.id));
    }
    let mut state = FoldedState::default();
    apply_chains(ctx, &mut state, &mut closures, &seen_by, &chains);
    Some(state)
}

/// This device's own `Data` frames that count for nobody only because of their epoch: sealed
/// under an epoch the membership does not (or no longer) authorize, such as the epoch of a
/// `Remove` that lost its conflict or of a rotation a root fork voided, while the membership
/// still counts `me` at that seq. Their ops reach no one: re-emit them in new frames under the
/// current clean write epoch. Ascending by seq.
pub fn uncounted_own_frames<'f>(
    ctx: &FoldContext<'_>,
    me: &DeviceId,
    frames: impl IntoIterator<Item = &'f DataFrame>,
) -> Vec<&'f DataFrame> {
    let m = ctx.membership;
    let mut out: Vec<&DataFrame> = frames
        .into_iter()
        .filter(|f| f.author == *me && matches!(f.body, DataBody::Data(_)))
        .filter(|f| !m.is_authorized_epoch(&f.epoch) && m.counts_data(me, f.seq, f.body.mheads()))
        .collect();
    out.sort_by_key(|f| (f.seq, f.id));
    out.dedup_by_key(|f| f.id);
    out
}

/// Fails if the membership no longer counts what a pack covered: a frontier frame (a later
/// removal, fork or voided membership head) or an epoch a covered frame was sealed under.
pub fn check_counts(
    membership: &ResolvedMembership,
    meta: &PackMeta,
) -> Result<(), CheckpointError> {
    for (author, (seq, id)) in &meta.frontier {
        let heads: Vec<FrameId> = meta
            .mheads
            .get(author)
            .map(|h| h.iter().copied().collect())
            .unwrap_or_default();
        if !membership.counts_data(author, *seq, &heads) {
            return Err(CheckpointError::Invalidated(*author));
        }
        if membership
            .pinned_data
            .get(author)
            .is_some_and(|(pin_seq, pin_id)| seq == pin_seq && id != pin_id)
        {
            return Err(CheckpointError::Invalidated(*author));
        }
    }
    if let Some(epoch) = meta
        .epochs
        .iter()
        .find(|e| !membership.is_authorized_epoch(e))
    {
        return Err(CheckpointError::Deauthorized(*epoch));
    }
    Ok(())
}

/// Fails if the membership no longer counts what the checkpoint covered ([`check_counts`]), or
/// a covered `DeviceCard` would now be judged against a different adder.
pub fn check_still_valid(ctx: &FoldContext<'_>, meta: &PackMeta) -> Result<(), CheckpointError> {
    check_counts(ctx.membership, meta)?;
    for (device, adder) in &meta.card_adders {
        if ctx.adders.get(device) != Some(adder) {
            return Err(CheckpointError::AdderChanged(*device));
        }
    }
    Ok(())
}

/// Folds post-frontier and late frames onto a checkpoint pack. Frames at or below the
/// frontier are skipped, so the tail may include them or not.
pub fn fold_from_checkpoint<'f>(
    ctx: &FoldContext<'_>,
    pack: &Pack,
    tail: impl IntoIterator<Item = &'f DataFrame>,
) -> Result<FoldedState, CheckpointError> {
    pack.meta.validate(&pack.state)?;
    check_still_valid(ctx, &pack.meta)?;
    let chains = chains(ctx.membership, tail, &starts_of(&pack.meta));
    let mut state = pack.state.clone();
    let mut closures = BTreeMap::new();
    apply_chains(ctx, &mut state, &mut closures, &pack.meta.seen_by, &chains);
    Ok(state)
}

/// Cached fold metadata enabling incremental application of new in-order data
/// frames without re-validating `pack.meta`, cloning `pack.state`, or
/// re-closing the entire data log.
#[derive(Debug, Clone, Default)]
pub(crate) struct FoldCache {
    starts: BTreeMap<DeviceId, Start>,
    tips: BTreeMap<DeviceId, (u64, FrameId, Closure)>,
    closures: BTreeMap<(DeviceId, u64), Closure>,
    resolved: BTreeSet<FrameId>,
    cuts: BTreeMap<DeviceId, u64>,
    has_waiting: bool,
    used_base: bool,
}

impl FoldCache {
    /// Folds from `base` (when valid and still counted) or from genesis,
    /// returning both the folded state and a cache for incremental updates.
    pub(crate) fn fold<'f>(
        ctx: &FoldContext<'_>,
        base: Option<&Pack>,
        frames: impl IntoIterator<Item = &'f DataFrame>,
    ) -> (FoldedState, Self) {
        let usable = base.filter(|pack| {
            pack.meta.validate(&pack.state).is_ok() && check_still_valid(ctx, &pack.meta).is_ok()
        });
        let empty_seen = SeenBy::new();
        let (starts, mut state, seen_by, used_base) = match usable {
            Some(pack) => (
                starts_of(&pack.meta),
                pack.state.clone(),
                &pack.meta.seen_by,
                true,
            ),
            None => (BTreeMap::new(), FoldedState::default(), &empty_seen, false),
        };
        let (chains, cuts, has_waiting) = chains_with_meta(ctx.membership, frames, &starts);
        let mut closures = BTreeMap::new();
        apply_chains(ctx, &mut state, &mut closures, seen_by, &chains);
        let mut tips = BTreeMap::new();
        let mut resolved = BTreeSet::new();
        for (&author, chain) in &chains {
            for (f, _) in chain {
                resolved.insert(f.id);
            }
            if let Some((last, closure)) = chain.last() {
                tips.insert(
                    author,
                    (last.seq.saturating_add(1), last.id, closure.clone()),
                );
            }
        }
        (
            state,
            Self {
                starts,
                tips,
                closures,
                resolved,
                cuts,
                has_waiting,
                used_base,
            },
        )
    }

    pub(crate) fn resolved(&self) -> &BTreeSet<FrameId> {
        &self.resolved
    }

    /// Attempts to apply `new_frames` incrementally to `state`. Returns `true`
    /// if every frame was handled, or `false` when the caller must fall back
    /// to a full fold.
    pub(crate) fn try_apply<'f>(
        &mut self,
        ctx: &FoldContext<'_>,
        base: Option<&Pack>,
        state: &mut FoldedState,
        new_frames: &[&'f DataFrame],
    ) -> bool {
        if self.has_waiting {
            return false;
        }
        let empty_seen = SeenBy::new();
        let seen_by = if self.used_base {
            let Some(pack) = base else {
                return false;
            };
            &pack.meta.seen_by
        } else {
            &empty_seen
        };
        if new_frames.len() == 1 {
            return self.try_apply_one(ctx, seen_by, state, new_frames[0]);
        }
        let mut pending: Vec<&'f DataFrame> = new_frames.to_vec();
        pending.sort_by_key(|f| (f.author, f.seq));
        while !pending.is_empty() {
            let mut progress = false;
            let mut rest = Vec::new();
            for f in pending {
                if self.try_apply_one(ctx, seen_by, state, f) {
                    progress = true;
                } else {
                    rest.push(f);
                }
            }
            if !progress {
                return false;
            }
            pending = rest;
        }
        true
    }

    fn try_apply_one(
        &mut self,
        ctx: &FoldContext<'_>,
        seen_by: &SeenBy,
        state: &mut FoldedState,
        f: &DataFrame,
    ) -> bool {
        let start = self.starts.get(&f.author);
        if f.seq < start.map_or(0, |s| s.next) {
            return true;
        }
        if ctx
            .membership
            .pinned_data
            .get(&f.author)
            .is_some_and(|&(pin_seq, _)| f.seq <= pin_seq)
        {
            return false;
        }
        if f.seq >= self.cuts.get(&f.author).copied().unwrap_or(u64::MAX) {
            return true;
        }
        let (expected_seq, expected_prev) = match self.tips.get(&f.author) {
            Some((next, prev, _)) => (*next, *prev),
            None => match start {
                Some(s) => (s.next, s.prev),
                None => (0, FrameId::ZERO),
            },
        };
        if f.seq != expected_seq || f.prev != expected_prev {
            return false;
        }
        let Some(closure) = self.close_one(f, ctx.membership) else {
            return false;
        };
        self.closures.insert((f.author, f.seq), closure.clone());
        self.tips
            .insert(f.author, (f.seq.saturating_add(1), f.id, closure));
        self.resolved.insert(f.id);
        if let DataBody::Data(p) = &f.body
            && ctx.counts(f)
        {
            let book = Book::new(&self.closures, seen_by);
            state.apply(f.dot(), p, &book, |a, d| ctx.card_ok(a, d), Shard::ALL);
        }
        true
    }

    fn close_one(&self, f: &DataFrame, membership: &ResolvedMembership) -> Option<Closure> {
        let mut closure = match self.tips.get(&f.author) {
            Some((_, _, c)) => c.clone(),
            None => self
                .starts
                .get(&f.author)
                .map(|s| s.closure.clone())
                .unwrap_or_default(),
        };
        for (author, count) in refs(f, membership) {
            let cut = self.cuts.get(&author).copied();
            if cut == Some(0) {
                continue;
            }
            let count = cut.map_or(count, |cut| count.min(cut));
            let seq = count.checked_sub(1)?;
            closure.clock.raise(author, count);
            let start = self.starts.get(&author);
            if let Some(frontier) = start.and_then(|s| s.frontier)
                && seq <= frontier
            {
                closure.note_pre(author, seq);
                if seq == frontier
                    && let Some(s) = start
                {
                    closure.join(&s.closure);
                }
                continue;
            }
            let named = self.closures.get(&(author, seq))?;
            closure.join(named);
        }
        closure.clock.observe(f.author, f.seq);
        Some(closure)
    }
}

/// Compacts `base` (or genesis) plus the frames in `view` into a new pack. Each author's
/// frontier stops before its first frame that does not count or cannot be judged yet; those
/// frames stay in the tail.
pub fn compact<'f>(
    ctx: &FoldContext<'_>,
    base: Option<&Pack>,
    view: impl IntoIterator<Item = &'f DataFrame>,
) -> Result<Pack, CheckpointError> {
    compact_at(ctx, base, view, None)
}

/// True iff `frame` is past `frontier`: a later seq than its author's frontier frame, or by
/// an author the frontier does not name. Such a frame is never folded at that frontier; it
/// only closes clocks.
pub(super) fn above_frontier(
    frontier: &BTreeMap<DeviceId, (u64, FrameId)>,
    frame: &DataFrame,
) -> bool {
    frontier
        .get(&frame.author)
        .is_none_or(|(seq, _)| frame.seq > *seq)
}

/// Compacts only the supplied frontier, retaining resolved tail frames as causal witnesses.
pub(crate) fn compact_at<'f>(
    ctx: &FoldContext<'_>,
    base: Option<&Pack>,
    view: impl IntoIterator<Item = &'f DataFrame>,
    frontier: Option<&BTreeMap<DeviceId, (u64, FrameId)>>,
) -> Result<Pack, CheckpointError> {
    let (mut state, mut meta) = match base {
        Some(pack) => {
            pack.meta.validate(&pack.state)?;
            check_still_valid(ctx, &pack.meta)?;
            (pack.state.clone(), pack.meta.clone())
        }
        None => (FoldedState::default(), PackMeta::default()),
    };
    // Recover causal witnesses clipped by the previous frontier before extending clocks.
    for (&(target, target_seq), thresholds) in &meta.seen_by {
        for (&by, &at) in thresholds {
            if meta.frontier.get(&by).is_some_and(|(f, _)| *f >= at)
                && let Some(clock) = meta.stream_clocks.get_mut(&by)
            {
                clock.observe(target, target_seq);
            }
        }
        for (&(by, seq), clock) in &mut meta.dots {
            if thresholds.get(&by).is_some_and(|&at| seq >= at) {
                clock.observe(target, target_seq);
            }
        }
    }
    let resolved = chains(ctx.membership, view, &starts_of(&meta));
    let mut chains = resolved.clone();
    for chain in chains.values_mut() {
        let keep = chain
            .iter()
            .position(|(f, _)| {
                !ctx.counts(f)
                    || !ctx.decidable(f)
                    || frontier.is_some_and(|limit| above_frontier(limit, f))
            })
            .unwrap_or(chain.len());
        chain.truncate(keep);
    }
    let base_meta = meta.clone();
    let mut closures = BTreeMap::new();
    apply_chains(ctx, &mut state, &mut closures, &base_meta.seen_by, &chains);
    // Book closures for resolved frames left in the tail, so compacted frames' coverage of
    // them is recorded below.
    for (f, closure) in resolved.values().flatten() {
        closures.insert((f.author, f.seq), closure.clone());
    }
    let book = Book::new(&closures, &base_meta.seen_by);
    for (author, chain) in &chains {
        let Some((last, closure)) = chain.last() else {
            continue;
        };
        meta.frontier.insert(*author, (last.seq, last.id));
        meta.stream_clocks.insert(*author, closure.clock.clone());
        meta.epochs.extend(chain.iter().map(|(f, _)| f.epoch));
        let heads = meta.mheads.entry(*author).or_default();
        for (f, _) in chain {
            heads.extend(f.body.mheads().iter().copied());
            if let DataBody::Data(p) = &f.body {
                for op in &p.ops {
                    if let DataOp::DeviceCard { device, .. } = op
                        && *device != f.author
                        && let Some(adder) = ctx.adders.get(device)
                    {
                        meta.card_adders.insert(*device, *adder);
                    }
                }
            }
        }
        if heads.is_empty() {
            meta.mheads.remove(author);
        }
    }
    let standing: BTreeSet<(DeviceId, u64)> = state.dots();
    meta.dots = standing
        .iter()
        .filter_map(|key| {
            let clock = match closures.get(key) {
                Some(closure) => closure.clock.clone(),
                None => base_meta.dots.get(key)?.clone(),
            };
            Some((*key, clock))
        })
        .collect();
    let above =
        |(author, seq): &(DeviceId, u64)| meta.frontier.get(author).is_none_or(|(f, _)| seq > f);
    // Thresholds for every frame a later fold may still ask about: standing writes, resolved
    // tail frames, and earlier packs' tail frames still above the frontier.
    let targets: BTreeSet<(DeviceId, u64)> = standing
        .iter()
        .copied()
        .chain(resolved.values().flatten().map(|(f, _)| (f.author, f.seq)))
        .chain(base_meta.seen_by.keys().copied())
        .filter(|key| standing.contains(key) || above(key))
        .collect();
    meta.seen_by = targets
        .iter()
        .filter_map(|key| {
            let mut thresholds = base_meta.seen_by.get(key).cloned().unwrap_or_default();
            for (author, chain) in &chains {
                if thresholds.contains_key(author) {
                    continue;
                }
                if let Some((f, _)) = chain.iter().find(|(_, c)| book.closure_covers(c, *key)) {
                    thresholds.insert(*author, f.seq);
                }
            }
            (!thresholds.is_empty()).then_some((*key, thresholds))
        })
        .collect();
    // Tail causality lives in seen_by. Clocks may only vouch for compacted counts.
    for clock in meta
        .stream_clocks
        .values_mut()
        .chain(meta.dots.values_mut())
    {
        *clock = VectorClock::from_counts(clock.iter().filter_map(|(author, count)| {
            let (seq, _) = meta.frontier.get(author)?;
            Some((*author, (*count).min(seq.saturating_add(1))))
        }));
    }
    meta.tombstones = state.tombstones();
    let pack = Pack { state, meta };
    pack.meta.validate(&pack.state)?;
    Ok(pack)
}
