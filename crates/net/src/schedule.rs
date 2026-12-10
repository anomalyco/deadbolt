//! When to sync with each peer: sans-IO, so a host drives it with tokio's
//! clock (the CLI daemon, the mobile core) or its own (the deterministic
//! simulator).
//!
//! Every peer has its own session schedule. A peer is dialed as soon as this
//! device has frames it may lack (a local write, or frames received from
//! another peer), when it shows up (it opened a connection to us, or the
//! network changed), and otherwise every [`ANTI_ENTROPY`] as a backstop. A
//! peer that can't be reached backs off on its own, with jitter, without
//! holding up anyone else.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use deadbolt_core::DeviceId;

/// How one peer's session ended, from the scheduler's point of view: the
/// daemon and the mobile core classify dials, exchanges and refusals alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The peer answered (a completed exchange, or a refusal that is itself
    /// an answer). Its next session waits for anti-entropy unless it may lack
    /// something.
    Complete,
    /// The peer could not be reached: it backs off on its own.
    Unreachable,
    /// The exchange broke or the peer was busy: retried quickly.
    Interrupted,
}

/// The heads exchange every peer gets even when nothing seems to have
/// changed: it catches anything a push missed.
pub const ANTI_ENTROPY: Duration = Duration::from_secs(60);
/// The first retry of a peer that couldn't be reached; each further miss
/// doubles it, up to [`MAX_BACKOFF`].
pub const BACKOFF: Duration = Duration::from_secs(2);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// The first retry of a peer that answered but whose exchange broke (or was
/// busy); doubling up to [`MAX_RETRY`].
pub const RETRY: Duration = Duration::from_secs(1);
pub const MAX_RETRY: Duration = Duration::from_secs(8);

#[derive(Debug, Default)]
struct Peer {
    /// When to start its next session; `None` while one runs.
    due: Option<Duration>,
    running: bool,
    /// Something changed that it may lack since its last session started.
    dirty: bool,
    /// Misses in a row, and whether the last one was a dial or an exchange.
    failures: u32,
    /// Attempted (completed or found unreachable) since this device's
    /// membership barrier closed.
    settled: bool,
}

/// What the daemon (or simulator) collected for the scheduler since it last
/// looked: coalesced, so a burst of commits costs one wake.
#[derive(Debug, Default)]
pub struct Signals {
    /// A local commit: every peer may lack it.
    pub changed: bool,
    /// Frames received from each of these: every other peer may lack them.
    pub forwarded: BTreeSet<DeviceId>,
    /// These peers are there right now (they opened a session to us).
    pub reachable: BTreeSet<DeviceId>,
    /// The network may have changed (a wake from sleep): forget backoffs.
    pub network: bool,
}

#[derive(Debug)]
pub struct Schedule {
    peers: BTreeMap<DeviceId, Peer>,
    rng: u64,
    /// Until the membership barrier opens.
    startup: bool,
}

impl Schedule {
    /// `ready` is whether the membership barrier is already open (a device
    /// with no peers). `seed` drives the jitter.
    pub fn new(seed: u64, ready: bool) -> Self {
        Self {
            peers: BTreeMap::new(),
            rng: seed,
            startup: !ready,
        }
    }

    fn jitter(&mut self, base: Duration) -> Duration {
        // splitmix64: enough to keep devices from dialing in lockstep.
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        // 75% to 125% of `base`.
        base.mul_f64(0.75 + (z >> 11) as f64 / (1u64 << 53) as f64 / 2.0)
    }

    /// Makes `peers` the set to sync with: new ones are due now (and must be
    /// attempted before the barrier opens), departed ones are forgotten.
    pub fn set_peers(&mut self, peers: impl IntoIterator<Item = DeviceId>, now: Duration) {
        let peers: BTreeSet<DeviceId> = peers.into_iter().collect();
        self.peers.retain(|id, _| peers.contains(id));
        for id in peers {
            self.peers.entry(id).or_insert_with(|| Peer {
                due: Some(now),
                dirty: true,
                ..Peer::default()
            });
        }
    }

    pub fn apply(&mut self, signals: Signals, now: Duration) {
        if signals.network {
            for peer in self.peers.values_mut() {
                peer.failures = 0;
                if !peer.running {
                    peer.due = Some(now);
                }
            }
        }
        if signals.changed {
            self.changed(None, now);
        }
        for from in &signals.forwarded {
            self.changed(Some(from), now);
        }
        for id in &signals.reachable {
            self.reachable(id, now);
        }
    }

    /// Marks every peer but `except` as lacking something. A peer that is
    /// being reached is due now; one in backoff keeps its retry time, so an
    /// offline peer isn't dialed on every write.
    pub fn changed(&mut self, except: Option<&DeviceId>, now: Duration) {
        for (id, peer) in &mut self.peers {
            if Some(id) == except {
                continue;
            }
            peer.dirty = true;
            if !peer.running && peer.failures == 0 {
                peer.due = Some(now);
            }
        }
    }

    /// The peer is there: whatever it may lack goes now, and its backoff ends.
    pub fn reachable(&mut self, id: &DeviceId, now: Duration) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        if peer.failures > 0 {
            peer.failures = 0;
            if !peer.running {
                peer.due = Some(now);
            }
        }
    }

    /// The peers whose session should start now, marked running.
    pub fn take_due(&mut self, now: Duration) -> Vec<DeviceId> {
        let mut due = Vec::new();
        for (id, peer) in &mut self.peers {
            if !peer.running && peer.due.is_some_and(|at| at <= now) {
                peer.running = true;
                peer.dirty = false;
                peer.due = None;
                due.push(*id);
            }
        }
        due
    }

    /// Records how a peer's session ended and when its next one is due.
    pub fn finished(&mut self, id: &DeviceId, attempt: Attempt, now: Duration) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        peer.running = false;
        let (delay, settled) = match attempt {
            Attempt::Complete => {
                peer.failures = 0;
                let dirty = peer.dirty;
                (if dirty { Duration::ZERO } else { ANTI_ENTROPY }, true)
            }
            Attempt::Unreachable => {
                peer.failures += 1;
                (backoff(BACKOFF, MAX_BACKOFF, peer.failures), true)
            }
            Attempt::Interrupted => {
                peer.failures += 1;
                (backoff(RETRY, MAX_RETRY, peer.failures), false)
            }
        };
        peer.settled |= settled;
        let delay = if delay.is_zero() {
            delay
        } else {
            self.jitter(delay)
        };
        if let Some(peer) = self.peers.get_mut(id) {
            peer.due = Some(now + delay);
        }
    }

    /// When the next session is due, if any is scheduled.
    pub fn next_due(&self) -> Option<Duration> {
        self.peers
            .values()
            .filter(|p| !p.running)
            .filter_map(|p| p.due)
            .min()
    }

    /// Whether the membership barrier is still closed.
    pub fn starting(&self) -> bool {
        self.startup
    }

    /// Opens the barrier once every current peer completed an exchange or
    /// was found unreachable, each on its own schedule. Returns true the one
    /// time it opens, when every peer is due again to get the data it was
    /// held back.
    pub fn settle(&mut self, now: Duration) -> bool {
        if !self.startup || !self.peers.values().all(|p| p.settled) {
            return false;
        }
        self.open(now);
        true
    }

    /// Opens the barrier whatever is still unsettled (the startup deadline).
    pub fn open(&mut self, now: Duration) {
        self.startup = false;
        self.changed(None, now);
    }
}

fn backoff(base: Duration, max: Duration, failures: u32) -> Duration {
    base.saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 32])
    }

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn an_unreachable_peer_backs_off_alone_and_comes_back_on_contact() {
        let mut s = Schedule::new(1, true);
        s.set_peers([id(1), id(2)], Duration::ZERO);
        assert_eq!(s.take_due(Duration::ZERO), [id(1), id(2)]);
        s.finished(&id(1), Attempt::Complete, S);
        s.finished(&id(2), Attempt::Unreachable, S);
        // A write goes to the reachable peer now, not to the one backing off.
        s.changed(None, 2 * S);
        assert_eq!(s.take_due(2 * S), [id(1)]);
        let mut misses = 1;
        let mut now = 2 * S;
        while misses < 10 {
            now = s.next_due().unwrap().max(now);
            if s.take_due(now).contains(&id(2)) {
                s.finished(&id(2), Attempt::Unreachable, now);
                misses += 1;
            } else {
                s.finished(&id(1), Attempt::Complete, now);
            }
        }
        let retry = s.peers[&id(2)].due.unwrap() - now;
        assert!(retry <= MAX_BACKOFF.mul_f64(1.25), "{retry:?}");
        assert!(retry >= MAX_BACKOFF.mul_f64(0.75), "{retry:?}");
        // It opens a connection to us: the next session is due now.
        s.reachable(&id(2), now);
        assert!(s.take_due(now).contains(&id(2)));
    }

    #[test]
    fn a_change_during_a_session_runs_another_right_after() {
        let mut s = Schedule::new(1, true);
        s.set_peers([id(1)], Duration::ZERO);
        s.take_due(Duration::ZERO);
        s.changed(None, S);
        assert!(s.take_due(S).is_empty(), "one session at a time");
        s.finished(&id(1), Attempt::Complete, 2 * S);
        assert_eq!(s.take_due(2 * S), [id(1)]);
        s.finished(&id(1), Attempt::Complete, 3 * S);
        let next = s.next_due().unwrap() - 3 * S;
        assert!(next >= ANTI_ENTROPY.mul_f64(0.75), "{next:?}");
        // Frames from a peer aren't pushed back to it.
        s.changed(Some(&id(1)), 4 * S);
        assert!(s.take_due(4 * S).is_empty());
    }

    #[test]
    fn the_barrier_opens_per_peer_once_each_settled() {
        let mut s = Schedule::new(1, false);
        s.set_peers([id(1), id(2)], Duration::ZERO);
        s.take_due(Duration::ZERO);
        s.finished(&id(1), Attempt::Complete, S);
        assert!(!s.settle(S));
        s.finished(&id(2), Attempt::Interrupted, S);
        assert!(!s.settle(S), "a broken exchange must be retried");
        let retry = s.next_due().unwrap();
        assert!(retry <= S + RETRY.mul_f64(1.25));
        s.take_due(retry);
        s.finished(&id(2), Attempt::Unreachable, retry);
        // A member learned meanwhile must be attempted too.
        s.set_peers([id(1), id(2), id(3)], retry);
        assert!(!s.settle(retry));
        assert_eq!(s.take_due(retry), [id(3)]);
        s.finished(&id(3), Attempt::Complete, retry);
        assert!(s.settle(retry));
        assert!(!s.starting());
        // Every peer, the reachable ones at once, now gets the data held back.
        assert_eq!(s.take_due(retry), [id(1), id(3)]);
        assert!(!s.settle(retry), "opens once");
    }

    #[test]
    fn a_network_change_forgets_backoff() {
        let mut s = Schedule::new(1, true);
        s.set_peers([id(1)], Duration::ZERO);
        s.take_due(Duration::ZERO);
        s.finished(&id(1), Attempt::Unreachable, S);
        assert!(s.take_due(S).is_empty());
        s.apply(
            Signals {
                network: true,
                ..Signals::default()
            },
            S,
        );
        assert_eq!(s.take_due(S), [id(1)]);
    }
}
