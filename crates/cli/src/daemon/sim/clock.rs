//! Sim time for the production sync scheduler: every device runs its own
//! [`Schedule`], sessions take simulated time (a dial to a device that's
//! away takes its whole timeout), and each exchange runs through the real
//! handlers when it ends. Deterministic: no tokio clock, no sleeps.

use super::{DEVICES, World, sync};
use anyhow::Result;
use deadbolt_core::{DeviceId, Heads, VaultId};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sync::{Attempt, STARTUP_DIAL_TIMEOUT, STARTUP_TIMEOUT, SYNC_TIMEOUT, Schedule};

/// One session between two reachable devices: dial and exchange.
pub(super) const LATENCY: Duration = Duration::from_millis(50);

#[derive(Clone, Copy)]
struct Session {
    ends: Duration,
    from: usize,
    to: usize,
    reachable: bool,
}

pub(super) struct Clock {
    pub(super) now: Duration,
    schedules: Vec<Schedule>,
    /// When each device's membership barrier closed.
    started: Vec<Duration>,
    running: Vec<Session>,
    seed: u64,
}

fn heads(world: &World, i: usize) -> BTreeMap<VaultId, Heads> {
    world.devices[i]
        .with(|s| Ok(s.vaults.iter().map(|(id, v)| (*id, v.heads())).collect()))
        .unwrap_or_default()
}

impl Clock {
    pub(super) fn new(world: &World, seed: u64) -> Self {
        Self {
            now: Duration::ZERO,
            schedules: (0..DEVICES)
                .map(|i| {
                    Schedule::new(
                        seed + i as u64,
                        world.devices[i].ready.load(Ordering::SeqCst),
                    )
                })
                .collect(),
            started: vec![Duration::ZERO; DEVICES],
            running: Vec::new(),
            seed,
        }
    }

    /// Device `i` (re)opened: a fresh schedule, barrier closed unless it is
    /// already ready.
    pub(super) fn restart(&mut self, world: &World, i: usize) {
        self.running.retain(|s| s.from != i);
        let ready = world.devices[i].ready.load(Ordering::SeqCst);
        self.schedules[i] =
            Schedule::new(self.seed + i as u64 + self.now.as_millis() as u64, ready);
        self.started[i] = self.now;
    }

    /// Device `i` committed a local write.
    pub(super) fn wrote(&mut self, i: usize) {
        self.schedules[i].changed(None, self.now);
    }

    fn index(world: &World, id: &DeviceId) -> usize {
        world.devices.iter().position(|d| d.id == *id).unwrap()
    }

    fn reachable(world: &World, a: usize, b: usize) -> bool {
        a != b
            && !world.blocked.contains(&(a.min(b), a.max(b)))
            && world.devices[a].open()
            && world.devices[b].open()
    }

    /// Runs until `done` holds (returning when) or `until` passes.
    pub(super) fn run(
        &mut self,
        world: &mut World,
        until: Duration,
        mut done: impl FnMut(&World) -> bool,
    ) -> Result<Option<Duration>> {
        let mut seed = self.seed.wrapping_mul(1000) + self.now.as_millis() as u64;
        loop {
            for i in 0..DEVICES {
                if !world.devices[i].open() {
                    continue;
                }
                let peers = world.devices[i].with(|s| Ok(s.peer_set()))?;
                let schedule = &mut self.schedules[i];
                schedule.set_peers(peers, self.now);
                if schedule.starting() && self.now >= self.started[i] + STARTUP_TIMEOUT {
                    schedule.open(self.now);
                    world.devices[i].ready.store(true, Ordering::SeqCst);
                }
                if schedule.settle(self.now) {
                    world.devices[i].ready.store(true, Ordering::SeqCst);
                }
                let dial = if schedule.starting() {
                    STARTUP_DIAL_TIMEOUT
                } else {
                    SYNC_TIMEOUT
                };
                for id in schedule.take_due(self.now) {
                    let to = Self::index(world, &id);
                    let reachable = Self::reachable(world, i, to);
                    self.running.push(Session {
                        ends: self.now + if reachable { LATENCY } else { dial },
                        from: i,
                        to,
                        reachable,
                    });
                }
            }
            if done(world) {
                return Ok(Some(self.now));
            }
            let open = |i: usize| world.devices[i].open();
            let next = self
                .running
                .iter()
                .map(|s| s.ends)
                .chain(
                    (0..DEVICES)
                        .filter(|i| open(*i))
                        .filter_map(|i| self.schedules[i].next_due()),
                )
                .chain(
                    (0..DEVICES)
                        .filter(|i| open(*i) && self.schedules[*i].starting())
                        .map(|i| self.started[i] + STARTUP_TIMEOUT),
                )
                .min();
            let Some(next) = next.filter(|next| *next <= until) else {
                self.now = until;
                return Ok(None);
            };
            self.now = next.max(self.now);
            let mut ending: Vec<Session> = Vec::new();
            self.running.retain_mut(|s| {
                if s.ends <= next {
                    ending.push(*s);
                    false
                } else {
                    true
                }
            });
            for session in ending {
                let (a, b) = (session.from, session.to);
                if !world.devices[a].open() {
                    continue;
                }
                let attempt = if session.reachable && Self::reachable(world, a, b) {
                    let (before_a, before_b) = (heads(world, a), heads(world, b));
                    seed += 1;
                    // A gate refusal is an answer: the contact completed.
                    let attempt = match world.sync(a, b, seed, None, None)? {
                        Attempt::Unreachable => Attempt::Complete,
                        attempt => attempt,
                    };
                    let (id_a, id_b) = (world.devices[a].id, world.devices[b].id);
                    if heads(world, b) != before_b {
                        self.schedules[b].changed(Some(&id_a), self.now);
                    }
                    if heads(world, a) != before_a {
                        self.schedules[a].changed(Some(&id_b), self.now);
                    }
                    self.schedules[b].reachable(&id_a, self.now);
                    attempt
                } else {
                    Attempt::Unreachable
                };
                let id = world.devices[b].id;
                self.schedules[a].finished(&id, attempt, self.now);
            }
        }
    }
}
