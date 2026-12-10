//! Per-peer push sync in sim time: what one device being away costs the
//! others, how fast a write spreads, and joins that reach a member the
//! inviter never told.

use super::clock::{Clock, LATENCY};
use super::device::MAX;
use super::*;
use deadbolt_core::v2::{DeviceKeys, FrameKind, LogKind, MemberBody, MemberOp, sign_join_consent};
use deadbolt_net::{Blob, HandlerError, PeerId, SyncHandler, application};
use std::time::Duration;
use sync::{STARTUP_DIAL_TIMEOUT, SYNC_TIMEOUT};

const S: Duration = Duration::from_secs(1);

/// Whether `devices` hold the vault with the same heads.
fn agree(world: &World, devices: &[usize]) -> bool {
    let heads: Vec<_> = devices
        .iter()
        .map(|i| {
            world.devices[*i]
                .with(|s| Ok(s.vaults.get(&world.vault).map(|v| v.heads())))
                .ok()
                .flatten()
        })
        .collect();
    heads[0].is_some() && heads.iter().all(|h| *h == heads[0])
}

/// Four devices paired and agreed, then a quiet spell so every schedule
/// sits on its anti-entropy timer.
fn paired(seed: u64) -> (World, Clock) {
    let mut world = World::new().unwrap();
    for i in 1..DEVICES {
        world.pair(i).unwrap();
    }
    let mut clock = Clock::new(&world, seed);
    clock.wrote(0);
    let all: Vec<usize> = (0..DEVICES).collect();
    assert!(
        clock
            .run(&mut world, 30 * S, |w| agree(w, &all))
            .unwrap()
            .is_some()
    );
    clock
        .run(&mut world, clock.now + 150 * S, |_| false)
        .unwrap();
    world.check().unwrap();
    (world, clock)
}

fn write(world: &mut World, clock: &mut Clock, i: usize, value: u64) {
    world.step(&Action::Add(i, value)).unwrap();
    clock.wrote(i);
}

/// How long until `devices` agree, within `bound`.
fn spread(world: &mut World, clock: &mut Clock, devices: &[usize], bound: Duration) -> Duration {
    let start = clock.now;
    let at = clock
        .run(world, start + bound, |w| agree(w, devices))
        .unwrap()
        .unwrap_or_else(|| panic!("{devices:?} did not agree within {bound:?}"));
    world.check().unwrap();
    at - start
}

/// A write goes straight to every peer, and through one peer to a device
/// cut off from the writer, in a session or two of sim time, not at the
/// next round.
#[test]
fn a_write_is_pushed_to_every_peer_at_once() {
    for seed in 0..4 {
        let (mut world, mut clock) = paired(seed);
        write(&mut world, &mut clock, 2, 1);
        let took = spread(&mut world, &mut clock, &[0, 1, 2, 3], 60 * S);
        assert!(
            took <= 2 * LATENCY,
            "seed {seed}: direct push took {took:?}"
        );
        world.step(&Action::Partition(0, 2)).unwrap();
        write(&mut world, &mut clock, 2, 2);
        let took = spread(&mut world, &mut clock, &[0, 1, 2, 3], 60 * S);
        assert!(
            took <= 4 * LATENCY,
            "seed {seed}: relayed push took {took:?}"
        );
        world.converge().unwrap();
    }
}

/// One device away for good costs the others nothing: writes spread among
/// them in well under a second, and a restart opens its membership barrier
/// after the short startup dial, not a whole round's timeout.
#[test]
fn an_offline_peer_does_not_delay_the_others() {
    for seed in 0..4 {
        let (mut world, mut clock) = paired(seed);
        world.step(&Action::Lock(3)).unwrap();
        for value in 0..3 {
            write(&mut world, &mut clock, 1, value);
            let took = spread(&mut world, &mut clock, &[0, 1, 2], 60 * S);
            assert!(took <= S, "seed {seed}: took {took:?} with a peer away");
            // While the away peer's dials time out and back off.
            clock.run(&mut world, clock.now + 7 * S, |_| false).unwrap();
        }
        world.step(&Action::Crash(0)).unwrap();
        clock.restart(&world, 0);
        let start = clock.now;
        let ready = clock
            .run(&mut world, start + 60 * S, |w| {
                w.devices[0].ready.load(Ordering::SeqCst)
            })
            .unwrap()
            .unwrap();
        assert!(
            ready - start <= STARTUP_DIAL_TIMEOUT + S,
            "seed {seed}: barrier took {:?}",
            ready - start
        );
        write(&mut world, &mut clock, 0, 9);
        let took = spread(&mut world, &mut clock, &[0, 1, 2], 60 * S);
        assert!(took <= S, "seed {seed}: took {took:?} after restart");
        world.converge().unwrap();
    }
}

/// A member away while a device joins, and the inviter gone right after:
/// the new device introduces itself with the `Add` that admits it, and the
/// two sync without the inviter or anyone who heard from it.
#[test]
fn a_new_device_reaches_a_member_the_inviter_never_told() {
    for seed in 0..4 {
        let mut world = World::new().unwrap();
        world.pair(1).unwrap();
        world.pair(2).unwrap();
        let mut clock = Clock::new(&world, seed);
        clock.wrote(0);
        assert!(
            clock
                .run(&mut world, 30 * S, |w| agree(w, &[0, 1, 2]))
                .unwrap()
                .is_some()
        );
        world.step(&Action::Lock(1)).unwrap();
        world.step(&Action::Lock(2)).unwrap();
        world.pair(3).unwrap();
        clock.restart(&world, 3);
        clock.wrote(0);
        write(&mut world, &mut clock, 3, 5);
        assert!(
            clock
                .run(&mut world, clock.now + 5 * S, |w| agree(w, &[0, 3]))
                .unwrap()
                .is_some()
        );
        world.step(&Action::Lock(0)).unwrap();
        world.step(&Action::Unlock(2)).unwrap();
        clock.restart(&world, 2);
        let new = world.devices[3].id;
        assert!(
            world.devices[2]
                .gate
                .check_dial(&world.devices[3].net)
                .is_err(),
            "the member hasn't heard of the new device"
        );
        let took = spread(
            &mut world,
            &mut clock,
            &[2, 3],
            SYNC_TIMEOUT + 2 * sync::schedule_max_backoff(),
        );
        world.devices[2]
            .with(|s| {
                let vault = s.vault(&world.vault);
                assert!(vault.is_member(&new));
                assert_eq!(vault.sealed_count(), 0);
                Ok(())
            })
            .unwrap();
        assert!(world.devices[2].ready.load(Ordering::SeqCst));
        assert!(
            !world.devices[0].open(),
            "without the inviter: seed {seed}, {took:?}"
        );
        world.converge().unwrap();
    }
}

type Outcome = deadbolt_net::Result<deadbolt_net::SyncOutcome>;

/// A key no member vouched for, presenting frames to a member.
struct Stranger(Vec<Blob>);

impl SyncHandler for Stranger {
    type ReceiveState = ();

    async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
        Ok(b"{\"v\":1,\"name\":\"x\",\"addr\":null,\"vaults\":{}}".to_vec())
    }
    async fn missing_for(
        &self,
        _: PeerId,
        _: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        Ok(Box::new(self.0.clone().into_iter().map(Ok)))
    }
    async fn receive(
        &self,
        _: PeerId,
        _: Vec<Blob>,
        _: &mut (),
        _: bool,
    ) -> Result<(), HandlerError> {
        Ok(())
    }
}

impl World {
    /// `frames` from a stranger with `keys` to device `to`: both results
    /// and what `to` sent back.
    fn introduce(
        &mut self,
        keys: &DeviceKeys,
        to: usize,
        frames: Vec<Blob>,
    ) -> (Option<(Outcome, Outcome)>, Vec<u8>) {
        let net = *keys.net_public().as_bytes();
        assert!(self.devices[to].gate.check_dial(&net).is_err());
        assert!(self.devices[to].gate.admits_inbound(&net));
        let (left, right, aw, bw) = network::link();
        let (mut ar, mut at) = tokio::io::split(left);
        let (mut br, mut bt) = tokio::io::split(right);
        let stranger = Stranger(frames);
        let handler = self.devices[to].handler();
        let (result, [_, back]) = drive(
            run_sync_session(&stranger, self.devices[to].net, &mut at, &mut ar, MAX, true),
            run_sync_session(&handler, net, &mut bt, &mut br, MAX, false),
            aw,
            bw,
            7,
            None,
            |_| false,
        );
        (result, back)
    }

    fn frames_of(&self, i: usize) -> BTreeSet<FrameId> {
        self.devices[i]
            .with(|s| Ok(s.vault(&self.vault).frames().map(|f| f.id()).collect()))
            .unwrap()
    }

    fn member_frames(&self, i: usize) -> Vec<Frame> {
        self.devices[i]
            .with(|s| {
                Ok(s.vault(&self.vault)
                    .missing(&Heads::default(), LogKind::Member)
                    .into_iter()
                    .cloned()
                    .collect())
            })
            .unwrap()
    }
}

/// A key with no `Add` naming it is refused whatever it presents: its own
/// forged `Add`, a real `Add` of some other device, or a flood. Nothing it
/// sent is kept (not even the real frame), it is sent no vault, and the
/// member reads no more than its introduction budget allows.
#[test]
fn a_stranger_with_a_forged_or_borrowed_add_is_refused() {
    let mut world = World::new().unwrap();
    world.pair(1).unwrap();
    world.step(&Action::Lock(1)).unwrap();
    // Device 1 never hears of device 2's admission.
    world.pair(2).unwrap();
    world.step(&Action::Unlock(1)).unwrap();
    world.devices[1].ready.store(true, Ordering::SeqCst);
    let stranger = DeviceKeys::from_seed(&[99; 32]);
    let genesis = world.member_frames(0)[0].clone();
    let forged = Frame::sign_member(
        stranger.sign_key(),
        world.vault,
        0,
        FrameId::ZERO,
        MemberBody {
            deps: vec![genesis.id()],
            op: Some(MemberOp::Add {
                device: stranger.device_id(),
                kem: stranger.kem_public(),
                consent: sign_join_consent(&stranger, &world.vault, &stranger.device_id()),
                rewrap: None,
            }),
            rotate: None,
        },
    )
    .unwrap();
    // Device 2's real admission, which device 1 lacks, but whose key the
    // stranger doesn't hold.
    let borrowed: Vec<Frame> = world
        .member_frames(0)
        .into_iter()
        .filter(|f| {
            f.header().kind == FrameKind::Member
                && f.member_body()
                    .and_then(|b| b.op.as_ref())
                    .is_some_and(|op| matches!(op, MemberOp::Add { device, .. } if *device == world.devices[2].id))
        })
        .collect();
    assert_eq!(borrowed.len(), 1);
    let blob = |f: &Frame| Blob::new(f.encode());
    let flood = vec![blob(&forged); application::MAX_INTRODUCTION_FRAMES + 50];
    let before = world.frames_of(1);
    for frames in [
        vec![blob(&genesis), blob(&forged)],
        borrowed.iter().map(blob).collect(),
        flood,
    ] {
        let (result, back) = world.introduce(&stranger, 1, frames);
        let (ours, theirs) = result.expect("the session ends");
        assert!(ours.is_err() && theirs.is_err(), "{ours:?} {theirs:?}");
        assert_eq!(world.frames_of(1), before, "nothing it sent was kept");
        assert!(
            memchr::memmem::find(&back, world.vault.to_string().as_bytes()).is_none()
                && memchr::memmem::find(&back, world.vault.as_bytes()).is_none(),
            "a stranger learns no vault"
        );
        assert!(
            back.len() < 1024,
            "and is sent only the request: {}",
            back.len()
        );
        assert!(
            world.devices[1]
                .gate
                .check_dial(stranger.net_public().as_bytes())
                .is_err()
        );
    }
    world.check().unwrap();
    // The real device 2 is admitted the same way.
    let (result, _) = world.introduce(
        &DeviceKeys::from_seed(&[3; 32]),
        1,
        borrowed.iter().map(blob).collect(),
    );
    let (ours, theirs) = result.unwrap();
    assert!(ours.is_ok() && theirs.is_ok(), "{ours:?} {theirs:?}");
    assert!(
        world.devices[1]
            .gate
            .check_dial(&world.devices[2].net)
            .is_ok()
    );
    world.converge().unwrap();
}

/// The inviter holds two concurrent epochs (two members rotated while cut
/// off from each other): the welcome carries the rewrap for the one the
/// `Add` didn't wrap, so the new device reads everything at once.
#[test]
fn a_welcome_carries_every_concurrent_epoch() {
    let mut world = World::new().unwrap();
    world.pair(1).unwrap();
    world.pair(2).unwrap();
    world.sync(0, 1, 1, None, None).unwrap();
    world.sync(1, 2, 2, None, None).unwrap();
    world.step(&Action::Partition(0, 1)).unwrap();
    world.step(&Action::RemoveBy(0, 2)).unwrap();
    world.step(&Action::RemoveBy(1, 2)).unwrap();
    world.step(&Action::Add(1, 41)).unwrap();
    world.step(&Action::Add(0, 42)).unwrap();
    world.step(&Action::Heal).unwrap();
    world.sync(0, 1, 3, None, None).unwrap();
    // Device 3 talks to the inviter only.
    world.step(&Action::Partition(1, 3)).unwrap();
    world.pair(3).unwrap();
    world.devices[3]
        .with(|s| {
            let vault = s.vault(&world.vault);
            assert_eq!(vault.sealed_count(), 0, "the welcome left a frame sealed");
            assert_eq!(vault.items().len(), 2);
            Ok(())
        })
        .unwrap();
    world.converge().unwrap();
}

/// The exploration's action streams with no explicit syncs or startup
/// rounds: between actions every device runs its own schedule for a
/// stretch of sim time, through partitions, crashes, pairings, removals and
/// cut connections, and the members must converge on their own once healed.
#[test]
fn exploration_in_sim_time() {
    let count = crate::config::env("DEADBOLT_SIM_SEEDS")
        .map(|s| s.parse::<u64>().unwrap())
        .unwrap_or(2);
    let first = crate::config::env("DEADBOLT_SIM_SEED")
        .map(|s| s.parse::<u64>().unwrap())
        .unwrap_or(0);
    for seed in first..first + count {
        if let Err(error) = scheduled(seed) {
            panic!(
                "seed {seed}: {error:#}\nactions={}\nreplay with DEADBOLT_SIM_SEED={seed} DEADBOLT_SIM_SEEDS=1",
                serde_json::to_string(&super::tests::actions(seed)).unwrap()
            );
        }
    }
}

fn scheduled(seed: u64) -> Result<()> {
    let mut world = World::new()?;
    let mut clock = Clock::new(&world, seed);
    let mut rng = Rng(seed ^ 0x5eed);
    for (n, action) in super::tests::actions(seed).iter().enumerate() {
        match *action {
            // The schedules sync; a cut is the one thing they can't do.
            Action::Sync(a, b, value, Some(cut)) => {
                world.sync(a, b, value, Some(cut), None)?;
            }
            Action::Sync(..) | Action::Startup(_) => {}
            ref action => world
                .step(action)
                .with_context(|| format!("step {n} {action:?}"))?,
        }
        match *action {
            Action::Pair(i) => {
                clock.restart(&world, i);
                clock.wrote(0);
            }
            Action::Unlock(i) | Action::Crash(i) => clock.restart(&world, i),
            Action::Add(i, _)
            | Action::Edit(i, _)
            | Action::Attach(i, _)
            | Action::Favorite(i, _)
            | Action::Tag(i, _)
            | Action::Untag(i)
            | Action::Delete(i)
            | Action::Restore(i) => clock.wrote(i),
            Action::Remove(_) | Action::RevokeDuringSync(..) => clock.wrote(0),
            Action::RemoveBy(by, _) => clock.wrote(by),
            _ => {}
        }
        let stretch = Duration::from_millis(rng.next() % 20_000);
        clock.run(&mut world, clock.now + stretch, |_| false)?;
        world
            .check()
            .with_context(|| format!("after step {n} {action:?}"))?;
    }
    world.blocked.clear();
    for i in 0..DEVICES {
        if !world.devices[i].open() {
            world.devices[i].reopen()?;
            clock.restart(&world, i);
        }
    }
    let bound = clock.now + Duration::from_secs(600);
    let agreed = clock.run(&mut world, bound, |w| w.converged().unwrap_or(false))?;
    world.check()?;
    anyhow::ensure!(agreed.is_some(), "members did not converge in sim time");
    Ok(())
}
