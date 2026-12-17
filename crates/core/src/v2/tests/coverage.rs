//! Counterexamples to the "already removed, needs no wrap" shortcut in
//! `rotation_coverage`. A rotation may only skip a removed device's wrap when
//! every resolution of the frames it saw agrees the device is gone; each shape
//! here looks removed to a shallow scan but stays active in the resolver.

use std::collections::BTreeSet;

use crate::id::{DeviceId, DeviceSecret, VaultId};

use super::super::*;
use super::model::{TestPool, assert_matches_ref, pool};

/// A `Rotate` naming exactly `recipients`; the wrap bytes are never opened here.
fn settled(recipients: impl IntoIterator<Item = DeviceId>, tag: u8) -> Rotate {
    Rotate {
        suite: SUITE_X25519_WRAP,
        parents: Vec::new(),
        commit: [tag; 32],
        back: Vec::new(),
        wraps: recipients
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| (id, [tag; WRAP_LEN]))
            .collect(),
    }
}

fn deps(frames: &[&Frame]) -> Vec<FrameId> {
    frames
        .iter()
        .map(|frame| frame.id())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn add(
    author: &DeviceSecret,
    vault: VaultId,
    seq: u64,
    prev: FrameId,
    deps: Vec<FrameId>,
    device: &DeviceKeys,
    admin: DeviceId,
) -> Frame {
    Frame::sign_member(
        author,
        vault,
        seq,
        prev,
        MemberBody {
            deps,
            op: Some(MemberOp::Add {
                device: device.device_id(),
                kem: device.kem_public(),
                consent: sign_join_consent(device, &vault, &admin),
                rewrap: None,
            }),
            rotate: None,
        },
    )
    .unwrap()
}

fn remove(
    author: &DeviceSecret,
    vault: VaultId,
    seq: u64,
    prev: FrameId,
    deps: Vec<FrameId>,
    device: DeviceId,
    rotate: Option<Rotate>,
) -> Frame {
    Frame::sign_member(
        author,
        vault,
        seq,
        prev,
        MemberBody {
            deps,
            op: Some(MemberOp::Remove {
                device,
                last_seen_seq: None,
                pinned_data: None,
                pinned_member: None,
            }),
            rotate,
        },
    )
    .unwrap()
}

fn handoff(
    p: &TestPool,
    from: usize,
    to: usize,
    seq: u64,
    prev: FrameId,
    deps: Vec<FrameId>,
    rotate: Rotate,
) -> Frame {
    let old = p.roots[from].recovery_id();
    let new = p.roots[to].recovery_id();
    Frame::sign_member(
        &p.root_sks[from],
        p.vault,
        seq,
        prev,
        MemberBody {
            deps,
            op: Some(MemberOp::RotateRecovery {
                new,
                new_kem: p.roots[to].kem_public(),
                consent: sign_rotate_recovery_consent(
                    &p.root_sks[to],
                    &p.vault,
                    &old,
                    &p.roots[to].kem_public(),
                ),
                pinned_prev_member: None,
            }),
            rotate: Some(rotate),
        },
    )
    .unwrap()
}

/// A concurrent `Add(C)` the removal never saw leaves C active, so a handoff
/// that wrapped everyone but C is under-inclusive.
#[test]
fn concurrent_add_and_remove_do_not_excuse_a_missing_wrap() {
    let p = pool();
    let (a, b, c, d) = (&p.devices[0], &p.devices[1], &p.devices[2], &p.devices[3]);
    let (r0, r1) = (p.roots[0].recovery_id(), p.roots[1].recovery_id());
    let create =
        build_create_frame(&p.roots[0], p.nonce, &EpochKey::from_bytes([0x41; 32])).unwrap();
    let vault = create.header().vault;

    let add_a = add(
        &p.root_sks[0],
        vault,
        1,
        create.id(),
        vec![create.id()],
        a,
        r0,
    );
    let add_b = add(
        &p.root_sks[0],
        vault,
        2,
        add_a.id(),
        vec![add_a.id()],
        b,
        r0,
    );
    // A deeper frame gives B's removal a later depth than C's Add, so index
    // order can never be what rescues the shortcut.
    let add_d = add(
        &p.root_sks[0],
        vault,
        3,
        add_b.id(),
        vec![add_b.id()],
        d,
        r0,
    );
    let add_c = add(
        a.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_a, &add_b]),
        c,
        a.device_id(),
    );
    let remove_c = remove(
        b.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_b, &add_d]),
        c.device_id(),
        Some(settled(
            [r0, a.device_id(), b.device_id(), d.device_id()],
            1,
        )),
    );

    // R0 hands the kit to R1 without wrapping C, counting on B's removal.
    let x = handoff(
        p,
        0,
        1,
        4,
        add_d.id(),
        deps(&[&create, &add_a, &add_b, &add_d, &add_c, &remove_c]),
        settled([a.device_id(), b.device_id(), d.device_id(), r1], 2),
    );

    let frames = vec![create, add_a, add_b, add_d, add_c, remove_c, x.clone()];
    let resolved = assert_matches_ref(vault, &frames, &[]);
    assert!(
        resolved.is_active_device(&c.device_id()),
        "a removal cannot take out a device whose Add it never saw"
    );
    assert!(!resolved.authorized_frames.contains(&x.id()));
    assert_eq!(resolved.active_recovery, Some(r0));
}

/// `choose_removals` prefers the senior removal, so the junior one that was
/// checked first is dropped and its victim stays active.
#[test]
fn rejected_priority_removal_keeps_the_device_active() {
    let p = pool();
    let (a, b, c) = (&p.devices[0], &p.devices[1], &p.devices[2]);
    let (r0, r1) = (p.roots[0].recovery_id(), p.roots[1].recovery_id());
    let create =
        build_create_frame(&p.roots[0], p.nonce, &EpochKey::from_bytes([0x42; 32])).unwrap();
    let vault = create.header().vault;

    let add_b = add(
        &p.root_sks[0],
        vault,
        1,
        create.id(),
        vec![create.id()],
        b,
        r0,
    );
    let add_a = add(
        &p.root_sks[0],
        vault,
        2,
        add_b.id(),
        vec![add_b.id()],
        a,
        r0,
    );
    let add_c = add(
        &p.root_sks[0],
        vault,
        3,
        add_a.id(),
        vec![add_a.id()],
        c,
        r0,
    );
    // B is the senior device and removes C; A concurrently removes B.
    let remove_c = remove(
        b.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_c]),
        c.device_id(),
        Some(settled([r0, a.device_id(), b.device_id()], 1)),
    );
    let remove_b = remove(
        a.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_a]),
        b.device_id(),
        Some(settled([r0, a.device_id(), c.device_id()], 2)),
    );

    // Every wrap a superset check can need except B's: the resolver keeps B.
    let x = handoff(
        p,
        0,
        1,
        4,
        add_c.id(),
        deps(&[&create, &add_b, &add_a, &add_c, &remove_c, &remove_b]),
        settled([a.device_id(), c.device_id(), r1], 3),
    );

    let frames = vec![create, add_b, add_a, add_c, remove_c, remove_b, x.clone()];
    let resolved = assert_matches_ref(vault, &frames, &[]);
    assert!(
        resolved.is_active_device(&b.device_id()),
        "the junior removal loses to the senior one it did not see"
    );
    assert!(!resolved.is_active_device(&c.device_id()));
    assert!(!resolved.authorized_frames.contains(&x.id()));
    assert_eq!(resolved.active_recovery, Some(r0));
}

/// A retired root's frames are cut, so its removal never takes effect.
#[test]
fn a_retired_root_removal_does_not_excuse_a_missing_wrap() {
    let p = pool();
    let (a, b) = (&p.devices[0], &p.devices[1]);
    let (r0, r1, r2) = (
        p.roots[0].recovery_id(),
        p.roots[1].recovery_id(),
        p.roots[2].recovery_id(),
    );
    let create =
        build_create_frame(&p.roots[0], p.nonce, &EpochKey::from_bytes([0x43; 32])).unwrap();
    let vault = create.header().vault;

    let add_a = add(
        &p.root_sks[0],
        vault,
        1,
        create.id(),
        vec![create.id()],
        a,
        r0,
    );
    let add_b = add(
        &p.root_sks[0],
        vault,
        2,
        add_a.id(),
        vec![add_a.id()],
        b,
        r0,
    );
    let rot = handoff(
        p,
        0,
        1,
        3,
        add_b.id(),
        deps(&[&add_b]),
        settled([a.device_id(), b.device_id(), r1], 4),
    );
    let remove_b = remove(
        &p.root_sks[0],
        vault,
        4,
        rot.id(),
        deps(&[&rot]),
        b.device_id(),
        Some(settled([r0, a.device_id(), r1], 5)),
    );

    let x = handoff(
        p,
        1,
        2,
        0,
        FrameId::ZERO,
        deps(&[&remove_b]),
        settled([r0, a.device_id(), r2], 6),
    );

    let frames = vec![create, add_a, add_b, rot, remove_b, x.clone()];
    let resolved = assert_matches_ref(vault, &frames, &[]);
    assert!(
        resolved.is_active_device(&b.device_id()),
        "a retired root's removal is cut"
    );
    assert!(!resolved.authorized_frames.contains(&x.id()));
    assert_eq!(resolved.active_recovery, Some(r1));
}

/// An outsider's `Add` admits nobody, so a removal signed by that puppet
/// removes nothing.
#[test]
fn an_outsider_add_and_removal_do_not_excuse_a_missing_wrap() {
    let p = pool();
    let (a, b) = (&p.devices[0], &p.devices[1]);
    let outsider = DeviceKeys::from_seed(&[0xe1; 32]);
    let puppet = DeviceKeys::from_seed(&[0xe2; 32]);
    let (r0, r1) = (p.roots[0].recovery_id(), p.roots[1].recovery_id());
    let create =
        build_create_frame(&p.roots[0], p.nonce, &EpochKey::from_bytes([0x44; 32])).unwrap();
    let vault = create.header().vault;

    let add_a = add(
        &p.root_sks[0],
        vault,
        1,
        create.id(),
        vec![create.id()],
        a,
        r0,
    );
    let add_b = add(
        &p.root_sks[0],
        vault,
        2,
        add_a.id(),
        vec![add_a.id()],
        b,
        r0,
    );
    let add_f = add(
        outsider.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_b]),
        &puppet,
        outsider.device_id(),
    );
    let remove_b = remove(
        puppet.sign_key(),
        vault,
        0,
        FrameId::ZERO,
        deps(&[&add_f]),
        b.device_id(),
        Some(settled([r0, a.device_id(), puppet.device_id()], 8)),
    );

    let x = handoff(
        p,
        0,
        1,
        3,
        add_b.id(),
        deps(&[&add_b, &add_f, &remove_b]),
        settled([a.device_id(), puppet.device_id(), r1], 7),
    );

    let frames = vec![create, add_a, add_b, add_f, remove_b, x.clone()];
    let resolved = assert_matches_ref(vault, &frames, &[]);
    assert!(
        resolved.is_active_device(&b.device_id()),
        "an unauthorized removal removes nothing"
    );
    assert!(!resolved.is_active_device(&puppet.device_id()));
    assert!(!resolved.authorized_frames.contains(&x.id()));
    assert_eq!(resolved.active_recovery, Some(r0));
}
