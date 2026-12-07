//! What a vault takes from peers: only frames signed by keys its
//! membership names, and from a removed device a bounded number of frames
//! that don't count.

use super::{Peer, first, login, pair};
use crate::v2::{
    DeviceKeys, Frame, FrameId, FraudProof, LogKind, MemberBody, MemberOp, sign_join_consent,
};
use crate::vault::MAX_REMOVED_UNAUTHORIZED;
use crate::vault::testing::author;
use crate::{Author, Error, Vault, VaultId};

fn offer(to: &mut Peer, frames: Vec<Frame>) -> usize {
    let kem = to.a.keys().kem_key();
    to.v.transact(|w| w.apply(kem, frames), |_, _| Ok::<_, Error>(()))
        .unwrap()
}

/// An `Add` of a fresh device, signed by `signer` whatever it is.
fn forged_add(
    vault: VaultId,
    signer: &Author,
    seq: u64,
    prev: FrameId,
    deps: Vec<FrameId>,
    joiner: u32,
) -> Frame {
    let mut seed = [0x5a; 32];
    seed[..4].copy_from_slice(&joiner.to_be_bytes());
    let joiner = DeviceKeys::from_seed(&seed);
    let body = MemberBody {
        deps,
        op: Some(MemberOp::Add {
            device: joiner.device_id(),
            kem: joiner.kem_public(),
            consent: sign_join_consent(&joiner, &vault, &signer.id()),
            rewrap: None,
        }),
        rotate: None,
    };
    Frame::sign_member(signer.keys().sign_key(), vault, seq, prev, body).unwrap()
}

fn genesis(p: &Peer) -> FrameId {
    p.v.frames()
        .find(|f| f.header().kind.log_kind() == LogKind::Member && f.header().seq == 0)
        .unwrap()
        .id()
}

fn remove(by: &mut Peer, device: crate::DeviceId) -> FrameId {
    let (a, v) = (&by.a, &mut by.v);
    v.transact(|w| w.remove(a, device), |_, _| Ok::<_, Error>(()))
        .unwrap()
}

#[test]
fn a_key_no_membership_names_cannot_store_frames() {
    let mut a = first();
    let stranger = author(9);
    let forged = forged_add(a.v.id(), &stranger, 0, FrameId::ZERO, vec![genesis(&a)], 1);
    assert_eq!(offer(&mut a, vec![forged.clone()]), 0);
    assert!(a.v.frame(&forged.id()).is_none());
}

#[test]
fn a_removed_device_stores_a_bounded_number_of_data_frames_past_its_removal() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    // b writes what a never saw, then a removes it.
    for i in 0..(MAX_REMOVED_UNAUTHORIZED + 20) {
        b.v.create_item(&b.a, "login", Some(format!("late {i}")), login("u", "p"))
            .unwrap();
    }
    remove(&mut a, b.a.id());
    let late: Vec<Frame> =
        b.v.missing(&a.v.heads(), LogKind::Data)
            .into_iter()
            .filter(|f| f.header().author == b.a.id())
            .cloned()
            .collect();
    assert!(late.len() > MAX_REMOVED_UNAUTHORIZED);
    offer(&mut a, late.clone());
    let held = late.iter().filter(|f| a.v.frame(&f.id()).is_some()).count();
    assert_eq!(held, MAX_REMOVED_UNAUTHORIZED);
    // None of it counts.
    assert!(a.v.items().is_empty());
}

#[test]
fn a_removed_device_stores_a_bounded_number_of_membership_frames() {
    let mut a = first();
    let b = pair(&mut a, 2);
    let removal = remove(&mut a, b.a.id());
    // The stolen device signs a long chain of adds after its removal.
    let (mut prev, mut spam) = (FrameId::ZERO, Vec::new());
    for seq in 0..(MAX_REMOVED_UNAUTHORIZED as u64 + 50) {
        let mut deps = vec![removal];
        if !prev.is_zero() {
            deps.push(prev);
            deps.sort();
        }
        let frame = forged_add(a.v.id(), &b.a, seq, prev, deps, seq as u32);
        prev = frame.id();
        spam.push(frame);
    }
    offer(&mut a, spam);
    let held =
        a.v.frames()
            .filter(|f| f.header().author == b.a.id())
            .count();
    assert!(held <= MAX_REMOVED_UNAUTHORIZED, "{held}");
    // Nor does anyone its adds name become a signer.
    assert!(a.v.members().all(|d| d == a.a.id()));
}

/// One batch carrying `Add(C)` by B (whose data stream a fraud proof cuts),
/// C's first data frame and C's own `Add(D)` is taken whole: each pass of
/// membership vouches for the next pass's signers.
#[test]
fn one_batch_admits_the_signers_its_own_adds_name() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let mut fork = Vault::open(b.a.keys(), b.v.frames().cloned()).unwrap();
    let (_, x) =
        b.v.create_item(&b.a, "login", Some("x".into()), login("u", "p"))
            .unwrap();
    let (_, y) = fork
        .create_item(&b.a, "login", Some("y".into()), login("u", "q"))
        .unwrap();
    let proof = FraudProof::from_frames(b.v.frame(&x).unwrap(), fork.frame(&y).unwrap()).unwrap();
    a.v.add_proofs([proof]);
    assert!(a.v.membership().data_fork_seq.contains_key(&b.a.id()));

    let mut c = pair(&mut b, 3);
    c.v.create_item(&c.a, "login", Some("c".into()), login("c", "p"))
        .unwrap();
    let d = author(4);
    let consent = d.join_consent(&c.v.id(), &c.a.id());
    let (ca, did, kem) = (&c.a, d.id(), d.keys().kem_public());
    c.v.transact(|w| w.add(ca, did, kem, consent), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let heads = a.v.heads();
    let batch: Vec<Frame> = [LogKind::Member, LogKind::Data]
        .into_iter()
        .flat_map(|log| c.v.missing(&heads, log))
        .filter(|f| f.header().author == c.a.id() || f.header().kind.log_kind() == LogKind::Member)
        .cloned()
        .collect();
    assert!(
        batch
            .iter()
            .any(|f| f.header().author == c.a.id() && f.header().kind.log_kind() == LogKind::Data)
    );
    offer(&mut a, batch.clone());
    for f in &batch {
        assert!(
            a.v.frame(&f.id()).is_some(),
            "{:?} by {}",
            f.header().kind,
            f.header().author
        );
    }
    assert!(a.v.is_member(&c.a.id()) && a.v.is_member(&did));
}

fn fork_data(peer: &mut Peer) -> FraudProof {
    let mut twin = Vault::open(peer.a.keys(), peer.v.frames().cloned()).unwrap();
    let (_, x) = peer
        .v
        .create_item(&peer.a, "login", Some("x".into()), login("u", "p"))
        .unwrap();
    let (_, y) = twin
        .create_item(&peer.a, "login", Some("y".into()), login("u", "q"))
        .unwrap();
    FraudProof::from_frames(peer.v.frame(&x).unwrap(), twin.frame(&y).unwrap()).unwrap()
}

#[test]
fn a_data_forked_device_can_be_removed_and_loses_member_authority() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let aid = a.a.id();
    let proof = fork_data(&mut b);
    a.v.add_proofs([proof]);

    assert!(!a.v.is_member(&bid));
    assert!(a.v.was_removed(&bid));
    assert!(a.v.membership().data_fork_ejected.contains(&bid));
    assert!(a.v.can_remove(&bid));

    // Ordinary member removal cuts the data-forked device's Member authority.
    let _removal_id = remove(&mut a, bid);
    assert!(!a.v.can_remove(&bid));
    assert!(!a.v.membership().data_fork_ejected.contains(&bid));
    let (aa, av) = (&a.a, &mut a.v);
    assert_eq!(
        av.transact(|w| w.remove(aa, bid), |_, _| Ok::<_, Error>(())),
        Err(Error::RemoveNonMember)
    );

    // Subsequent wire-valid Add and atomic Remove+Rotate frames by B are not authorized.
    let attacker = author(41);
    let attacker_id = attacker.id();
    let consent = attacker.join_consent(&b.v.id(), &bid);
    let (ba, bv) = (&b.a, &mut b.v);
    let add_id = bv
        .transact(
            |w| w.add(ba, attacker_id, attacker.keys().kem_public(), consent),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let rem_id = bv
        .transact(|w| w.remove(ba, aid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let add_frame = bv.frame(&add_id).unwrap().clone();
    let rem_frame = bv.frame(&rem_id).unwrap().clone();
    offer(&mut a, vec![add_frame, rem_frame]);
    assert!(!a.v.membership().authorized_frames.contains(&add_id));
    assert!(!a.v.membership().authorized_frames.contains(&rem_id));
    assert!(!a.v.is_member(&attacker_id));
    assert!(a.v.is_member(&aid));

    // Once cut, B's unauthorized Member frames are capped at MAX_REMOVED_UNAUTHORIZED.
    let mut prev = rem_id;
    let mut flood = Vec::new();
    for seq in 2..(MAX_REMOVED_UNAUTHORIZED as u64 + 6) {
        let f = forged_add(a.v.id(), &b.a, seq, prev, vec![prev], 100 + seq as u32);
        prev = f.id();
        flood.push(f);
    }
    offer(&mut a, flood);
    let stored_by_b =
        a.v.frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Member && f.header().author == bid)
            .count();
    assert_eq!(stored_by_b, MAX_REMOVED_UNAUTHORIZED);
}

#[test]
fn a_data_forked_device_can_be_removed_stolen_cutting_unbuilt_adds() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let proof = fork_data(&mut b);
    a.v.add_proofs([proof]);

    // B adds an attacker C before A cuts B; nobody else builds on Add(C).
    let c = pair(&mut b, 3);
    let cid = c.a.id();
    let adds: Vec<Frame> =
        b.v.missing(&a.v.heads(), LogKind::Member)
            .into_iter()
            .cloned()
            .collect();
    offer(&mut a, adds);
    assert!(a.v.is_member(&cid));

    let signer = a.a.keys().sign_key();
    a.v.transact(
        |w| w.remove_stolen(signer, bid, None),
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();
    assert!(!a.v.can_remove(&bid));
    assert!(!a.v.is_member(&cid));
}

#[test]
fn recovery_and_remove_by_root_revoke_data_forked_devices() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let c = pair(&mut a, 3);
    let bid = b.a.id();
    let proof = fork_data(&mut b);
    a.v.add_proofs([proof]);

    let root = crate::vault::testing::recovery();
    let recovered = author(9);
    let me = recovered.id();
    let mut v = Vault::open_as(
        root.recovery_id(),
        &root.kem_secret(),
        a.v.frames().cloned(),
    )
    .unwrap();
    v.add_proofs([proof]);

    let old: Vec<_> = v.removable_devices().filter(|d| *d != me).collect();
    assert!(old.contains(&a.a.id()));
    assert!(old.contains(&c.a.id()));
    assert!(
        old.contains(&bid),
        "recovery must include data-forked device"
    );

    let consent = recovered.join_consent(&v.id(), &root.recovery_id());
    v.transact(
        |w| {
            for device in &old {
                w.remove_by_root(&root, *device)?;
            }
            w.add_signed(
                &root.signing_key(),
                me,
                recovered.keys().kem_public(),
                consent,
            )?;
            w.root_reader_duty(&root)
        },
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();

    assert!(!v.can_remove(&bid));
    assert_eq!(
        v.transact(|w| w.remove_by_root(&root, bid), |_, _| Ok::<_, Error>(())),
        Err(Error::RemoveNonMember)
    );

    let attacker = author(77);
    let attacker_id = attacker.id();
    let consent = attacker.join_consent(&b.v.id(), &bid);
    let aid = a.a.id();
    let (ba, bv) = (&b.a, &mut b.v);
    let after_add_id = bv
        .transact(
            |w| w.add(ba, attacker_id, attacker.keys().kem_public(), consent),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let after_rem_id = bv
        .transact(|w| w.remove(ba, aid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let after_add = bv.frame(&after_add_id).unwrap().clone();
    let after_rem = bv.frame(&after_rem_id).unwrap().clone();
    let kem = recovered.keys().kem_key();
    v.transact(
        |w| w.apply(kem, vec![after_add, after_rem]),
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();
    assert!(!v.membership().authorized_frames.contains(&after_add_id));
    assert!(!v.membership().authorized_frames.contains(&after_rem_id));
    assert!(!v.is_member(&attacker_id));
    assert!(v.is_member(&me));
}

#[test]
fn recovery_remove_chain_validates_without_data_fraud_proof() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let c = pair(&mut a, 3);
    let (aid, bid, cid) = (a.a.id(), b.a.id(), c.a.id());
    let proof = fork_data(&mut b);

    let root = crate::vault::testing::recovery();
    let recovered = author(9);
    let me = recovered.id();
    let mut v = Vault::open_as(
        root.recovery_id(),
        &root.kem_secret(),
        a.v.frames().cloned(),
    )
    .unwrap();
    v.add_proofs([proof]);

    // Data-fork-ejected B must precede active devices so F1=Remove(B) omits B
    // as `leaving` and subsequent Remove(A)/Remove(C) see B already cut.
    let old: Vec<_> = v.removable_devices().filter(|d| *d != me).collect();
    assert_eq!(old[0], bid);

    let consent = recovered.join_consent(&v.id(), &root.recovery_id());
    let mut emitted = Vec::new();
    v.transact(
        |w| {
            for device in &old {
                w.remove_by_root(&root, *device)?;
            }
            w.add_signed(
                &root.signing_key(),
                me,
                recovered.keys().kem_public(),
                consent,
            )?;
            w.root_reader_duty(&root)
        },
        |_, frames| {
            emitted.extend(frames.iter().map(|f| (*f).clone()));
            Ok::<_, Error>(())
        },
    )
    .unwrap();

    // A peer holding ONLY the Member frames and NO Data fraud proof accepts
    // the entire recovery removal chain.
    let member_only: Vec<Frame> = v
        .frames()
        .filter(|f| f.header().kind.log_kind() == LogKind::Member)
        .cloned()
        .collect();
    let blind = Vault::open(recovered.keys(), member_only).unwrap();
    for frame in &emitted {
        assert!(
            blind.membership().authorized_frames.contains(&frame.id()),
            "recovery frame {:?} rejected without data fraud proof",
            frame.id()
        );
    }
    assert!(blind.is_member(&me));
    assert!(!blind.is_member(&aid) && !blind.can_remove(&aid));
    assert!(!blind.is_member(&bid) && !blind.can_remove(&bid));
    assert!(!blind.is_member(&cid) && !blind.can_remove(&cid));
}

#[test]
fn settled_by_root_keeps_mutual_removal_parked_while_winner_is_only_data_forked() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let mut c = pair(&mut a, 3);
    super::sync(&a, &mut b);
    super::sync(&a, &mut c);
    let (bid, cid) = (b.a.id(), c.a.id());
    let (ba, bv) = (&b.a, &mut b.v);
    bv.transact(|w| w.remove(ba, cid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let (ca, cv) = (&c.a, &mut c.v);
    cv.transact(|w| w.remove(ca, bid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    super::sync(&b, &mut a);
    super::sync(&c, &mut a);

    // Winner (senior) forks in Data: ejected from `devices`, but still holds
    // unrevoked Member authority in `data_fork_ejected`.
    let proof = fork_data(&mut b);
    a.v.add_proofs([proof]);
    assert!(a.v.membership().data_fork_ejected.contains(&bid));

    // Root issues an Add after seeing the mutual removal without cutting B.
    let root = crate::vault::testing::recovery();
    let d = author(9);
    let consent = d.join_consent(&a.v.id(), &root.recovery_id());
    let mut rv = Vault::open_as(
        root.recovery_id(),
        &root.kem_secret(),
        a.v.frames().cloned(),
    )
    .unwrap();
    rv.add_proofs([proof]);
    rv.transact(
        |w| w.add_signed(&root.signing_key(), d.id(), d.keys().kem_public(), consent),
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();
    let pair_key = if bid < cid { (bid, cid) } else { (cid, bid) };
    assert!(
        rv.membership().mutual_removals.contains(&pair_key),
        "mutual removal must not settle while data-forked side retains Member authority"
    );

    // Once the root explicitly removes B, the mutual removal settles.
    rv.transact(|w| w.remove_by_root(&root, bid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    assert!(!rv.membership().mutual_removals.contains(&pair_key));
}
