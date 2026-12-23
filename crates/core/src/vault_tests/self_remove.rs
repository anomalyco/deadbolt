//! Regression tests for self-signed `MemberOp::Remove` priority, cutoff pinning,
//! checkpoint preservation, chunked sync, and superseding by a member or root.

use std::collections::BTreeMap;

use super::{Peer, first, login, pair, sync};
use crate::v2::{
    self, EpochId, EpochKey, Frame, FrameId, FraudProof, LogKind, MemberOp, ParkingReason,
};
use crate::vault::MAX_REMOVED_UNAUTHORIZED;
use crate::vault::testing::{NOW_MS, author, recovery};
use crate::{Author, DeviceId, Error, Vault};

fn offer(to: &mut Peer, frames: Vec<Frame>) -> usize {
    let kem = to.a.keys().kem_key();
    to.v.transact(|w| w.apply(kem, frames), |_, _| Ok::<_, Error>(()))
        .unwrap()
}

fn remove(by: &mut Peer, device: DeviceId) -> FrameId {
    let (a, v) = (&by.a, &mut by.v);
    v.transact(|w| w.remove(a, device), |_, _| Ok::<_, Error>(()))
        .unwrap()
}

fn last_data(v: &Vault, author_id: DeviceId) -> Option<(u64, FrameId)> {
    v.frames()
        .filter(|f| f.header().kind.log_kind() == LogKind::Data && f.header().author == author_id)
        .max_by_key(|f| f.header().seq)
        .map(|f| (f.header().seq, f.id()))
}

fn craft_self_remove(
    p: &Peer,
    last_seen_seq: Option<u64>,
    pinned_data: Option<FrameId>,
    deps: Vec<FrameId>,
    parents: Vec<EpochId>,
) -> Frame {
    let me = p.a.id();
    let resolved = p.v.membership();
    let (seq, prev) =
        p.v.frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Member && f.header().author == me)
            .max_by_key(|f| f.header().seq)
            .map_or((0, FrameId::ZERO), |f| (f.header().seq + 1, f.id()));
    let mut all_deps = deps;
    if !prev.is_zero() && !all_deps.contains(&prev) {
        all_deps.push(prev);
        all_deps.sort();
    }
    let mut recipients = BTreeMap::new();
    for id in resolved.eligible_recipients() {
        if id != me
            && let Some(kem) = resolved.kem_of(&id)
        {
            recipients.insert(id, kem);
        }
    }
    let mut keyring = v2::EpochKeyring::new();
    for &ep in &parents {
        keyring.insert(ep, p.v.epoch_key(&ep).unwrap().clone());
    }
    let key = EpochKey::from_bytes([0x44; 32]);
    v2::build_remove_frame(
        p.a.keys().sign_key(),
        p.v.id(),
        resolved,
        seq,
        prev,
        all_deps,
        me,
        last_seen_seq,
        pinned_data,
        None,
        &key,
        parents,
        &keyring,
        &recipients,
    )
    .unwrap()
}

fn seal_extra_data(p: &Peer, seq: u64, prev: FrameId, epoch: EpochId, tag: u8) -> Frame {
    let key = p.v.epoch_key(&epoch).unwrap();
    Frame::seal_data(
        p.a.keys().sign_key(),
        p.v.id(),
        seq,
        prev,
        epoch,
        key,
        &[tag; 16],
    )
    .unwrap()
}

fn genesis_epoch(v: &Vault) -> EpochId {
    let g = v
        .frames()
        .find(|f| {
            matches!(
                f.member_body().and_then(|b| b.op.as_ref()),
                Some(MemberOp::Create { .. })
            )
        })
        .unwrap()
        .id();
    EpochId::from_frame_id(g)
}

fn member_heads(v: &Vault) -> Vec<FrameId> {
    let mut cited = std::collections::BTreeSet::new();
    let members: Vec<&Frame> = v
        .frames()
        .filter(|f| f.header().kind.log_kind() == LogKind::Member)
        .collect();
    for f in &members {
        if !f.header().prev.is_zero() {
            cited.insert(f.header().prev);
        }
        if let Some(b) = f.member_body() {
            cited.extend(&b.deps);
        }
    }
    let mut heads: Vec<FrameId> = members
        .into_iter()
        .filter(|f| !cited.contains(&f.id()))
        .map(Frame::id)
        .collect();
    heads.sort();
    heads
}

#[test]
fn senior_self_remove_with_max_cutoff_loses_to_junior_remove() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let (aid, bid) = (a.a.id(), b.a.id());
    let (orig_seq, orig_id) = last_data(&a.v, aid).unwrap();

    // Junior B removes stolen senior A.
    let rb = remove(&mut b, aid);
    assert!(b.v.is_member(&bid));
    assert!(!b.v.is_member(&aid));
    assert!(!b.v.membership().self_removed.contains(&aid));
    assert_eq!(b.v.membership().removed.get(&aid), Some(&Some(orig_seq)));

    // Stolen A creates an evil item offline under e0, then tries three self-remove shapes:
    // unpinned u64::MAX, bogus pin u64::MAX, and a real pin of its post-removal item.
    let (evil_item, evil_frame_id) =
        a.v.create_item(&a.a, "login", Some("phish".into()), login("x", "y"))
            .unwrap();
    let evil_frame = a.v.frame(&evil_frame_id).unwrap().clone();
    let (evil_seq, _) = last_data(&a.v, aid).unwrap();
    assert!(evil_seq > orig_seq);

    let deps = member_heads(&a.v);
    let e0 = genesis_epoch(&a.v);
    let bogus = FrameId::from_bytes([0xee; 32]);
    for (cutoff, pin) in [
        (Some(u64::MAX), None),
        (Some(u64::MAX), Some(bogus)),
        (Some(evil_seq), Some(evil_frame_id)),
    ] {
        let mut peer_b = Peer {
            a: author(2),
            v: b.v.clone(),
        };
        let self_rem = craft_self_remove(&a, cutoff, pin, deps.clone(), vec![e0]);
        offer(&mut peer_b, vec![self_rem.clone(), evil_frame.clone()]);
        assert!(peer_b.v.parked().is_empty());
        assert!(peer_b.v.membership().authorized_frames.contains(&rb));
        assert!(
            !peer_b
                .v
                .membership()
                .authorized_frames
                .contains(&self_rem.id())
        );
        assert!(!peer_b.v.membership().self_removed.contains(&aid));
        assert_eq!(
            peer_b.v.membership().removed.get(&aid),
            Some(&Some(orig_seq))
        );
        assert_eq!(
            peer_b.v.membership().pinned_data.get(&aid),
            Some(&(orig_seq, orig_id))
        );
        assert!(
            peer_b.v.item(&evil_item).is_none(),
            "post-removal write must stay ignored"
        );
    }
}

#[test]
fn self_remove_without_valid_pin_cannot_inflate_cutoff() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let (aid, bid) = (a.a.id(), b.a.id());
    let (b_item, b_d0_id) =
        b.v.create_item(&b.a, "login", Some("note".into()), login("u", "p"))
            .unwrap();
    let a_d0_id =
        a.v.frames()
            .find(|f| {
                let h = f.header();
                h.kind.log_kind() == LogKind::Data && h.author == aid && h.seq == 0
            })
            .unwrap()
            .id();
    let e0 = genesis_epoch(&b.v);
    let b_d1_orphan = seal_extra_data(&b, 1, FrameId::from_bytes([0x99; 32]), e0, 1);

    let deps = member_heads(&b.v);
    let cases = [
        (None, None, vec![]),
        (Some(u64::MAX), None, vec![]),
        (
            Some(u64::MAX),
            Some(FrameId::from_bytes([0xaa; 32])),
            vec![],
        ),
        (Some(5), Some(b_d0_id), vec![]),
        (Some(0), Some(a_d0_id), vec![]),
        (Some(1), Some(b_d1_orphan.id()), vec![b_d1_orphan.clone()]),
    ];

    let mut b_after = Peer {
        a: author(2),
        v: b.v.clone(),
    };
    let (evil_item, evil_id) = b_after
        .v
        .create_item(&b_after.a, "login", Some("late".into()), login("x", "y"))
        .unwrap();
    let evil_frame = b_after.v.frame(&evil_id).unwrap().clone();
    let b_d0_frame = b.v.frame(&b_d0_id).unwrap().clone();

    for (cutoff, pin, extra) in cases {
        let mut peer_a = Peer {
            a: author(1),
            v: a.v.clone(),
        };
        let self_rem = craft_self_remove(&b, cutoff, pin, deps.clone(), vec![e0]);
        let mut batch = vec![self_rem, b_d0_frame.clone(), evil_frame.clone()];
        batch.extend(extra);
        offer(&mut peer_a, batch);

        assert!(!peer_a.v.is_member(&bid));
        assert!(peer_a.v.membership().self_removed.contains(&bid));
        assert!(peer_a.v.can_remove(&bid));
        assert_eq!(peer_a.v.membership().removed.get(&bid), Some(&None));
        assert!(peer_a.v.item(&b_item).is_none());
        assert!(peer_a.v.item(&evil_item).is_none());

        // Superseding with remove_by_root must not promote uncounted frames.
        let root = recovery();
        let mut rv = Vault::open_as(
            root.recovery_id(),
            &root.kem_secret(),
            peer_a.v.frames().cloned(),
        )
        .unwrap();
        assert!(rv.removable_devices().any(|d| d == bid));
        rv.transact(|w| w.remove_by_root(&root, bid), |_, _| Ok::<_, Error>(()))
            .unwrap();
        assert!(!rv.can_remove(&bid));
        assert!(!rv.membership().self_removed.contains(&bid));
        assert_eq!(rv.membership().removed.get(&bid), Some(&None));
        assert!(rv.item(&evil_item).is_none());
    }
}

#[test]
fn self_remove_cannot_override_data_fraud_proof() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let (i0, f0_id) =
        b.v.create_item(&b.a, "login", Some("one".into()), login("u", "1"))
            .unwrap();
    let (i1, f1_id) =
        b.v.create_item(&b.a, "login", Some("two".into()), login("u", "2"))
            .unwrap();
    let f0 = b.v.frame(&f0_id).unwrap().clone();
    let f1 = b.v.frame(&f1_id).unwrap().clone();
    let r_id = remove(&mut b, bid);
    match b
        .v
        .frame(&r_id)
        .unwrap()
        .member_body()
        .and_then(|m| m.op.as_ref())
    {
        Some(MemberOp::Remove {
            last_seen_seq,
            pinned_data,
            pinned_member,
            ..
        }) => {
            assert_eq!(*last_seen_seq, Some(1));
            assert_eq!(*pinned_data, Some(f1_id));
            assert_eq!(*pinned_member, None);
        }
        other => panic!("unexpected op: {other:?}"),
    }
    sync(&b, &mut a);
    assert_eq!(a.v.membership().removed.get(&bid), Some(&Some(1)));
    assert!(!a.v.membership().pinned_data.contains_key(&bid));
    assert!(a.v.item(&i0).is_some() && a.v.item(&i1).is_some());

    let twin = |real: &Frame, tag: u8| {
        let fake = seal_extra_data(
            &b,
            real.header().seq,
            real.header().prev,
            real.header().epoch,
            tag,
        );
        FraudProof::from_frames(real, &fake).unwrap()
    };
    a.v.add_proofs([twin(&f1, 0x31)]);
    assert_eq!(a.v.membership().removed.get(&bid), Some(&Some(0)));
    assert!(a.v.item(&i0).is_some() && a.v.item(&i1).is_none());

    a.v.add_proofs([twin(&f0, 0x32)]);
    assert_eq!(a.v.membership().removed.get(&bid), Some(&None));
    assert!(a.v.item(&i0).is_none());
}

#[test]
fn honest_leave_survives_foreign_and_self_checkpoint_compaction() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let (item_b, fb_id) =
        b.v.create_item(&b.a, "login", Some("saved".into()), login("u", "p"))
            .unwrap();
    let (fb_seq, _) = last_data(&b.v, bid).unwrap();
    sync(&b, &mut a);

    // 1. Foreign checkpoint authored by A covers B's frame before B leaves and GC drops fb.
    let cp_a =
        a.v.transact(
            |w| w.checkpoint(&a.a, |pack, _| Ok(pack.meta.encode().unwrap())),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let mut b_foreign = Peer {
        a: author(2),
        v: b.v.clone(),
    };
    let rem_b = remove(&mut b_foreign, bid);
    let rem_b_frame = b_foreign.v.frame(&rem_b).unwrap().clone();
    offer(&mut a, vec![rem_b_frame]);
    let kept_frames: Vec<Frame> = a.v.frames().filter(|f| f.id() != fb_id).cloned().collect();

    let reopened = Vault::open_prepared(a.a.keys(), kept_frames.clone(), |v| {
        assert!(v.install_base(cp_a.pack.clone()));
    })
    .unwrap();
    assert_eq!(reopened.membership().removed.get(&bid), Some(&Some(fb_seq)));
    assert!(reopened.item(&item_b).is_some());

    let root = recovery();
    let mut recovered =
        Vault::open_as(root.recovery_id(), &root.kem_secret(), kept_frames).unwrap();
    assert!(recovered.adopt_base(cp_a.frame, cp_a.pack.clone(), &cp_a.sealed));
    assert!(recovered.item(&item_b).is_some());

    // A checkpoint frontier matching pin_seq with a wrong FrameId is invalidated.
    let mut bad_meta = cp_a.pack.meta.clone();
    bad_meta
        .frontier
        .insert(bid, (fb_seq, FrameId::from_bytes([0xde; 32])));
    assert!(v2::check_counts(reopened.membership(), &bad_meta).is_err());

    // 2. Self checkpoint authored by B, installed by A, survives B leaving after GC drops fb.
    let mut a2 = first();
    let mut b2 = pair(&mut a2, 2);
    let (item_b2, fb2_id) =
        b2.v.create_item(&b2.a, "login", Some("self-cp".into()), login("u", "p"))
            .unwrap();
    let cp_b =
        b2.v.transact(
            |w| w.checkpoint(&b2.a, |pack, _| Ok(pack.meta.encode().unwrap())),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    sync(&b2, &mut a2);
    assert!(a2.v.adopt_base(cp_b.frame, cp_b.pack.clone(), &cp_b.sealed));

    let b2_id = b2.a.id();
    let rem_b2 = remove(&mut b2, b2_id);
    let rem_b2_frame = b2.v.frame(&rem_b2).unwrap().clone();
    let cp_b_seq = b2.v.frame(&cp_b.frame).unwrap().header().seq;
    let compacted: Vec<Frame> =
        a2.v.frames()
            .filter(|f| f.id() != fb2_id)
            .cloned()
            .chain(std::iter::once(rem_b2_frame))
            .collect();

    let mut reopened2 = Vault::open_prepared(a2.a.keys(), compacted, |v| {
        assert!(v.install_base(cp_b.pack.clone()));
    })
    .unwrap();
    assert_eq!(
        reopened2.membership().removed.get(&b2.a.id()),
        Some(&Some(cp_b_seq))
    );
    assert!(reopened2.item(&item_b2).is_some());

    // Superseding B2 on the compacted vault preserves the checkpoint and cutoff.
    let a2_author = author(1);
    reopened2
        .transact(
            |w| w.remove(&a2_author, b2.a.id()),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    assert_eq!(
        reopened2.membership().removed.get(&b2.a.id()),
        Some(&Some(cp_b_seq))
    );
    assert!(reopened2.item(&item_b2).is_some());
}

#[test]
fn self_removed_device_can_be_superseded_and_back_links_unlock() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let (item_a, _) =
        a.v.create_item(&a.a, "login", Some("a-item".into()), login("a", "1"))
            .unwrap();
    let (item_b, _) =
        b.v.create_item(&b.a, "login", Some("b-item".into()), login("b", "1"))
            .unwrap();
    sync(&a, &mut b);

    // Clone B before leaving to fabricate a post-leave data frame.
    let mut b_late = Peer {
        a: author(2),
        v: b.v.clone(),
    };
    let (late_item, late_id) = b_late
        .v
        .create_item(&b_late.a, "login", Some("after".into()), login("b", "2"))
        .unwrap();
    let late_frame = b_late.v.frame(&late_id).unwrap().clone();

    let (b_seq, _) = last_data(&b.v, bid).unwrap();
    let _self_rem = remove(&mut b, bid);
    let b_sk = b.a.keys().sign_key();
    assert_eq!(
        b.v.transact(
            |w| w.remove_stolen(b_sk, bid, None),
            |_, _| Ok::<_, Error>(())
        ),
        Err(Error::RemoveNonMember)
    );

    sync(&b, &mut a);
    offer(&mut a, vec![late_frame]);
    assert!(a.v.can_remove(&bid));
    assert!(a.v.removable_devices().any(|d| d == bid));
    assert!(a.v.item(&late_item).is_none());

    // A writes a new item (rotating past B's self-remove epoch), then supersedes B's removal.
    let (item_a2, _) =
        a.v.create_item(&a.a, "login", Some("a2".into()), login("a", "2"))
            .unwrap();
    let _ = remove(&mut a, bid);
    assert!(!a.v.can_remove(&bid));
    assert!(!a.v.membership().self_removed.contains(&bid));
    assert_eq!(a.v.membership().removed.get(&bid), Some(&Some(b_seq)));
    assert!(
        a.v.item(&late_item).is_none(),
        "superseding must not raise cutoff"
    );
    let (aa, av) = (&a.a, &mut a.v);
    assert_eq!(
        av.transact(|w| w.remove(aa, bid), |_, _| Ok::<_, Error>(())),
        Err(Error::RemoveNonMember)
    );

    // A newly joined device C unlocks pre-leave epochs across the deauthorized self-remove epoch.
    let c = pair(&mut a, 3);
    assert!(c.v.item(&item_a).is_some());
    assert!(c.v.item(&item_b).is_some());
    assert!(c.v.item(&item_a2).is_some());
    assert!(c.v.item(&late_item).is_none());
}

#[test]
fn remove_stolen_lowers_self_remove_cutoff_and_cuts_unbuilt_adds() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let (keep_item, keep_frame) =
        b.v.create_item(&b.a, "login", Some("early".into()), login("b", "1"))
            .unwrap();
    let keep_seq = b.v.frame(&keep_frame).unwrap().header().seq;
    let b_later = Author::new(v2::DeviceKeys::from_seed(&[2; 32]), NOW_MS + 10_000);
    let (drop_item, _) =
        b.v.create_item(&b_later, "login", Some("stolen".into()), login("b", "2"))
            .unwrap();
    let evil = pair(&mut b, 3);
    let evil_id = evil.a.id();
    let _ = remove(&mut b, bid);

    sync(&b, &mut a);
    assert!(a.v.item(&keep_item).is_some() && a.v.item(&drop_item).is_some());
    assert!(a.v.is_member(&evil_id));

    let signer = a.a.keys().sign_key();
    a.v.transact(
        |w| w.remove_stolen(signer, bid, Some(NOW_MS + 5_000)),
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();
    assert!(!a.v.can_remove(&bid));
    assert!(!a.v.is_member(&evil_id));
    assert_eq!(a.v.membership().removed.get(&bid), Some(&Some(keep_seq)));
    assert!(a.v.item(&keep_item).is_some());
    assert!(a.v.item(&drop_item).is_none());
}

#[test]
fn senior_add_remove_shield_with_self_remove_parks_and_is_superseded() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let aid = a.a.id();

    // Junior B removes senior A first.
    let _rb = remove(&mut b, aid);
    assert!(b.v.parked().is_empty());

    // Concurrently, senior A does Add(D) -> Remove(D) -> Remove(A, u64::MAX, None)
    // plus a post-self-remove write.
    let d = pair(&mut a, 3);
    let _rad = remove(&mut a, d.a.id());
    let mut a_post = Peer {
        a: author(1),
        v: a.v.clone(),
    };
    let (evil_item, evil_id) = a_post
        .v
        .create_item(&a_post.a, "login", Some("evil".into()), login("x", "y"))
        .unwrap();
    let evil_frame = a_post.v.frame(&evil_id).unwrap().clone();
    let e_tip = EpochId::from_frame_id(_rad);
    let self_rem = craft_self_remove(&a, Some(u64::MAX), None, member_heads(&a.v), vec![e_tip]);

    let mut batch: Vec<Frame> = a.v.frames().cloned().collect();
    batch.push(self_rem);
    batch.push(evil_frame);
    offer(&mut b, batch);

    assert!(b.v.membership().self_removed.contains(&aid));
    assert_eq!(b.v.membership().removed.get(&aid), Some(&None));
    assert!(b.v.item(&evil_item).is_none());
    assert!(
        b.v.parked()
            .contains(&ParkingReason::ReinstatedRemovedDevice { device: aid }),
        "expected parking on contested self-remove, got {:?}",
        b.v.parked()
    );

    // B can still remove A again (seeing Add(D) -> Remove(D)), superseding the self-remove and unparking.
    let _rb2 = remove(&mut b, aid);
    assert!(!b.v.membership().self_removed.contains(&aid));
    assert!(!b.v.can_remove(&aid));
    assert!(b.v.parked().is_empty());
    assert!(b.v.item(&evil_item).is_none());
}

#[test]
fn chunked_sync_admits_pinned_self_remove_chain_and_caps_unlinked_pins() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let bid = b.a.id();
    let e0 = genesis_epoch(&b.v);
    let total = MAX_REMOVED_UNAUTHORIZED as u64 + 12;
    let mut prev = FrameId::ZERO;
    let mut batch = Vec::with_capacity(total as usize);
    for seq in 0..total {
        let f = seal_extra_data(&b, seq, prev, e0, (seq & 0xff) as u8);
        prev = f.id();
        batch.push(f);
    }
    offer(&mut b, batch);
    let _ = remove(&mut b, bid);
    sync(&b, &mut a);
    assert_eq!(a.v.membership().removed.get(&bid), Some(&Some(total - 1)));

    // Fresh peer C receives Member frames first, then Data in exponentially doubling chunks.
    let mut c = Peer {
        a: author(3),
        v: Vault::open(
            author(3).keys(),
            a.v.frames()
                .filter(|f| f.header().kind.log_kind() == LogKind::Member)
                .cloned(),
        )
        .unwrap(),
    };
    let missing: Vec<Frame> =
        a.v.missing(&c.v.heads(), LogKind::Data)
            .into_iter()
            .cloned()
            .collect();
    let mut offset = 0usize;
    let mut limit = 1usize;
    while offset < missing.len() {
        let end = (offset + limit).min(missing.len());
        offer(&mut c, missing[offset..end].to_vec());
        offset = end;
        limit *= 2;
    }
    assert_eq!(c.v.membership().removed.get(&bid), Some(&Some(total - 1)));

    // By contrast, a garbage pin still caps unlinked frames at MAX_REMOVED_UNAUTHORIZED.
    let mut a2 = first();
    let b2 = pair(&mut a2, 4);
    let b2id = b2.a.id();
    let e0_2 = genesis_epoch(&b2.v);
    let bad_rem = craft_self_remove(
        &b2,
        Some(total - 1),
        Some(FrameId::from_bytes([0xab; 32])),
        member_heads(&b2.v),
        vec![e0_2],
    );
    offer(&mut a2, vec![bad_rem]);
    let mut prev2 = FrameId::ZERO;
    let mut flood = Vec::new();
    for seq in 0..total {
        let f = seal_extra_data(&b2, seq, prev2, e0_2, 7);
        prev2 = f.id();
        flood.push(f);
    }
    offer(&mut a2, flood);
    let stored =
        a2.v.frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Data && f.header().author == b2id)
            .count();
    assert_eq!(stored, MAX_REMOVED_UNAUTHORIZED);
    assert_eq!(a2.v.membership().removed.get(&b2id), Some(&None));
}

#[test]
fn settled_by_root_keeps_mutual_removal_parked_while_winner_is_only_self_removed() {
    let mut a = first();
    let mut b = pair(&mut a, 2);
    let mut c = pair(&mut a, 3);
    sync(&a, &mut b);
    sync(&a, &mut c);
    let (bid, cid) = (b.a.id(), c.a.id());
    let _ = remove(&mut b, cid);
    let _ = remove(&mut c, bid);
    let _ = remove(&mut b, bid);
    sync(&b, &mut a);
    sync(&c, &mut a);
    assert!(a.v.membership().self_removed.contains(&bid));

    let root = recovery();
    let d = author(9);
    let consent = d.join_consent(&a.v.id(), &root.recovery_id());
    let mut rv = Vault::open_as(
        root.recovery_id(),
        &root.kem_secret(),
        a.v.frames().cloned(),
    )
    .unwrap();
    rv.transact(
        |w| w.add_signed(&root.signing_key(), d.id(), d.keys().kem_public(), consent),
        |_, _| Ok::<_, Error>(()),
    )
    .unwrap();
    let pair_key = if bid < cid { (bid, cid) } else { (cid, bid) };
    assert!(rv.membership().mutual_removals.contains(&pair_key));

    rv.transact(|w| w.remove_by_root(&root, bid), |_, _| Ok::<_, Error>(()))
        .unwrap();
    assert!(!rv.membership().mutual_removals.contains(&pair_key));
}
