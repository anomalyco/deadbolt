use std::sync::Arc;

use crate::support::*;
use deadbolt_net::{
    Blob, Error, HandlerError, Node, NodeConfig, PeerId, Refusal, SyncHandler, SyncOutcome,
};
use tokio::sync::Notify;

#[tokio::test(flavor = "multi_thread")]
async fn local_addr_has_direct_address() {
    let a = TestNode::new(Store::with(&[])).await;
    let addr = a.node.addr();
    assert_eq!(addr.id, a.id());
    assert!(addr.relay_url.is_none());
    assert!(
        addr.direct_addrs.iter().any(|s| s.ip().is_loopback()),
        "{addr:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_exchanges_missing_entries_both_ways() {
    let (a, b) = pair_of_members(&["m1", "a1", "a2"], &["m1", "b1"]).await;

    let outcome = within(a.node.sync(b.node.addr())).await.unwrap();
    assert_eq!(
        outcome,
        SyncOutcome {
            sent: 2,
            received: 1
        }
    );
    assert_eq!(a.store.sorted(), ["a1", "a2", "b1", "m1"]);
    assert_eq!(b.store.sorted(), ["a1", "a2", "b1", "m1"]);
    // Order chosen by the sender is preserved.
    assert_eq!(
        b.store
            .received
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>(),
        vec![b"a1".to_vec(), b"a2".to_vec()]
    );

    // Nothing left to exchange; also works on a reused connection.
    let conn = within(b.node.connect(a.node.addr())).await.unwrap();
    for _ in 0..2 {
        let outcome = within(conn.sync()).await.unwrap();
        assert_eq!(
            outcome,
            SyncOutcome {
                sent: 0,
                received: 0
            }
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_entries_sync() {
    let big = "x".repeat(3 * 1024 * 1024);
    let entries: Vec<String> = (0..4).map(|i| format!("{i}{big}")).collect();
    let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
    let (a, b) = pair_of_members(&refs, &refs[..1]).await;
    let outcome = within(b.node.sync(a.node.addr())).await.unwrap();
    assert_eq!(outcome.received, 3);
    assert_eq!(b.store.entries.lock().unwrap().len(), 4);
}

/// More entries than one receive batch holds arrive in several bounded, ordered
/// batches, and all of them are accepted.
#[tokio::test(flavor = "multi_thread")]
async fn many_entries_arrive_in_bounded_batches() {
    let entries: Vec<String> = (0..70_000).map(|i| format!("e{i}")).collect();
    let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
    let (a, b) = pair_of_members(&refs, &[]).await;
    let outcome = within(b.node.sync(a.node.addr())).await.unwrap();
    assert_eq!(outcome.received, entries.len());
    let batches = b.store.received.lock().unwrap().clone();
    assert!(batches.len() > 1, "{} batches", batches.len());
    assert!(batches.iter().all(|batch| batch.len() <= 64 * 1024));
    let received: Vec<Vec<u8>> = batches.into_iter().flatten().collect();
    let sent: Vec<Vec<u8>> = entries.iter().map(|e| e.as_bytes().to_vec()).collect();
    assert_eq!(received, sent);
}

/// A peer that stalls a session it opened has its connection closed at the
/// responder's deadline.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_inbound_session_times_out() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let store = Store {
        block: Some((entered.clone(), release.clone())),
        ..Default::default()
    };
    let a = TestNode::new(Arc::new(store)).await;
    let mut config = NodeConfig::local_only(key());
    config.inbound_sync_timeout = std::time::Duration::from_millis(500);
    let b = TestNode::with_config(Store::with(&["b1"]), config).await;
    a.members.add(b.id());
    b.members.add(a.id());

    let conn = within(a.node.connect(b.node.addr())).await.unwrap();
    // A stalls in its own handler, so B waits for entries that never come.
    let session = tokio::spawn(async move { conn.sync().await });
    within(entered.notified()).await;
    within(async {
        while !b.node.connected_peers().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    release.notify_one();
    let result = within(session).await.unwrap();
    assert!(
        matches!(&result, Err(Error::Protocol(m)) if m.contains("timeout")),
        "{result:?}"
    );
    assert!(b.store.received.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_rejects_non_member() {
    let a = TestNode::new(Store::with(&["secret"])).await;
    let b = TestNode::new(Store::with(&["b1"])).await;
    // B thinks A is a member, but A does not accept B.
    b.members.add(a.id());

    let result = within(async {
        let conn = b.node.connect(a.node.addr()).await?;
        conn.sync().await
    })
    .await;
    assert!(
        matches!(result, Err(Error::MembershipRejected(_))),
        "{result:?}"
    );

    // A never ran any application logic for B, and B received nothing.
    assert_eq!(a.store.calls(), 0);
    assert!(b.store.received.lock().unwrap().is_empty());
    assert!(a.node.connected_peers().is_empty());
    assert_eq!(a.store.sorted(), ["secret"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn dial_refuses_non_member() {
    let a = TestNode::new(Store::with(&["a1"])).await;
    let b = TestNode::new(Store::with(&["b1"])).await;
    // B would accept A, but A does not consider B a member.
    b.members.add(a.id());

    let result = within(a.node.connect(b.node.addr())).await;
    assert!(
        matches!(result, Err(Error::NotAMember(id)) if id == b.id()),
        "{result:?}"
    );
    let result = within(a.node.sync(b.node.addr())).await;
    assert!(matches!(result, Err(Error::NotAMember(_))), "{result:?}");

    assert_eq!(a.store.calls(), 0);
    assert_eq!(b.store.calls(), 0);
    assert!(b.node.connected_peers().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_closes_live_inbound_connection() {
    let (a, b) = pair_of_members(&["a1"], &["b1"]).await;

    let conn = within(b.node.connect(a.node.addr())).await.unwrap();
    within(conn.sync()).await.unwrap();
    assert_eq!(a.node.connected_peers(), vec![b.id()]);

    // A applies Remove(B).
    a.members.remove(&b.id());
    assert_eq!(a.node.enforce_membership(), 1);

    let reason = within(conn.closed()).await;
    assert!(matches!(reason, Error::MembershipRejected(_)), "{reason:?}");
    assert!(conn.is_closed());
    assert!(within(conn.sync()).await.is_err());
    assert!(a.node.connected_peers().is_empty());

    // B (unaware of the removal) cannot get back in.
    let calls = a.store.calls();
    let result = within(async {
        let conn = b.node.connect(a.node.addr()).await?;
        conn.sync().await
    })
    .await;
    assert!(
        matches!(result, Err(Error::MembershipRejected(_))),
        "{result:?}"
    );
    assert_eq!(a.store.calls(), calls);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_closes_live_outbound_connection_and_blocks_redial() {
    let (a, b) = pair_of_members(&["a1"], &["b1"]).await;

    let conn = within(a.node.connect(b.node.addr())).await.unwrap();
    within(conn.sync()).await.unwrap();

    a.members.remove(&b.id());
    assert_eq!(a.node.enforce_membership(), 1);
    within(conn.closed()).await;
    assert!(within(conn.sync()).await.is_err());

    let result = within(a.node.connect(b.node.addr())).await;
    assert!(
        matches!(result, Err(Error::NotAMember(id)) if id == b.id()),
        "{result:?}"
    );
    within(async {
        while !b.node.connected_peers().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_interrupts_in_flight_session() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let store = Store {
        block: Some((entered.clone(), release.clone())),
        ..Default::default()
    };
    let a = TestNode::new(Arc::new(store)).await;
    let b = TestNode::new(Store::with(&["b1", "b2"])).await;
    a.members.add(b.id());
    b.members.add(a.id());

    let conn = within(b.node.connect(a.node.addr())).await.unwrap();
    let session = tokio::spawn(async move { conn.sync().await });

    // A is in the middle of the session (computing what B is missing).
    within(entered.notified()).await;
    a.members.remove(&b.id());
    assert_eq!(a.node.enforce_membership(), 1);

    let result = within(session).await.unwrap();
    assert!(result.is_err(), "{result:?}");
    release.notify_one();
    // A never accepted B's entries.
    assert!(a.store.received.lock().unwrap().is_empty());
    assert!(a.store.entries.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn enforce_membership_closes_removed_peers_only() {
    let a = TestNode::new(Store::with(&["a1"])).await;
    let b = TestNode::new(Store::with(&["b1"])).await;
    let c = TestNode::new(Store::with(&["c1"])).await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&c, &a)] {
        x.members.add(y.id());
    }

    let from_b = within(b.node.connect(a.node.addr())).await.unwrap();
    let from_c = within(c.node.connect(a.node.addr())).await.unwrap();
    within(from_b.sync()).await.unwrap();
    within(from_c.sync()).await.unwrap();
    let mut peers = a.node.connected_peers();
    peers.sort();
    let mut expected = vec![b.id(), c.id()];
    expected.sort();
    assert_eq!(peers, expected);

    a.members.remove(&c.id());
    assert_eq!(a.node.enforce_membership(), 1);
    within(from_c.closed()).await;
    assert!(!from_b.is_closed());
    within(from_b.sync()).await.unwrap();
    assert_eq!(a.node.connected_peers(), vec![b.id()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn three_nodes_converge() {
    let a = TestNode::new(Store::with(&["a"])).await;
    let b = TestNode::new(Store::with(&["b"])).await;
    let c = TestNode::new(Store::with(&["c"])).await;
    for x in [&a, &b, &c] {
        for y in [&a, &b, &c] {
            if x.id() != y.id() {
                x.members.add(y.id());
            }
        }
    }
    within(a.node.sync(b.node.addr())).await.unwrap();
    within(c.node.sync(b.node.addr())).await.unwrap();
    within(a.node.sync(c.node.addr())).await.unwrap();
    for x in [&a, &b, &c] {
        assert_eq!(x.store.sorted(), ["a", "b", "c"]);
    }
}

/// Runs one session on a fresh connection, retrying while the responder still
/// counts a connection that was just closed.
async fn sync_once_released(from: &TestNode, to: &TestNode) {
    within(async {
        loop {
            if let Ok(conn) = from.node.connect(to.node.addr()).await
                && conn.sync().await.is_ok()
            {
                conn.close();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// A member gets at most two inbound sync connections at once: the third is
/// closed as busy (not as a membership refusal, so the dialer retries), and a
/// slot frees once one of the first two closes.
#[tokio::test(flavor = "multi_thread")]
async fn inbound_connections_per_peer_are_bounded() {
    let (a, b) = pair_of_members(&["a1"], &["b1"]).await;

    let mut held = Vec::new();
    for _ in 0..2 {
        let conn = within(b.node.connect(a.node.addr())).await.unwrap();
        within(conn.sync()).await.unwrap();
        held.push(conn);
    }

    let extra = within(b.node.connect(a.node.addr())).await.unwrap();
    let result = within(extra.sync()).await;
    assert!(
        matches!(&result, Err(Error::Rejected(Refusal::Busy))),
        "{result:?}"
    );

    held.pop().unwrap().close();
    sync_once_released(&b, &a).await;
    // The connection still held keeps working.
    within(held[0].sync()).await.unwrap();
}

/// The node takes at most `max_inbound` inbound connections from everyone together,
/// closing the next after membership admission, and frees a slot when one closes.
/// Connections the node dialed itself count against neither limit.
#[tokio::test(flavor = "multi_thread")]
async fn inbound_connections_in_total_are_bounded() {
    let mut config = NodeConfig::local_only(key());
    config.max_inbound = 3;
    let b = TestNode::with_config(Store::with(&["b1"]), config).await;
    let a = TestNode::new(Store::with(&["a1"])).await;
    let c = TestNode::new(Store::with(&["c1"])).await;
    for peer in [&a, &c] {
        peer.members.add(b.id());
        b.members.add(peer.id());
    }

    // B's own dials, open while A and C dial in, don't use up B's inbound slots.
    let mut outbound = Vec::new();
    for peer in [&a, &a, &c] {
        let conn = within(b.node.connect(peer.node.addr())).await.unwrap();
        within(conn.sync()).await.unwrap();
        outbound.push(conn);
    }

    let mut held = Vec::new();
    for peer in [&a, &a, &c] {
        let conn = within(peer.node.connect(b.node.addr())).await.unwrap();
        within(conn.sync()).await.unwrap();
        held.push(conn);
    }

    // Established sync capacity is checked only after membership admission.
    let extra = within(c.node.connect(b.node.addr())).await.unwrap();
    let result = within(extra.sync()).await;
    assert!(
        matches!(&result, Err(Error::Rejected(Refusal::Busy))),
        "{result:?}"
    );

    held.remove(0).close();
    sync_once_released(&c, &b).await;
    for conn in held.iter().chain(&outbound) {
        within(conn.sync()).await.unwrap();
    }
}

/// Forward Retry but drop the subsequent server Initial, holding a real TLS
/// handshake open after address validation, before the server learns membership.
async fn stall_handshake(
    server: std::net::SocketAddr,
    stalled: tokio::sync::oneshot::Sender<()>,
    socket: tokio::net::UdpSocket,
) {
    let mut client = None;
    let mut retried = false;
    let mut stalled = Some(stalled);
    let mut buf = [0; 65536];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        let packet = &buf[..len];
        if from == server {
            let quic_v1 = len >= 5 && packet[0] & 0xc0 == 0xc0 && packet[1..5] == [0, 0, 0, 1];
            if retried {
                if quic_v1
                    && packet[0] & 0x30 == 0
                    && let Some(tx) = stalled.take()
                {
                    tx.send(()).unwrap();
                }
                continue;
            }
            if quic_v1 && packet[0] & 0x30 == 0x30 {
                retried = true;
            }
            socket.send_to(packet, client.unwrap()).await.unwrap();
        } else {
            client = Some(from);
            socket.send_to(packet, server).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_nonmember_handshakes_leave_member_sync_slots_free() {
    let (member, server) = pair_of_members(&["member"], &["server"]).await;
    let mut attackers = Vec::new();
    // The server does not admit the attacker. Its identity will only become
    // available after TLS; the proxies stop it before that check can run.
    let mut tasks = tokio::task::JoinSet::new();
    let mut waits = Vec::new();
    for _ in 0..32 {
        let attacker = TestNode::new(Store::with(&[])).await;
        attacker.members.add(server.id());
        let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut addr = server.node.addr();
        let target = addr.direct_addrs[0];
        addr.direct_addrs = vec![proxy.local_addr().unwrap()];
        let (tx, rx) = tokio::sync::oneshot::channel();
        tasks.spawn(stall_handshake(target, tx, proxy));
        let node = attacker.node.clone();
        tasks.spawn(async move {
            let _result = node.connect(addr).await;
        });
        waits.push(rx);
        attackers.push(attacker);
    }
    // Every proxy observed Retry and a subsequent server Initial. These are
    // live, address-validated transport handshakes, not held synthetic permits.
    for wait in waits {
        within(wait).await.unwrap();
    }
    assert!(server.node.connected_peers().is_empty());
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        member.node.sync(server.node.addr()),
    )
    .await
    .unwrap();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(member.store.sorted(), ["member", "server"]);
    tasks.abort_all();
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_inbound_connections_close_and_release_slots() {
    let mut config = NodeConfig::local_only(key());
    config.max_inbound = 1;
    config.inbound_sync_timeout = std::time::Duration::from_millis(200);
    let server = TestNode::with_config(Store::with(&["server"]), config).await;
    let member = TestNode::new(Store::with(&["member"])).await;
    member.members.add(server.id());
    server.members.add(member.id());
    for run_sessions in [false, true] {
        let conn = within(member.node.connect(server.node.addr()))
            .await
            .unwrap();
        if run_sessions {
            // Repeated sessions on the same connection still work before idle expiry.
            for _ in 0..3 {
                within(conn.sync()).await.unwrap();
            }
        }
        let reason = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed())
            .await
            .expect("idle connection kept its slot");
        assert!(matches!(reason, Error::Closed(_)), "{reason:?}");
        assert!(conn.is_closed());
        assert!(within(conn.sync()).await.is_err());
        // CLI and browser background rounds both dial fresh connections, so the
        // next round works after idle closure without retaining a stale connection.
        within(member.node.sync(server.node.addr())).await.unwrap();
    }
}

/// `SyncHandler::reset_stream` carries per-connection budgets across streams
/// on one accepted connection, and returning a handler error closes it.
#[tokio::test(flavor = "multi_thread")]
async fn receive_state_persists_budget_across_streams_and_closes_on_overflow() {
    use deadbolt_net::{Blob, HandlerError, PeerId, SyncHandler};

    #[derive(Default)]
    struct BudgetState {
        per_stream: usize,
        per_conn: usize,
    }

    struct Capped {
        limit: usize,
    }

    impl SyncHandler for Capped {
        type ReceiveState = BudgetState;

        fn reset_stream(&self, state: &mut BudgetState) {
            state.per_stream = 0;
        }

        async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
            Ok(Vec::new())
        }

        async fn missing_for(
            &self,
            _: PeerId,
            _: Vec<u8>,
        ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
            Ok(Box::new(std::iter::empty()))
        }

        async fn receive(
            &self,
            _: PeerId,
            entries: Vec<Blob>,
            state: &mut BudgetState,
            _: bool,
        ) -> Result<(), HandlerError> {
            state.per_stream += entries.len();
            state.per_conn += entries.len();
            if state.per_conn > self.limit {
                return Err("budget exhausted".into());
            }
            Ok(())
        }
    }

    let client = TestNode::new(Store::with(&["a", "b", "c"])).await;
    let client_id = client.id();
    let server = deadbolt_net::Node::spawn(
        NodeConfig::local_only(key()),
        Arc::new(move |id: &PeerId| *id == client_id),
        Capped { limit: 5 },
    )
    .await
    .unwrap();
    client.members.add(server.id());

    let conn = within(client.node.connect(server.addr())).await.unwrap();
    // Stream 1: 3 entries (total 3 <= 5) succeeds.
    within(conn.sync()).await.unwrap();
    // Stream 2: 3 more entries (total 6 > 5) fails and closes the connection.
    assert!(within(conn.sync()).await.is_err());
    within(conn.closed()).await;
    assert!(conn.is_closed());
    server.shutdown().await;
}

/// A key a node doesn't know may introduce itself when the node takes
/// introductions: one session, which the handler serves (it alone judges
/// what a stranger may do), untracked as a connected member, after which
/// the connection closes. One that sends more than an introduction's byte
/// budget is cut off having been read no further.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_gets_one_bounded_introduction() {
    let a = TestNode::new(Store::with(&["a1"])).await;
    a.members.take_introductions(true);
    let b = TestNode::new(Store::with(&["b1"])).await;
    b.members.add(a.id());
    let conn = within(b.node.connect(a.node.addr())).await.unwrap();
    within(conn.sync()).await.unwrap();
    assert!(a.store.calls() > 0);
    assert!(a.node.connected_peers().is_empty());
    within(conn.closed()).await;

    struct Flood;
    impl SyncHandler for Flood {
        type ReceiveState = ();
        async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
            Ok(Vec::new())
        }
        async fn missing_for(
            &self,
            _: PeerId,
            _: Vec<u8>,
        ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
            Ok(Box::new((0..64).map(|_| Ok(Blob::new(vec![7; 256 << 10])))))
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
    let members = Arc::new(Members::default());
    members.add(a.id());
    let flood = Node::spawn(NodeConfig::local_only(key()), members, Flood)
        .await
        .unwrap();
    let result = within(flood.sync(a.node.addr())).await;
    assert!(result.is_err(), "{result:?}");
    let read: usize = a
        .store
        .received
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .map(Vec::len)
        .sum();
    assert!(read <= 2 << 20, "read {read} bytes from a stranger");
    // Without introductions a stranger is refused at the gate, as before.
    a.members.take_introductions(false);
    let conn = within(b.node.connect(a.node.addr())).await;
    let refused = match conn {
        Ok(conn) => within(conn.sync()).await.map(drop),
        Err(error) => Err(error),
    };
    assert!(
        matches!(refused, Err(Error::MembershipRejected(_))),
        "{refused:?}"
    );
}
