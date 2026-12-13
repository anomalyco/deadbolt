use super::commands::ReqCtx;
use super::connection::{invalid_request, request_line};
use super::lifecycle::drain_connections;
use super::*;
use crate::client::DaemonError;
use crate::lock;
use crate::protocol::FieldInput;
use crate::protocol::PROTOCOL_VERSION;
use crate::protocol::Request;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::net::UnixStream;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

fn locked_daemon(dir: &std::path::Path) -> Arc<Daemon> {
    Daemon::new(test_paths(dir), true, crate::disk::KdfParams::DEFAULT)
}

pub(crate) fn test_paths(dir: &std::path::Path) -> Paths {
    Paths {
        data: dir.into(),
        config: dir.join("config"),
        socket: dir.join("socket"),
        lock: dir.join("lock"),
        log: dir.join("log"),
    }
}

#[tokio::test(start_paused = true)]
async fn stop_reply_precedes_shutdown_even_with_backpressure() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let (server, mut client) = UnixStream::pair().unwrap();
    server.writable().await.unwrap();
    let mut buffered = 0;
    loop {
        match server.try_write(&[0; 8192]) {
            Ok(n) => buffered += n,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("{error}"),
        }
    }
    let mut request = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Stop,
    })
    .unwrap();
    request.push(b'\n');
    client.write_all(&request).await.unwrap();
    let mut connections = JoinSet::new();
    connections.spawn(daemon.clone().handle(server, MAX_LINE));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), daemon.shutdown.notified())
            .await
            .is_err()
    );
    client.read_exact(&mut vec![0; buffered]).await.unwrap();
    tokio::time::timeout(IO_TIMEOUT, daemon.shutdown.notified())
        .await
        .unwrap();
    drain_connections(&mut connections).await;
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    assert!(matches!(
        serde_json::from_str::<Message>(&reply).unwrap(),
        Message::Ok { reply: Reply::Done }
    ));
}

#[tokio::test]
async fn a_locked_daemon_generates_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let ask = |length, symbols| {
        let daemon = daemon.clone();
        async move {
            let (server, mut client) = UnixStream::pair().unwrap();
            let mut request = serde_json::to_vec(&Request {
                v: PROTOCOL_VERSION,
                trace: None,
                profile: None,
                command: Command::Generate {
                    length,
                    symbols,
                    url: None,
                },
            })
            .unwrap();
            request.push(b'\n');
            client.write_all(&request).await.unwrap();
            daemon.handle(server, MAX_LINE).await.unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).await.unwrap();
            serde_json::from_str::<Message>(&reply).unwrap()
        }
    };
    match ask(12, false).await {
        Message::Ok {
            reply: Reply::Password { password },
        } => {
            assert_eq!(password.expose().len(), 12);
            assert!(password.expose().bytes().all(|b| b.is_ascii_alphanumeric()));
        }
        other => panic!("expected a password, got {other:?}"),
    }
    match ask(4, true).await {
        Message::Error { code, message, .. } => {
            assert_eq!(code, ErrorCode::Failed);
            assert_eq!(message, "a generated password must be 8 to 256 characters");
        }
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_drain_cancels_idle_connections() {
    let dir = tempfile::tempdir().unwrap();
    let (server, _client) = UnixStream::pair().unwrap();
    let mut connections = JoinSet::new();
    connections.spawn(locked_daemon(dir.path()).handle(server, MAX_LINE));
    let start = Instant::now();
    drain_connections(&mut connections).await;
    assert!(connections.is_empty());
    assert!(start.elapsed() < IO_TIMEOUT);
}

#[tokio::test]
async fn oversized_requests_finish_writing_and_receive_a_clean_error() {
    for newline in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let daemon = locked_daemon(dir.path());
        let (server, mut client) = UnixStream::pair().unwrap();
        let exchange = async {
            tokio::join!(daemon.handle(server, 64), async {
                // More than the socket buffer: replying early breaks this write.
                for _ in 0..128 {
                    client.write_all(&[b'x'; 8192]).await.unwrap();
                }
                if newline {
                    client.write_all(b"\n").await.unwrap();
                } else {
                    client.shutdown().await.unwrap();
                }
                let mut reply = String::new();
                client.read_to_string(&mut reply).await.unwrap();
                match serde_json::from_str::<Message>(&reply).unwrap() {
                    Message::Error { code, message, .. } => {
                        assert!(matches!(code, ErrorCode::Failed));
                        assert_eq!(message, "request too large");
                    }
                    _ => panic!("expected an oversized-request error"),
                }
            })
        };
        let (handled, ()) = tokio::time::timeout(IO_TIMEOUT, exchange).await.unwrap();
        handled.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn stop_notifies_shutdown_when_the_client_cannot_receive_its_reply() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let (server, mut client) = UnixStream::pair().unwrap();
    let mut request = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Stop,
    })
    .unwrap();
    request.push(b'\n');
    client.write_all(&request).await.unwrap();
    drop(client);
    assert!(daemon.clone().handle(server, MAX_LINE).await.is_err());
    tokio::time::timeout(Duration::from_secs(1), daemon.shutdown.notified())
        .await
        .unwrap();
}

#[tokio::test]
async fn ambiguous_append_closes_the_gate_and_cannot_be_reopened_by_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let (mut loaded, fault) = session::tests::fault_store(dir.path(), [7; 32]);
    let id = loaded.create_vault("personal").unwrap();
    let (peer, consent) = session::tests::peer(8, &id, &loaded.id);
    loaded
        .update(id, |v, a| {
            v.add(a, peer.device_id(), peer.kem_public(), consent)?;
            Ok(v.card(a, peer.device_id(), peer.net_public(), "peer")?)
        })
        .unwrap();
    let members = daemon.members.clone();
    let node = Node::spawn(
        NodeConfig::local_only(loaded.node_key()),
        Arc::new(move |id: &PeerId| members.read().unwrap().contains(id)),
        sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    let mut session = Session::new(loaded, node.clone(), daemon.next_epoch());
    let background = tokio::spawn(std::future::pending::<()>());
    let aborted = background.abort_handle();
    session.sync_task = Some(AbortOnDrop(background));
    daemon.refresh(&session);
    *daemon.session.lock().unwrap() = Some(session);
    daemon.ready.send_replace(true);
    let peer_node = Node::spawn(
        NodeConfig::local_only(session::node_key(&[8; 32])),
        Arc::new(|_: &PeerId| true),
        sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    // Dial out so the tracked connection is installed on the exact node
    // whose membership is revoked below, without waiting for the accept task.
    let conn = node.connect(peer_node.addr()).await.unwrap();
    let frames = daemon.with(|s| Ok(s.vault(&id).frames().count())).unwrap();
    assert!(
        node.connected_peers()
            .contains(peer.net_public().as_bytes())
    );
    fault.store(1, Ordering::SeqCst);
    let error = daemon
        .with(|s| s.update(id, |v, key| Ok(v.remove(key, peer.device_id())?)))
        .unwrap_err();
    assert!(error.to_string().contains("commit outcome is uncertain"));
    assert!(daemon.members.read().unwrap().is_empty());
    assert!(node.connected_peers().is_empty());
    assert!(!*daemon.ready.borrow());
    assert!(!daemon.status().unlocked);
    assert!(daemon.status().vaults.is_empty());
    assert!(daemon.with(|s| Ok(s.vault_infos())).is_err());
    assert!(daemon.with_data(|_| Ok(())).is_err());
    assert!(
        daemon
            .with(|_| {
                daemon.ready.send_replace(true);
                Ok(())
            })
            .is_err()
    );
    assert!(!*daemon.ready.borrow());
    assert!(daemon.wait_ready().await.is_err());
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        daemon.unlock(zeroize::Zeroizing::new("wrong".into()), Some(0)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(wrong_passphrase(&error));
    assert!(!daemon.status().unlocked);
    assert!(daemon.session.lock().unwrap().is_none());
    assert!(daemon.members.read().unwrap().is_empty());
    // A failed authentication discarded the old handle, not quarantine's
    // protection. A later normal Unlock must authenticate and replay.
    daemon
        .unlock(zeroize::Zeroizing::new("test".into()), Some(0))
        .await
        .unwrap();
    daemon
        .with(|s| {
            assert!(!s.vault(&id).is_member(&peer.device_id()));
            assert_eq!(s.vault(&id).frames().count(), frames + 1);
            Ok(())
        })
        .unwrap();
    tokio::task::yield_now().await;
    assert!(aborted.is_finished());
    conn.close();
    daemon.lock().await;
    peer_node.shutdown().await;
    let reopened = Loaded::open(dir.path(), b"test").unwrap();
    assert!(!reopened.vault(&id).is_member(&peer.device_id()));
}

#[tokio::test]
async fn quarantine_unlock_authenticates_and_replays_without_a_separate_lock() {
    for biometric in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let daemon = locked_daemon(dir.path());
        let (mut loaded, fault) = session::tests::fault_store(dir.path(), [7; 32]);
        let id = loaded.create_vault("personal").unwrap();
        let key = crate::disk::generate_biometric_key().unwrap();
        loaded
            .store
            .set_biometric(&key, &make_valid_biometric_token(session::now()))
            .unwrap();
        let node = Node::spawn(
            NodeConfig::local_only(loaded.node_key()),
            Arc::new(|_: &PeerId| false),
            sync::Handler(daemon.clone()),
        )
        .await
        .unwrap();
        let frames = loaded.vault(&id).frames().count();
        *daemon.session.lock().unwrap() = Some(Session::new(loaded, node, daemon.next_epoch()));
        fault.store(1, Ordering::SeqCst);
        assert!(
            daemon
                .with(|s| s.update(id, |v, key| Ok(v.rename(key, "committed")?)))
                .is_err()
        );
        assert!(!daemon.status().unlocked);
        if biometric {
            crate::config::set_touch_id(&daemon.paths.config, true).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let called = calls.clone();
            let key = *key;
            *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
                assert!(!cancel.is_cancelled());
                called.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(key))
            }));
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    daemon.unlock_biometric_with_reason(Some(0), "test recovery")
                )
                .await
                .unwrap()
                .unwrap()
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        } else {
            // Concurrent explicit unlocks serialize teardown/open. Neither
            // may reopen the poisoned handle or duplicate the logged edit.
            let (a, b) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    daemon.unlock(Zeroizing::new("test".into()), Some(0)),
                    daemon.unlock(Zeroizing::new("test".into()), Some(0))
                )
            })
            .await
            .unwrap();
            a.unwrap();
            b.unwrap();
        }
        daemon
            .with(|s| {
                assert_eq!(s.vault(&id).name(), "committed");
                assert_eq!(s.vault(&id).frames().count(), frames + 1);
                Ok(())
            })
            .unwrap();
        daemon.lock().await;
        assert!(daemon.session.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn quarantine_explicit_lock_still_closes_the_failed_handle() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let (mut loaded, fault) = session::tests::fault_store(dir.path(), [7; 32]);
    let id = loaded.create_vault("personal").unwrap();
    let node = Node::spawn(
        NodeConfig::local_only(loaded.node_key()),
        Arc::new(|_: &PeerId| false),
        sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    *daemon.session.lock().unwrap() = Some(Session::new(loaded, node, daemon.next_epoch()));
    fault.store(1, Ordering::SeqCst);
    assert!(
        daemon
            .with(|s| s.update(id, |v, key| Ok(v.rename(key, "committed")?)))
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(5), daemon.lock())
        .await
        .unwrap();
    assert!(daemon.session.lock().unwrap().is_none());
    let loaded = Loaded::open(dir.path(), b"test").unwrap();
    assert_eq!(loaded.vault(&id).name(), "committed");
}

#[tokio::test]
async fn locking_wakes_membership_waiters_with_the_locked_error() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = locked_daemon(dir.path());
    let loaded = Loaded::setup(
        dir.path(),
        b"test",
        "device",
        crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let node = Node::spawn(
        NodeConfig::local_only(loaded.node_key()),
        Arc::new(|_: &PeerId| false),
        sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    *daemon.session.lock().unwrap() = Some(Session::new(loaded, node, daemon.next_epoch()));
    tokio::time::pause();
    let (error, ()) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(2), daemon.wait_ready())
                .await
                .unwrap()
                .unwrap_err()
        },
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            daemon.lock().await;
        }
    );
    let error = error.downcast::<DaemonError>().unwrap();
    assert!(matches!(error.code, ErrorCode::Locked));
    assert_eq!(error.message, "locked: run `deadbolt unlock`");
}

#[test]
fn invalid_requests_are_described_without_their_values() {
    let line = r#"{"v":4,"cmd":"import","export":"hunter2","apply":"hunter2"}"#;
    let error = serde_json::from_str::<Request>(line).unwrap_err();
    assert!(error.to_string().contains("hunter2"), "serde quotes values");
    let message = invalid_request(&error).to_string();
    assert!(!message.contains("hunter2"), "{message}");
    assert!(
        message.starts_with("invalid request: not a request"),
        "{message}"
    );
}

#[tokio::test]
async fn line_limit_preserves_answers_and_rejects_unterminated_oversize() {
    let mut read = BufReader::new(&b"request\nyes\n"[..]);
    assert_eq!(
        request_line(&mut read, 7)
            .await
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("request")
    );
    assert_eq!(
        request_line(&mut read, 7)
            .await
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("yes")
    );
    let mut read = BufReader::new(&b"1234567890123456"[..]);
    assert!(request_line(&mut read, 7).await.is_err());
    let mut rest = String::new();
    read.read_to_string(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    let mut read = BufReader::new(&b"1234567890123456\nyes\n"[..]);
    assert!(request_line(&mut read, 7).await.is_err());
    assert_eq!(
        request_line(&mut read, 7)
            .await
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("yes")
    );
}

#[tokio::test]
async fn local_item_commands_work_immediately_after_unlock_with_offline_peers() {
    let dir = tempfile::tempdir().unwrap();
    let key = [51; 32];
    let store = crate::disk::init_with_params(
        dir.path(),
        b"test",
        &key,
        crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    drop(store);
    let mut loaded = Loaded::open(dir.path(), b"test").unwrap();
    let id = loaded.create_vault("personal").unwrap();
    let (offline, consent) = session::tests::peer(52, &id, &loaded.id);
    loaded
        .update(id, |v, a| {
            Ok(v.add(a, offline.device_id(), offline.kem_public(), consent)?)
        })
        .unwrap();
    drop(loaded);
    let loaded = Loaded::open(dir.path(), b"test").unwrap();
    let daemon = locked_daemon(dir.path());
    let node = Node::spawn(
        NodeConfig::local_only(key),
        Arc::new(|_: &PeerId| false),
        sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    *daemon.session.lock().unwrap() = Some(Session::new(loaded, node, daemon.next_epoch()));
    // No startup task can open readiness: any local wait/gate is a regression.
    let (socket, _client) = UnixStream::pair().unwrap();
    let (_, write) = socket.into_split();
    let conv = Conversation {
        write: tokio::sync::Mutex::new(write),
        answers: tokio::sync::Mutex::new(mpsc::channel(1).1),
        closed: watch::channel(false).1,
    };
    let fields = || {
        vec![
            FieldInput {
                name: "password".into(),
                kind: None,
                value: "offline-value".into(),
            },
            FieldInput {
                name: "notes".into(),
                kind: None,
                value: "offline note".into(),
            },
        ]
    };
    let commands = vec![
        Command::ItemNew {
            vault: None,
            kind: "login".into(),
            name: Some("offline-login".into()),
            fields: fields(),
            favorite: false,
            tags: Vec::new(),
        },
        Command::ItemGet {
            vault: None,
            query: vec!["offline-login".into()],
            otp: false,
            ssh_private: false,
            files: Vec::new(),
            deleted: false,
        },
        Command::ItemList {
            vault: None,
            query: vec![],
            kind: None,
            deleted: false,
            tags: Vec::new(),
            favorites: false,
        },
        Command::ItemSet {
            vault: None,
            query: vec!["offline-login".into()],
            fields: fields(),
            name: None,
            unset: Vec::new(),
            favorite: None,
            add_tags: Vec::new(),
            remove_tags: Vec::new(),
        },
        Command::ItemUnset {
            vault: None,
            query: vec!["offline-login".into()],
            field: "notes".into(),
        },
        Command::Import {
            vault: None,
            export: "name,password\nimported,offline-import\n"
                .to_string()
                .into(),
            files: Vec::new(),
            apply: true,
            by_vault: false,
        },
        Command::ItemRemove {
            vault: None,
            query: vec!["offline-login".into()],
        },
        Command::ItemRestore {
            vault: None,
            query: vec!["offline-login".into()],
        },
    ];
    for command in commands {
        tokio::time::timeout(
            Duration::from_secs(2),
            daemon.clone().run(command, &ReqCtx::for_tests(&conv)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!*daemon.ready.borrow());
    }
    assert!(
        daemon.with_data(|_| Ok(())).is_err(),
        "invitations must still wait"
    );
    tokio::time::pause();
    let (waited, ()) = tokio::join!(daemon.wait_ready(), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        daemon.ready.send_replace(true);
    });
    waited.unwrap();
    daemon.with_data(|_| Ok(())).unwrap();
    daemon.ready.send_replace(false);
    let start = tokio::time::Instant::now();
    assert_eq!(
        daemon.wait_ready().await.unwrap_err().to_string(),
        "waiting for membership sync"
    );
    assert!(start.elapsed() >= sync::STARTUP_TIMEOUT);
    // Tokio's timer wheel rounds deadlines to millisecond ticks.
    assert!(start.elapsed() <= sync::STARTUP_TIMEOUT + Duration::from_millis(1));
    daemon.lock().await;
}

fn make_valid_biometric_token(now_secs: u64) -> Vec<u8> {
    let mut token = Vec::new();
    token.extend_from_slice(biometric::MAGIC);
    token.push(1); // version
    token.push(1); // FLAG_BIOMETRY_CURRENT_SET
    token.extend_from_slice(&now_secs.to_le_bytes());
    token.extend_from_slice(b"payload");
    token
}

fn pending_kits(loaded: &mut Loaded) {
    let (id, kit) = loaded.create_vault_with_kit("migrated").unwrap();
    let kits = vec![crate::protocol::MigratedVault {
        vault: loaded.vault_info(&id),
        items: 0,
        recovery_kit: kit.into(),
    }];
    session::set_json(loaded.store(), upgrade::PENDING_KITS, &kits).unwrap();
}

#[tokio::test]
async fn touch_id_cannot_unlock_or_extend_a_session_with_pending_kits() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let mut loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    pending_kits(&mut loaded);
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded
        .store
        .set_biometric(&bio_key, &make_valid_biometric_token(session::now()))
        .unwrap();
    drop(loaded);
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    let key_copy = *bio_key;
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| Ok(Zeroizing::new(key_copy))));
    let changes = daemon.watchers.subscribe(false);
    let error = daemon.unlock_biometric(None).await.unwrap_err();
    assert_eq!(crate::client::code(&error), Some(ErrorCode::Locked));
    assert!(!daemon.status().unlocked);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), changes.next())
            .await
            .is_err()
    );
    assert_eq!(
        daemon
            .unlock(Zeroizing::new("test".into()), None)
            .await
            .unwrap()
            .len(),
        1
    );
    let error = daemon.unlock_biometric(None).await.unwrap_err();
    assert_eq!(crate::client::code(&error), Some(ErrorCode::Locked));
    let error = daemon
        .run_biometric_leader(
            biometric::SlotMode::Biometry,
            Some(biometric::MAX_AGE_SECS),
            None,
            "test",
            biometric::CancelHandle::new(),
            *daemon.interrupts.borrow(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(crate::client::code(&error), Some(ErrorCode::Locked));
    daemon.lock().await;
}

#[tokio::test]
async fn a_failed_kit_reply_relocks_and_keeps_the_kits_for_the_next_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let mut loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    pending_kits(&mut loaded);
    drop(loaded);
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    let (server, mut client) = UnixStream::pair().unwrap();
    let mut request = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Unlock {
            passphrase: "test".to_string().into(),
            timeout_secs: None,
        },
    })
    .unwrap();
    request.push(b'\n');
    client.write_all(&request).await.unwrap();
    drop(client);
    assert!(daemon.clone().handle(server, MAX_LINE).await.is_err());
    assert!(!daemon.status().unlocked);
    let loaded = Loaded::open(dir.path(), b"test").unwrap();
    assert_eq!(upgrade::pending(&loaded).unwrap().len(), 1);
    drop(loaded);
    assert_eq!(
        daemon
            .unlock(Zeroizing::new("test".into()), None)
            .await
            .unwrap()
            .len(),
        1
    );
    daemon.lock().await;
}

/// The other side of the same rule: the client reads its reply and hangs
/// up, as a CLI does, so delivery stands. The kits it was handed must not
/// come back with a re-lock (macOS reports the close that follows as
/// ENOTCONN, which isn't a failed delivery).
#[tokio::test]
async fn a_reply_the_client_read_is_delivered_even_if_it_hangs_up_first() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let mut loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    pending_kits(&mut loaded);
    drop(loaded);
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    let (server, client) = UnixStream::pair().unwrap();
    let mut request = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Unlock {
            passphrase: deadbolt_proto::daemon::Secret::new("test"),
            timeout_secs: None,
        },
    })
    .unwrap();
    request.push(b'\n');
    // The client is already reading when the reply lands, and drops the
    // socket as soon as it has it.
    let reader = tokio::spawn(async move {
        let mut client = BufReader::new(client);
        client.get_mut().write_all(&request).await.unwrap();
        let mut line = String::new();
        client.read_line(&mut line).await.unwrap();
        line
    });
    daemon.clone().handle(server, MAX_LINE).await.unwrap();
    let line = reader.await.unwrap();
    let Message::Ok { reply } = serde_json::from_str(&line).unwrap() else {
        panic!("not a reply: {line}");
    };
    assert!(
        matches!(&reply, Reply::Unlocked { migrated } if migrated.len() == 1),
        "{reply:?}"
    );
    // Delivered: the daemon stays unlocked, and the kits are gone for good.
    assert!(daemon.status().unlocked);
    assert!(
        daemon
            .with(|s| Ok(upgrade::pending(s)?.is_empty()))
            .unwrap()
    );
}

#[tokio::test]
async fn touch_id_set_off_clears_slot_and_updates_status() {
    let dir = tempfile::tempdir().unwrap();
    let loaded = Loaded::setup(
        dir.path(),
        b"test",
        "device",
        crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let now = session::now();
    let token = make_valid_biometric_token(now);
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded.store.set_biometric(&bio_key, &token).unwrap();
    drop(loaded);

    let daemon = locked_daemon(dir.path());
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();

    // While another handle holds the sealed store open, `daemon.status()` still
    // reports `touch_id_ready = true` from in-memory metadata without
    // opening the store or hitting `Error::InUse`.
    let held = crate::disk::unlock(dir.path(), b"test").unwrap();
    let before = daemon.status();
    assert!(before.touch_id_available);
    assert!(before.touch_id_enabled);
    assert!(before.touch_id_ready);
    assert!(!before.touch_id_reset);
    drop(held);

    daemon.set_touch_id(false).await.unwrap();
    assert!(!Config::load(&daemon.paths.config).unwrap().touch_id());
    assert!(crate::disk::biometric_token(dir.path()).unwrap().is_none());
    let st = daemon.status();
    assert!(st.touch_id_available);
    assert!(!st.touch_id_enabled);
    assert!(!st.touch_id_ready);
    assert!(!st.touch_id_reset);
}

/// Settings are written to `config.toml` and a new idle timeout applies to
/// the open vault at once; a status says what the file says.
#[tokio::test]
async fn settings_set_writes_config_and_applies_the_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    daemon
        .setup(Zeroizing::new("test".to_string()), "laptop".into())
        .await
        .unwrap();

    daemon
        .set_settings(crate::config::SettingsPatch {
            unlock_timeout_secs: Some(3600),
            lock_on_sleep: Some(false),
            lock_on_screen_lock: Some(false),
            clipboard_clear_secs: Some(90),
            ..Default::default()
        })
        .await
        .unwrap();
    let cfg = Config::load(&daemon.paths.config).unwrap();
    assert_eq!(
        cfg.unlock_timeout().unwrap(),
        Some(Duration::from_secs(3600))
    );
    assert!(!cfg.lock_on_sleep());
    assert!(!cfg.lock_on_screen_lock());
    assert_eq!(cfg.clipboard_clear_secs(), 90);
    let st = daemon.status();
    assert_eq!(st.unlock_timeout_secs, Some(3600));
    assert!(!st.lock_on_sleep);
    assert!(!st.lock_on_screen_lock);
    assert_eq!(st.clipboard_clear_secs, 90);
    let locks = st.locks_in_secs.unwrap();
    assert!(locks <= 3600 && locks > 3500, "{locks}");

    // Never applies at once too; changing nothing, or a time out of bounds,
    // is refused.
    daemon
        .set_settings(crate::config::SettingsPatch {
            unlock_timeout_secs: Some(0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(daemon.status().unlock_timeout_secs, None);
    assert_eq!(daemon.status().locks_in_secs, None);
    assert!(
        daemon
            .set_settings(crate::config::SettingsPatch::default())
            .await
            .is_err()
    );
    assert!(
        daemon
            .set_settings(crate::config::SettingsPatch {
                clipboard_clear_secs: Some(1),
                ..Default::default()
            })
            .await
            .is_err()
    );
    // A timeout past a year is refused, and never reaches the file.
    assert!(
        daemon
            .set_settings(crate::config::SettingsPatch {
                unlock_timeout_secs: Some(crate::config::UNLOCK_TIMEOUT_MAX_SECS + 1),
                ..Default::default()
            })
            .await
            .is_err()
    );
    assert_eq!(
        Config::load(&daemon.paths.config)
            .unwrap()
            .unlock_timeout()
            .unwrap(),
        None
    );
    assert_eq!(
        Config::load(&daemon.paths.config)
            .unwrap()
            .clipboard_clear_secs(),
        90
    );

    // Pre-validation rejects DeviceSession + lock_on_screen_lock = false before
    // touching any biometric slot or config.
    let err = daemon
        .set_settings(crate::config::SettingsPatch {
            unlock_method: Some(crate::protocol::UnlockMethod::DeviceSession),
            lock_on_screen_lock: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("lock on screen lock"),
        "unexpected error: {err:#}"
    );
    assert!(!daemon.status().quick_unlock_ready);

    // Re-enabling lock_on_screen_lock while the screen is already locked locks immediately.
    daemon
        .screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    daemon
        .set_settings(crate::config::SettingsPatch {
            lock_on_screen_lock: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !daemon.status().unlocked,
        "enabling lock_on_screen_lock while screen is locked must lock at once"
    );
}

/// A locked or quarantined vault can't have its own lock weakened from
/// Settings: the change waits for an unlock, so the idle timeout and
/// lock-on-sleep still guard it.
#[tokio::test]
async fn locked_settings_changes_are_refused_without_writing_config() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    crate::config::set_settings(
        &daemon.paths.config,
        crate::config::SettingsPatch {
            unlock_timeout_secs: Some(8 * 3600),
            lock_on_sleep: Some(true),
            lock_on_screen_lock: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let error = daemon
        .set_settings(crate::config::SettingsPatch {
            unlock_timeout_secs: Some(0),
            lock_on_sleep: Some(false),
            lock_on_screen_lock: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(crate::client::code(&error), Some(ErrorCode::Locked));

    let cfg = Config::load(&daemon.paths.config).unwrap();
    assert_eq!(
        cfg.unlock_timeout().unwrap(),
        Some(Duration::from_secs(8 * 3600)),
        "the file keeps the timeout the lock was taken under"
    );
    assert!(cfg.lock_on_sleep(), "and lock-on-sleep");
    assert!(cfg.lock_on_screen_lock(), "and lock-on-screen-lock");
}

/// Turning Touch ID off wipes the enrolled slot before it touches
/// config.toml: a file that can't be parsed or written can't leave a key
/// that unlocks the vault live on disk.
#[tokio::test]
async fn touch_id_off_clears_the_slot_even_when_config_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let now = session::now();
    let token = make_valid_biometric_token(now);
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded.store.set_biometric(&bio_key, &token).unwrap();
    drop(loaded);

    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    // A value the file can hold but Config refuses: every update fails.
    std::fs::write(&daemon.paths.config, "touch_id = \"yes\"\n").unwrap();

    assert!(
        daemon.set_touch_id(false).await.is_err(),
        "the config write fails"
    );
    assert!(
        crate::disk::biometric_token(dir.path()).unwrap().is_none(),
        "the enrolled slot is gone anyway"
    );
    assert!(!daemon.biometric_was_enrolled.load(Ordering::SeqCst));
    assert!(lock(&daemon.biometric_slot).is_none());
}

#[tokio::test]
async fn touch_id_coalesces_overlapping_requests_and_cancels_on_passphrase_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let now = session::now();
    let token = make_valid_biometric_token(now);
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded.store.set_biometric(&bio_key, &token).unwrap();
    drop(loaded);

    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();

    // 1. Two overlapping `unlock_biometric` calls coalesce onto one unseal invocation.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_hook = calls.clone();
    let key_copy = *bio_key;
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_cancel| {
        calls_for_hook.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        Ok(Zeroizing::new(key_copy))
    }));

    let a1 = daemon.clone();
    let a2 = daemon.clone();
    let (r1, r2) = tokio::join!(a1.unlock_biometric(None), a2.unlock_biometric(None));
    r1.unwrap();
    r2.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(daemon.status().unlocked);
    daemon.lock().await;

    // 2. A cancelled prompt sets a short cooldown so an immediate retry is
    // rejected without invoking the helper again.
    let cancel_calls = Arc::new(AtomicUsize::new(0));
    let cancel_calls_hook = cancel_calls.clone();
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_cancel| {
        cancel_calls_hook.fetch_add(1, Ordering::SeqCst);
        Err(biometric::UnlockError::Cancelled)
    }));
    assert!(daemon.unlock_biometric(None).await.is_err());
    assert!(daemon.unlock_biometric(None).await.is_err());
    assert_eq!(cancel_calls.load(Ordering::SeqCst), 1);

    // 3. Programmatic cancellation (e.g. `lock()`) does not arm the user-cancel
    // cooldown, so the next `unlock_biometric` call runs immediately.
    *daemon.biometric_cooldown_until.lock().unwrap() = None;
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
        while !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(biometric::UnlockError::Cancelled)
    }));
    let bio_daemon = daemon.clone();
    let bio_task = tokio::spawn(async move { bio_daemon.unlock_biometric(None).await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    daemon.lock().await;
    assert!(bio_task.await.unwrap().is_err());
    assert!(
        daemon.biometric_cooldown_until.lock().unwrap().is_none(),
        "programmatic cancel must not set user-cancel cooldown"
    );

    // 4. An `Invalidated` error from a cancelled flight (or when the stored token
    // no longer matches the unsealed token) must not wipe the current slot.
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
        cancel.cancel();
        Err(biometric::UnlockError::Invalidated("stale flight".into()))
    }));
    assert!(daemon.unlock_biometric(None).await.is_err());
    assert!(
        crate::disk::biometric_token(dir.path()).unwrap().is_some(),
        "cancelled flight must not clear biometric slot"
    );
    assert!(daemon.status().touch_id_ready);
    assert!(!daemon.status().touch_id_reset);

    // 5. A passphrase unlock cancels an in-flight biometric prompt and clears cooldown.
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
        while !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(biometric::UnlockError::Cancelled)
    }));
    let bio_daemon = daemon.clone();
    let bio_task = tokio::spawn(async move { bio_daemon.unlock_biometric(None).await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    daemon
        .unlock(Zeroizing::new("test".into()), None)
        .await
        .unwrap();
    assert!(bio_task.await.unwrap().is_err());
    assert!(daemon.status().unlocked);
    daemon.lock().await;

    // 6. A genuine `Invalidated` error clears the matching slot and marks
    // `touch_id_reset = true`, whereas a fresh store with `touch_id = true`
    // that has never enrolled has `touch_id_reset = false`.
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_cancel| {
        Err(biometric::UnlockError::Invalidated(
            "biometry changed".into(),
        ))
    }));
    assert!(daemon.unlock_biometric(None).await.is_err());
    let reset_st = daemon.status();
    assert!(reset_st.touch_id_enabled);
    assert!(!reset_st.touch_id_ready);
    assert!(reset_st.touch_id_reset);

    let never_dir = tempfile::tempdir().unwrap();
    drop(Loaded::setup(never_dir.path(), b"test", "device", fast).unwrap());
    let never_daemon = Daemon::new(test_paths(never_dir.path()), true, fast);
    *never_daemon.touch_id_available_override.lock().unwrap() = Some(true);
    crate::config::set_touch_id(&never_daemon.paths.config, true).unwrap();
    let never_st = never_daemon.status();
    assert!(never_st.touch_id_enabled);
    assert!(!never_st.touch_id_ready);
    assert!(
        !never_st.touch_id_reset,
        "never-enrolled store must not report touch_id_reset"
    );
}

/// Unlocking (locked or not) and the proof for pairing share one backoff:
/// past five wrong passphrases even the right one waits, `rate-limited`.
#[tokio::test]
async fn every_passphrase_check_shares_one_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    let pass = |text: &str| Zeroizing::new(text.to_string());
    daemon.setup(pass("test"), "laptop".into()).await.unwrap();
    daemon.lock().await;
    for _ in 1..guesses::FREE_FAILURES {
        let error = daemon.unlock(pass("wrong"), None).await.unwrap_err();
        assert!(wrong_passphrase(&error), "{error:#}");
    }
    // A right one resets the count.
    daemon.unlock(pass("test"), Some(60)).await.unwrap();
    // Wrong ones while unlocked (asking for a longer timeout) count
    // too, and so do locked ones.
    for _ in 0..3 {
        let error = daemon.unlock(pass("wrong"), Some(0)).await.unwrap_err();
        assert!(wrong_passphrase(&error), "{error:#}");
    }
    daemon.lock().await;
    for _ in 0..2 {
        assert!(daemon.unlock(pass("wrong"), None).await.is_err());
    }
    let error = daemon.unlock(pass("test"), None).await.unwrap_err();
    assert_eq!(crate::client::code(&error), Some(ErrorCode::RateLimited));
    assert_eq!(
        error.to_string(),
        "Too many wrong passphrases. Try again in 30 s."
    );
    assert!(!daemon.status().unlocked);
}

/// Unlocking while unlocked may shorten the idle timeout as it is; a
/// longer one, or never, takes the right passphrase or a Touch ID prompt.
/// And a passphrase that doesn't open the store never cancels a prompt.
#[tokio::test]
async fn an_unverified_unlock_only_shortens_the_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let token = make_valid_biometric_token(session::now());
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded.store.set_biometric(&bio_key, &token).unwrap();
    drop(loaded);
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();

    let prompts = Arc::new(AtomicUsize::new(0));
    let finger = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let key = *bio_key;
    let (counted, touched) = (prompts.clone(), finger.clone());
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_cancel| {
        counted.fetch_add(1, Ordering::SeqCst);
        if touched.load(Ordering::SeqCst) {
            Ok(Zeroizing::new(key))
        } else {
            Err(biometric::UnlockError::Cancelled)
        }
    }));
    let timeout = || daemon.idle.lock().unwrap().timeout.map(|t| t.as_secs());
    let pass = |text: &str| Zeroizing::new(text.to_string());

    daemon.unlock_biometric(Some(3600)).await.unwrap();
    assert_eq!((prompts.load(Ordering::SeqCst), timeout()), (1, Some(3600)));

    daemon.unlock(pass("wrong"), Some(600)).await.unwrap();
    assert_eq!(timeout(), Some(600));
    for longer in [Some(7200), Some(0)] {
        let error = daemon.unlock(pass("wrong"), longer).await.unwrap_err();
        assert!(error.to_string().contains("wrong passphrase"), "{error}");
        assert_eq!(timeout(), Some(600));
    }
    daemon.unlock(pass("test"), Some(7200)).await.unwrap();
    assert_eq!(timeout(), Some(7200));
    daemon.unlock(pass("test"), Some(0)).await.unwrap();
    assert_eq!(timeout(), None);

    daemon.unlock_biometric(Some(60)).await.unwrap();
    assert_eq!((prompts.load(Ordering::SeqCst), timeout()), (1, Some(60)));
    finger.store(false, Ordering::SeqCst);
    assert!(daemon.unlock_biometric(Some(0)).await.is_err());
    assert_eq!((prompts.load(Ordering::SeqCst), timeout()), (2, Some(60)));
    *daemon.biometric_cooldown_until.lock().unwrap() = None;
    finger.store(true, Ordering::SeqCst);
    daemon.unlock_biometric(Some(0)).await.unwrap();
    assert_eq!((prompts.load(Ordering::SeqCst), timeout()), (3, None));
    assert!(daemon.status().unlocked);

    daemon.lock().await;
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = release.clone();
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
        loop {
            if cancel.is_cancelled() {
                return Err(biometric::UnlockError::Cancelled);
            }
            if released.load(Ordering::SeqCst) {
                return Ok(Zeroizing::new(key));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }));
    let bio_daemon = daemon.clone();
    let bio_task = tokio::spawn(async move { bio_daemon.unlock_biometric(None).await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(daemon.unlock(pass("wrong"), None).await.is_err());
    release.store(true, Ordering::SeqCst);
    bio_task.await.unwrap().unwrap();
    assert!(daemon.status().unlocked);
    daemon.lock().await;
}

/// An event that arrived before a lock and a fresh unlock must not lock the
/// session open by the time it gets `transition`.
#[tokio::test]
async fn a_stale_system_event_does_not_lock_a_newer_session() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    drop(Loaded::setup(dir.path(), b"test", "device", fast).unwrap());
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    daemon
        .unlock(Zeroizing::new("test".into()), None)
        .await
        .unwrap();
    // The sleep or screen-lock event arrives with this session open.
    let epoch = session_epoch(&daemon);
    // While it waits for `transition`, a lock and a fresh unlock go by.
    daemon.lock().await;
    daemon
        .unlock(Zeroizing::new("test".into()), None)
        .await
        .unwrap();
    daemon.lock_if_epoch(epoch).await;
    assert!(
        daemon.status().unlocked,
        "a stale event must not destroy a newer session"
    );
    // A sleep that ended across the same lock and unlock must not move the
    // newer session's deadline either.
    daemon.set_timeout(Some(3_600)).unwrap();
    let deadline = lock(&daemon.idle).deadline;
    daemon.advance_idle(Duration::from_secs(3_600), epoch);
    assert_eq!(
        lock(&daemon.idle).deadline,
        deadline,
        "a stale sleep must not shorten a newer session"
    );
    // With no lock in between, the same event locks the session it saw.
    let epoch = session_epoch(&daemon);
    daemon.lock_if_epoch(epoch).await;
    assert!(!daemon.status().unlocked);
}

fn session_epoch(daemon: &Daemon) -> u64 {
    lock(&daemon.session)
        .as_ref()
        .map_or(0, |session| session.epoch)
}

fn waiters(daemon: &Daemon) -> usize {
    lock(&daemon.biometric_flight)
        .as_ref()
        .map_or(0, |flight| flight.waiters.load(Ordering::SeqCst))
}

fn flight_cancelled(daemon: &Daemon) -> bool {
    lock(&daemon.biometric_flight)
        .as_ref()
        .is_none_or(|flight| flight.cancel.is_cancelled())
}

async fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ready() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A caller that hangs up must not end a prompt another caller is still
/// waiting on: the leader is its own task, and only the last waiter leaving
/// before the store opens may cancel it.
#[tokio::test]
async fn a_disconnected_leader_caller_does_not_cancel_a_coalesced_waiter() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let now = session::now();
    let token = make_valid_biometric_token(now);
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    loaded.store.set_biometric(&bio_key, &token).unwrap();
    drop(loaded);

    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();

    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let (entered_hook, release_hook) = (entered.clone(), release.clone());
    let key_copy = *bio_key;
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
        entered_hook.store(true, Ordering::SeqCst);
        while !cancel.is_cancelled() && !release_hook.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        if cancel.is_cancelled() {
            return Err(biometric::UnlockError::Cancelled);
        }
        Ok(Zeroizing::new(key_copy))
    }));

    // The first caller starts the prompt, and hangs up while it is up.
    let first = daemon.clone();
    let leader =
        tokio::spawn(async move { first.unlock_biometric_with_reason(None, "test").await });
    wait_until(|| entered.load(Ordering::SeqCst)).await;
    // A second caller joins the same prompt.
    let second = daemon.clone();
    let waiter =
        tokio::spawn(async move { second.unlock_biometric_with_reason(None, "test").await });
    wait_until(|| waiters(&daemon) == 2).await;
    leader.abort();
    assert!(leader.await.is_err(), "the first caller was aborted");
    // One waiter is left, so the prompt must still be up.
    assert_eq!(waiters(&daemon), 1);
    assert!(!flight_cancelled(&daemon), "a live waiter keeps the prompt");
    release.store(true, Ordering::SeqCst);
    assert!(
        !waiter.await.unwrap().unwrap(),
        "a joined caller never leads"
    );
    assert!(daemon.status().unlocked);
    assert!(
        lock(&daemon.biometric_flight).is_none(),
        "the ended flight is forgotten"
    );
    daemon.lock().await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn device_session_enforces_lock_on_sleep_and_never_claims_passkey_uv() {
    let cap = biometric::refresh_status();
    if !cap.is_session_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    daemon
        .setup(Zeroizing::new("test".to_string()), "studio".into())
        .await
        .unwrap();

    if let Err(err) = daemon
        .set_settings(crate::config::SettingsPatch {
            unlock_method: Some(crate::protocol::UnlockMethod::DeviceSession),
            ..Default::default()
        })
        .await
    {
        if err.to_string().contains("not available") || err.to_string().contains("unavailable") {
            return;
        }
        panic!("unexpected DeviceSession setup failure: {err:#}");
    }

    let st = daemon.status();
    assert_eq!(
        st.unlock_method,
        crate::protocol::UnlockMethod::DeviceSession
    );
    assert!(st.lock_on_sleep);
    assert!(st.lock_on_screen_lock);
    assert_eq!(
        st.passphrase_after_secs,
        Some(crate::protocol::DEFAULT_SESSION_PASSPHRASE_AFTER_SECS)
    );
    assert!(st.quick_unlock_ready);
    assert!(!st.touch_id_ready);
    assert!(
        !daemon.can_verify(),
        "With this Mac must never claim WebAuthn UV"
    );

    // Cannot disable lock_on_sleep or lock_on_screen_lock while DeviceSession is active.
    assert!(
        daemon
            .set_settings(crate::config::SettingsPatch {
                lock_on_sleep: Some(false),
                ..Default::default()
            })
            .await
            .is_err()
    );
    assert!(
        daemon
            .set_settings(crate::config::SettingsPatch {
                lock_on_screen_lock: Some(false),
                ..Default::default()
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn run_biometric_leader_does_not_claim_uv_for_device_session_when_already_unlocked() {
    let dir = tempfile::tempdir().unwrap();
    let fast = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let loaded = Loaded::setup(dir.path(), b"test", "device", fast).unwrap();
    let bio_key = crate::disk::generate_biometric_key().unwrap();
    drop(loaded);

    let daemon = Daemon::new(test_paths(dir.path()), true, fast);
    crate::config::set_touch_id(&daemon.paths.config, true).unwrap();
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    let key_copy = *bio_key;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = calls.clone();
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
        calls_hook.fetch_add(1, Ordering::SeqCst);
        Ok(Zeroizing::new(key_copy))
    }));

    // Start unlocked with a short timeout so requesting a longer timeout enters
    // the unseal hook and hits the already-unlocked validation branch.
    daemon
        .unlock(Zeroizing::new("test".into()), Some(10))
        .await
        .unwrap();

    let boot_uuid = daemon.biometric_status().boot_uuid.unwrap_or([0x5a; 16]);
    let mut session_token = Vec::new();
    session_token.extend_from_slice(biometric::MAGIC);
    session_token.push(1); // version
    session_token.push(2); // FLAG_DEVICE_SESSION
    session_token.extend_from_slice(&session::now().to_le_bytes());
    session_token.push(16);
    session_token.extend_from_slice(&boot_uuid);
    session_token.extend_from_slice(b"payload");
    daemon
        .with(|s| Ok(s.store.set_biometric(&bio_key, &session_token)?))
        .unwrap();

    let device_session_uv = daemon
        .run_biometric_leader(
            biometric::SlotMode::DeviceSession,
            Some(biometric::MAX_AGE_SECS),
            Some(60),
            "test",
            biometric::CancelHandle::new(),
            *daemon.interrupts.borrow(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!device_session_uv, "DeviceSession unlock must not claim UV");

    let bio_token = make_valid_biometric_token(session::now());
    daemon
        .with(|s| Ok(s.store.set_biometric(&bio_key, &bio_token)?))
        .unwrap();
    let biometry_uv = daemon
        .run_biometric_leader(
            biometric::SlotMode::Biometry,
            Some(biometric::MAX_AGE_SECS),
            Some(120),
            "test",
            biometric::CancelHandle::new(),
            *daemon.interrupts.borrow(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(biometry_uv, "Biometry unlock should claim UV");
    daemon.lock().await;
}
