use super::*;
use crate::disk::KdfParams as CliKdf;
use deadbolt_core::DeviceId;
use deadbolt_mobile::{KdfParams as MobileKdf, MobileSession};
use deadbolt_net::{Node, NodeConfig, PeerId};
use deadbolt_proto::daemon::{FieldInput, Message};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const FAST_CLI_KDF: CliKdf = CliKdf {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

async fn test_mac_daemon(dir: &std::path::Path) -> Arc<Daemon> {
    let loaded =
        crate::daemon::session::Loaded::setup(dir, b"mac-passphrase", "Work Mac", FAST_CLI_KDF)
            .unwrap();
    let daemon = Daemon::new(crate::daemon::tests::test_paths(dir), true, FAST_CLI_KDF);
    daemon.ready.send_replace(true);
    let node = Node::spawn(
        NodeConfig::local_only(loaded.node_key()),
        Arc::new(|_: &PeerId| false),
        crate::daemon::sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    *daemon.session.lock().unwrap() = Some(crate::daemon::session::Session::new(
        loaded,
        node,
        daemon.next_epoch(),
    ));
    daemon
}

#[test]
fn non_interactive_stdout_or_stdin_is_refused_for_qr_pairing() {
    assert!(ensure_interactive_qr_terminal(false, true, true).is_err());
    assert!(ensure_interactive_qr_terminal(true, false, true).is_err());
    assert!(ensure_interactive_qr_terminal(true, true, false).is_err());
    assert!(ensure_interactive_qr_terminal(true, true, true).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_daemon_pairs_mobile_session_with_human_confirmation_without_recover() {
    let mac_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon(mac_dir.path()).await;

    let vault_id = daemon
        .with(|s| {
            let vid = s.create_vault("personal")?;
            deadbolt_engine::items::create(
                s,
                Some("personal"),
                "login",
                Some("GitHub".into()),
                vec![
                    FieldInput {
                        name: "username".into(),
                        value: "sam".into(),
                        kind: None,
                    },
                    FieldInput {
                        name: "password".into(),
                        value: "gh-secret-999".into(),
                        kind: None,
                    },
                    FieldInput {
                        name: "url".into(),
                        value: "https://github.com".into(),
                        kind: None,
                    },
                ],
            )?;
            Ok(vid)
        })
        .unwrap();
    let mac_dev = daemon.with(|s| Ok(s.id)).unwrap();

    let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
    let (_, write_half) = srv_sock.into_split();
    let (_closed_tx, closed_rx) = watch::channel(false);
    let (ans_tx, ans_rx) = mpsc::channel(2);
    let conv = Conversation {
        write: tokio::sync::Mutex::new(write_half),
        answers: tokio::sync::Mutex::new(ans_rx),
        closed: closed_rx,
    };

    let daemon_bg = daemon.clone();
    let pair_task = tokio::spawn(async move {
        daemon_pair(
            &daemon_bg,
            &conv,
            "dbqr:local:127.0.0.1:0",
            Some("personal".into()),
        )
        .await
    });

    let mut lines = tokio::io::BufReader::new(client_sock).lines();
    let first_line = lines.next_line().await.unwrap().unwrap();
    let Message::Event {
        event: Event::Code { code: qr_uri },
    } = serde_json::from_str(&first_line).unwrap()
    else {
        panic!("expected Event::Code, got {first_line}");
    };
    assert!(qr_uri.starts_with("dbjoin1:"));
    let invite = QrInvite::decode(&qr_uri).unwrap();
    let rendered = render_qr(&qr_uri, QrStyle::DarkOnLight).unwrap();
    assert!(!rendered.is_empty());

    let expected_fp = invite.fingerprint();
    let confirm_task = tokio::spawn(async move {
        let second_line = lines.next_line().await.unwrap().unwrap();
        let Message::Event {
            event: Event::Code { code: confirm_wire },
        } = serde_json::from_str(&second_line).unwrap()
        else {
            panic!("expected confirmation Event::Code, got {second_line}");
        };
        let prompt_json = confirm_wire.strip_prefix(CONFIRM_PREFIX).unwrap();
        let prompt: JoinConfirmPrompt = serde_json::from_str(prompt_json).unwrap();
        assert_eq!(prompt.device_name, "Sam's iPhone");
        assert_eq!(prompt.vault_name, "personal");
        assert_eq!(prompt.fingerprint, expected_fp);
        ans_tx.send(Answer::yes()).await.unwrap();
    });

    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Sam's iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();

    let preview = phone.inspect_qr_invite(qr_uri.clone(), 0).unwrap();
    assert_eq!(preview.vault_name, "personal");
    assert_eq!(preview.inviter_name, "Work Mac");
    assert!(preview.is_lan_transport);

    let joined_vault = phone.accept_qr_invite(qr_uri, 0).unwrap();
    confirm_task.await.unwrap();
    assert_eq!(joined_vault.id, vault_id.to_string());
    assert_eq!(joined_vault.members, 2);

    let Reply::Device { vault, device } = pair_task.await.unwrap().unwrap() else {
        panic!("expected Reply::Device");
    };
    assert_eq!(vault.name, "personal");
    assert_eq!(vault.members, 2);
    assert_eq!(device.name.as_deref(), Some("Sam's iPhone"));

    let phone_dev = DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
    daemon
        .with(|s| {
            let held = s.vault(&vault_id);
            assert!(held.is_member(&mac_dev));
            assert!(held.is_member(&phone_dev));
            Ok(())
        })
        .unwrap();

    let phone_items = phone
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(phone_items.len(), 1);
    assert_eq!(phone_items[0].label, "GitHub");

    daemon.lock().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_human_denial_burns_invite_without_admitting_device() {
    let mac_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon(mac_dir.path()).await;
    let vault_id = daemon.with(|s| s.create_vault("personal")).unwrap();

    let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
    let (_, write_half) = srv_sock.into_split();
    let (_closed_tx, closed_rx) = watch::channel(false);
    let (ans_tx, ans_rx) = mpsc::channel(2);
    let conv = Conversation {
        write: tokio::sync::Mutex::new(write_half),
        answers: tokio::sync::Mutex::new(ans_rx),
        closed: closed_rx,
    };

    let daemon_bg = daemon.clone();
    let pair_task = tokio::spawn(async move {
        daemon_pair(
            &daemon_bg,
            &conv,
            "dbqr:local:127.0.0.1:0",
            Some("personal".into()),
        )
        .await
    });

    let mut lines = tokio::io::BufReader::new(client_sock).lines();
    let first_line = lines.next_line().await.unwrap().unwrap();
    let Message::Event {
        event: Event::Code { code: qr_uri },
    } = serde_json::from_str(&first_line).unwrap()
    else {
        panic!("expected Event::Code");
    };

    let deny_task = tokio::spawn(async move {
        let second_line = lines.next_line().await.unwrap().unwrap();
        assert!(second_line.contains(CONFIRM_PREFIX));
        ans_tx.send(Answer::no()).await.unwrap();
    });

    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Rogue iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();
    let phone_bg = phone.clone();
    let join_thread = std::thread::spawn(move || phone_bg.accept_qr_invite(qr_uri, 0));

    deny_task.await.unwrap();
    let err = pair_task.await.unwrap().unwrap_err();
    assert!(
        err.to_string().contains("denied"),
        "expected denied error, got {err:#}"
    );
    assert!(join_thread.join().unwrap().is_err());
    assert_eq!(
        daemon
            .with(|s| Ok(s.vault(&vault_id).members().count()))
            .unwrap(),
        1
    );
    daemon.lock().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_pre_put_lost_offer_response_cleans_up_and_deadline_inside_lock_blocks_admission() {
    let mac_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon(mac_dir.path()).await;
    let vault_id = daemon.with(|s| s.create_vault("personal")).unwrap();

    // Configure an in-memory `FaultyObjStore` on the Mac's vault.
    let mem_name = "mp-offer-fault-and-lock-deadline";
    let mem_url = crate::daemon::remote::store::tests::url(mem_name);
    let faulty = crate::daemon::remote::store::tests::faulty(mem_name);
    daemon
        .with(|s| {
            remote::save(
                s,
                &vault_id,
                Some(&remote::Saved {
                    remote: RemoteInput::Webdav {
                        url: mem_url,
                        username: None,
                        password: None,
                    },
                    last_sync: None,
                }),
            )
        })
        .unwrap();

    // 1. R2 Finding #8: `publish_offer` persists `.o` on the store and drops the
    //    HTTP response -> `daemon_pair`'s pre-PUT cleanup guard deletes the stranded `.o`!
    faulty.lose_put_responses(1);
    {
        let (srv_sock, _client_sock) = tokio::net::UnixStream::pair().unwrap();
        let (_, write_half) = srv_sock.into_split();
        let (_closed_tx, closed_rx) = watch::channel(false);
        let (_ans_tx, ans_rx) = mpsc::channel(2);
        let conv = Conversation {
            write: tokio::sync::Mutex::new(write_half),
            answers: tokio::sync::Mutex::new(ans_rx),
            closed: closed_rx,
        };
        let err = daemon_pair(&daemon, &conv, "dbqr:auto", Some("personal".into()))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("lost PUT") || err.to_string().contains("transport"),
            "unexpected error: {err:#}"
        );
    }
    faulty.heal();
    let leftover = faulty.list("", None).await.unwrap();
    assert!(
        leftover.is_empty(),
        "stranded .o object must be cleaned up when offer PUT drops response: {leftover:?}"
    );

    // 2. R2 Finding #7: Deadline crossed while acquiring `daemon.session` lock
    //    (after human `Answer::yes()`) -> recheck INSIDE `with_data` aborts BEFORE `Add(device)`!
    let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
    let (_, write_half) = srv_sock.into_split();
    let (_closed_tx, closed_rx) = watch::channel(false);
    let (ans_tx, ans_rx) = mpsc::channel(2);
    let conv = Conversation {
        write: tokio::sync::Mutex::new(write_half),
        answers: tokio::sync::Mutex::new(ans_rx),
        closed: closed_rx,
    };

    let now_u = now();
    let (lan_srv, invite) =
        spawn_lan_server_with_invite("127.0.0.1:0".parse().unwrap(), None, vault_id, now_u, 1)
            .await
            .unwrap();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(800);
    let inviter_id = daemon.with(|s| Ok(s.id)).unwrap();
    let member_frames: Vec<Vec<u8>> = daemon
        .with(|s| {
            Ok(s.vault(&vault_id)
                .frames()
                .filter(|f| f.header().kind == FrameKind::Member)
                .map(|f| f.encode())
                .collect())
        })
        .unwrap();
    publish_offer(
        &lan_srv.state.store,
        &invite,
        &PairOffer {
            v: INVITE_VERSION,
            vault: vault_id.to_string(),
            vault_name: "personal".into(),
            inviter: inviter_id.to_string(),
            inviter_name: "Work Mac".into(),
            issued_unix: now_u,
            expires_unix: invite.expires_unix,
            member_frames,
        },
    )
    .await
    .unwrap();

    // Post a valid `PairJoin` directly to `lan_srv` so `run_inviter_exchange` reaches confirmation fast.
    let joiner_keys = deadbolt_core::v2::DeviceKeys::from_seed(&[0x99; 32]);
    let consent = deadbolt_core::v2::sign_join_consent(&joiner_keys, &vault_id, &inviter_id);
    let join_msg = deadbolt_mobile::pair::PairJoin {
        v: INVITE_VERSION,
        device: joiner_keys.device_id().to_string(),
        device_name: "Late iPhone".into(),
        kem: deadbolt_core::hex(joiner_keys.kem_public().as_bytes()),
        net: deadbolt_core::hex(joiner_keys.net_public().as_bytes()),
        consent: deadbolt_core::hex(consent.consent.as_bytes()),
        net_proof: deadbolt_core::hex(consent.net_proof.as_bytes()),
    };
    // Seal & upload `.j` via `MobileSession` or LAN HTTP PUT.
    let PairTransport::LanHttp { url } = &invite.transport else {
        panic!("expected LAN");
    };
    let lan_client = deadbolt_mobile::remote::RemoteBackend::open_lan_pair(url).unwrap();
    // Use `accept_qr_invite` on a background thread OR hold `daemon.session` lock across `deadline`!
    let qr_uri = invite.encode().unwrap().to_string();
    let phone_dir = tempfile::tempdir().unwrap();
    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Late iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();
    let _ = (join_msg, lan_client);

    let daemon_for_lock = daemon.clone();
    let confirm_and_hold_lock = tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(client_sock).lines();
        // 1st event: QR code
        let _ = lines.next_line().await.unwrap().unwrap();
        // 2nd event: confirmation prompt
        let second = lines.next_line().await.unwrap().unwrap();
        assert!(second.contains(CONFIRM_PREFIX));
        // Acquire `daemon.session` std::sync::Mutex BEFORE answering Yes, hold it past `deadline`,
        // then release it so `run_inviter_exchange` enters `with_data` AFTER `deadline`!
        std::thread::spawn(move || {
            let _guard = daemon_for_lock.session.lock().unwrap();
            drop(ans_tx.blocking_send(Answer::yes()));
            std::thread::sleep(Duration::from_millis(950));
        });
    });

    let join_bg = std::thread::spawn(move || phone.accept_qr_invite(qr_uri, now_u));
    let mut lan_srv = lan_srv;
    let res = run_inviter_exchange(
        &daemon,
        &conv,
        Some(&lan_srv),
        None,
        &invite,
        vault_id,
        "personal",
        inviter_id,
        None,
        false,
        started,
        now_u,
        deadline,
    )
    .await;
    lan_srv.shutdown().await;
    confirm_and_hold_lock.await.unwrap();
    drop(join_bg.join());

    let err = res.unwrap_err();
    assert!(
        err.to_string().contains("expired"),
        "expected expired error inside with_data lock, got {err:#}"
    );
    assert_eq!(
        daemon
            .with(|s| Ok(s.vault(&vault_id).members().count()))
            .unwrap(),
        1,
        "device must NOT be admitted when deadline expires while waiting for session lock!"
    );
    daemon.lock().await;
}

#[tokio::test]
async fn lan_server_enforces_headerless_create_only_forbids_join_delete_and_allowlists_exact_paths()
{
    let vault_id = VaultId::from_bytes([0x22; 32]);
    let (mut srv, invite) = spawn_lan_server_with_invite(
        "127.0.0.1:0".parse().unwrap(),
        None,
        vault_id,
        1_800_000_000,
        60,
    )
    .await
    .unwrap();
    let PairTransport::LanHttp { url } = &invite.transport else {
        panic!("expected LanHttp");
    };
    let parsed = url::Url::parse(url).unwrap();
    let addr = SocketAddr::new(
        parsed.host_str().unwrap().parse().unwrap(),
        parsed.port().unwrap(),
    );

    async fn raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
        body: &[u8],
    ) -> u16 {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        if !body.is_empty() {
            s.write_all(body).await.unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let head = String::from_utf8_lossy(&resp);
        head.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }

    let rogue_path = format!("/{vault_id}/a/ffffffffffffffffffffffffffffffff.j");
    assert_eq!(raw_http(addr, "PUT", &rogue_path, "", b"x").await, 404);

    let join_url_path = format!("/{}", invite.join_path());
    let mut statuses = Vec::new();
    let (s1, s2, s3) = tokio::join!(
        raw_http(addr, "PUT", &join_url_path, "", b"first-no-if-none-match"),
        raw_http(addr, "PUT", &join_url_path, "", b"second-no-if-none-match"),
        raw_http(
            addr,
            "PUT",
            &join_url_path,
            "If-None-Match: *\r\n",
            b"third"
        )
    );
    statuses.extend([s1, s2, s3]);
    assert_eq!(statuses.iter().filter(|&&c| c == 201).count(), 1);
    assert_eq!(statuses.iter().filter(|&&c| c == 412).count(), 2);

    let offer_url_path = format!("/{}", invite.offer_path());
    assert_eq!(raw_http(addr, "DELETE", &join_url_path, "", b"").await, 403);
    assert_eq!(
        raw_http(addr, "DELETE", &offer_url_path, "", b"").await,
        403
    );
    assert_eq!(
        raw_http(addr, "PUT", &join_url_path, "", b"after-delete").await,
        412
    );

    srv.shutdown().await;
}
