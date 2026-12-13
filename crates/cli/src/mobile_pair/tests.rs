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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_daemon_admits_a_multi_vault_mobile_session_into_the_vaults_it_picks() {
    let mac_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon(mac_dir.path()).await;

    let (vid_personal, vid_work, vid_infra) = daemon
        .with(|s| {
            let vp = s.create_vault("personal")?;
            let vw = s.create_vault("work")?;
            let vi = s.create_vault("infra")?;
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
                ],
            )?;
            deadbolt_engine::items::create(
                s,
                Some("work"),
                "login",
                Some("Cloudflare".into()),
                vec![
                    FieldInput {
                        name: "username".into(),
                        value: "ops".into(),
                        kind: None,
                    },
                    FieldInput {
                        name: "password".into(),
                        value: "cf-secret-888".into(),
                        kind: None,
                    },
                ],
            )?;
            Ok((vp, vw, vi))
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
        qr_admit(
            &daemon_bg,
            &conv,
            Vec::new(),
            true,
            QrPairMode::Local {
                addr: "127.0.0.1:0".into(),
            },
        )
        .await
    });

    let mut lines = tokio::io::BufReader::new(client_sock).lines();
    let first_line = lines.next_line().await.unwrap().unwrap();
    let Message::Event {
        event: Event::QrReady(ready),
    } = serde_json::from_str(&first_line).unwrap()
    else {
        panic!("expected Event::QrReady, got {first_line}");
    };
    let QrReadyEvent {
        uri,
        fingerprint,
        transport_label,
        listen_hint,
        vaults,
        total_member_vaults,
        ..
    } = *ready;
    let qr_uri = uri.expose().to_owned();
    assert!(qr_uri.starts_with("dbjoin1:"));
    let invite = QrInvite::decode(&qr_uri).unwrap();
    assert_eq!(fingerprint, invite.fingerprint());
    assert_eq!(transport_label, "Local Wi-Fi");
    assert!(
        listen_hint.starts_with("Localhost · 127.0.0.1:"),
        "{listen_hint}"
    );
    assert_eq!(total_member_vaults, 3);
    assert_eq!(vaults, ["personal", "infra", "work"]);
    let rendered = deadbolt_net::render_qr(&qr_uri, deadbolt_net::QrStyle::DarkOnLight).unwrap();
    assert!(!rendered.is_empty());
    let expected_fp = invite.fingerprint();
    // The scan is the admission: no event asks anyone to approve it.
    drop(ans_tx);

    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Sam's iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();

    let preview = phone.inspect_qr_invite(qr_uri.clone(), 0).unwrap();
    assert_eq!(preview.vaults.len(), 3);
    assert_eq!(preview.inviter_name, "Work Mac");
    assert_eq!(preview.fingerprint, expected_fp);
    assert_eq!(preview.transport, "Local Wi-Fi");

    // Phone selects 2 of the 3 offered vaults (`personal` and `work`).
    let joined_vaults = phone
        .accept_qr_invite(
            qr_uri,
            vec![vid_personal.to_string(), vid_work.to_string()],
            0,
        )
        .unwrap();
    assert_eq!(joined_vaults.len(), 2);
    assert_eq!(joined_vaults[0].name, "personal");
    assert_eq!(joined_vaults[0].members, 2);
    assert_eq!(joined_vaults[1].name, "work");
    assert_eq!(joined_vaults[1].members, 2);

    let (device, vaults) = pair_task.await.unwrap().unwrap();
    assert_eq!(device.name.as_deref(), Some("Sam's iPhone"));
    assert_eq!(vaults.len(), 2);

    let phone_dev = DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
    daemon
        .with(|s| {
            assert!(s.vault(&vid_personal).is_member(&mac_dev));
            assert!(s.vault(&vid_personal).is_member(&phone_dev));
            assert!(s.vault(&vid_work).is_member(&phone_dev));
            // Unselected `infra` was NOT touched!
            assert!(!s.vault(&vid_infra).is_member(&phone_dev));
            Ok(())
        })
        .unwrap();

    let personal_items = phone
        .list_items(
            Some("personal".into()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert_eq!(personal_items.len(), 1);
    assert_eq!(personal_items[0].label, "GitHub");

    let work_items = phone
        .list_items(
            Some("work".into()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert_eq!(work_items.len(), 1);
    assert_eq!(work_items[0].label, "Cloudflare");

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

    // 1. `publish_offer` persists `.o` on the store and drops the HTTP response ->
    //    `daemon_qr_pair`'s pre-PUT cleanup guard deletes the stranded `.o`!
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
        let err = qr_admit(
            &daemon,
            &conv,
            vec!["personal".into()],
            false,
            QrPairMode::Auto,
        )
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

    // 2. Deadline crossed while acquiring `daemon.session` lock (held from the
    //    invite's display until past it) -> recheck INSIDE `with_data` aborts
    //    BEFORE `Add(device)`!
    let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
    let (_, write_half) = srv_sock.into_split();
    let (_closed_tx, closed_rx) = watch::channel(false);
    let (_ans_tx, ans_rx) = mpsc::channel(2);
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
    let (inviter_id, vault_offer) = daemon
        .with(|s| Ok((s.id, VaultOffer::from_vault(s.vault(&vault_id), false))))
        .unwrap();
    publish_offer(
        &lan_srv.state.store,
        &invite,
        &PairOffer {
            v: INVITE_VERSION,
            inviter: inviter_id.to_string(),
            inviter_name: "Work Mac".into(),
            issued_unix: now_u,
            expires_unix: invite.expires_unix,
            vaults: vec![vault_offer.clone()],
        },
    )
    .await
    .unwrap();

    let qr_uri = invite.encode().unwrap().to_string();
    let phone_dir = tempfile::tempdir().unwrap();
    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Late iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();

    let daemon_for_lock = daemon.clone();
    let confirm_and_hold_lock = tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(client_sock).lines();
        // The one event: QrReady.
        let _ = lines.next_line().await.unwrap().unwrap();
        std::thread::spawn(move || {
            let _guard = daemon_for_lock.session.lock().unwrap();
            std::thread::sleep(Duration::from_millis(950));
        });
    });

    let vid_str = vault_id.to_string();
    let join_bg = std::thread::spawn(move || phone.accept_qr_invite(qr_uri, vec![vid_str], now_u));
    let mut transport = ActiveTransport::Lan(lan_srv);
    let offered = vec![OfferedVaultEntry {
        id: vault_id,
        name: "personal".into(),
        offer: vault_offer,
        saved_remote: None,
        mobile_remote: None,
    }];
    let mut interrupts = daemon.interrupts.subscribe();
    let res = run_inviter_exchange(
        &daemon,
        &conv,
        &mut interrupts,
        &transport,
        &invite,
        &offered,
        inviter_id,
        1,
        started,
        now_u,
        deadline,
    )
    .await;
    if let ActiveTransport::Lan(ref mut srv) = transport {
        srv.shutdown().await;
    }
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

    // GET on `.j` over HTTP is forbidden (only the local inviter reads `.j` in memory).
    assert_eq!(raw_http(addr, "GET", &join_url_path, "", b"").await, 403);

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
#[test]
fn auto_mode_only_uses_remote_when_all_selected_vaults_share_identical_remote() {
    let dummy_offer = |id: VaultId, name: &str, has_remote: bool| OfferedVaultEntry {
        id,
        name: name.into(),
        offer: VaultOffer {
            vault: id.to_string(),
            vault_name: name.into(),
            member_frames: Vec::new(),
            has_remote,
        },
        saved_remote: None,
        mobile_remote: None,
    };
    let with_rem = |id_byte: u8, name: &str, url: &str| {
        let saved = remote::Saved {
            remote: RemoteInput::Webdav {
                url: url.into(),
                username: None,
                password: None,
            },
            last_sync: None,
        };
        let mobile = to_mobile_remote(&saved.remote);
        OfferedVaultEntry {
            saved_remote: Some(saved),
            mobile_remote: Some(mobile),
            ..dummy_offer(VaultId::from_bytes([id_byte; 32]), name, true)
        }
    };
    let no_rem =
        |id_byte: u8, name: &str| dummy_offer(VaultId::from_bytes([id_byte; 32]), name, false);

    let url_a = "https://sync-a.example.com/dav/";
    let url_b = "https://sync-b.example.com/dav/";
    // 1 vault with remote -> uses Remote
    assert!(shared_remote_for(&[with_rem(1, "a", url_a)]).is_some());
    // 2 vaults with identical remote -> uses Remote
    assert!(shared_remote_for(&[with_rem(1, "a", url_a), with_rem(2, "b", url_a)]).is_some());
    // 2 vaults where one lacks remote -> falls back to LAN HTTP
    assert!(shared_remote_for(&[with_rem(1, "a", url_a), no_rem(2, "b")]).is_none());
    // 2 vaults with different remotes -> falls back to LAN HTTP
    assert!(shared_remote_for(&[with_rem(1, "a", url_a), with_rem(2, "b", url_b)]).is_none());
}

#[test]
fn select_lan_ipv4_prefers_physical_lan_over_vpn_tailscale_and_vm_bridges() {
    use super::lan::select_lan_ipv4;
    use std::net::Ipv4Addr;

    let ip = |a, b, c, d| Ipv4Addr::new(a, b, c, d);

    // 1. Behind a Tailscale exit node (no RFC 1918 route hint) + macOS VM `bridge100`:
    //    picks physical `en0` rather than `bridge100`.
    let ifaces = vec![
        ("bridge100".into(), ip(192, 168, 64, 1)),
        ("en0".into(), ip(192, 168, 1, 42)),
    ];
    assert_eq!(select_lan_ipv4(&ifaces, None), Some(ip(192, 168, 1, 42)));

    // 2. Corporate VPN `utun6` / `tun0` overriding default route with RFC 1918 `10.50.0.9`:
    //    rejects virtual VPN route hint and picks `en0`.
    let vpn_ifaces = vec![
        ("tun0".into(), ip(10, 50, 0, 9)),
        ("en0".into(), ip(192, 168, 1, 42)),
    ];
    assert_eq!(
        select_lan_ipv4(&vpn_ifaces, Some(ip(10, 50, 0, 9))),
        Some(ip(192, 168, 1, 42))
    );

    // 3. Dual-NIC host (`en0` + `en1`): honours default-route hint when it sits on a physical NIC.
    let dual = vec![
        ("en0".into(), ip(192, 168, 1, 10)),
        ("en1".into(), ip(192, 168, 2, 20)),
    ];
    assert_eq!(
        select_lan_ipv4(&dual, Some(ip(192, 168, 2, 20))),
        Some(ip(192, 168, 2, 20))
    );

    // 4. Offline Wi-Fi router with no internet default route (`route_hint = None`) + `docker0`:
    let linux_offline = vec![
        ("docker0".into(), ip(172, 17, 0, 1)),
        ("wlan0".into(), ip(192, 168, 8, 50)),
    ];
    assert_eq!(
        select_lan_ipv4(&linux_offline, None),
        Some(ip(192, 168, 8, 50))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_lock_cancels_active_qr_pair_and_tears_down_lan_listener() {
    let mac_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon(mac_dir.path()).await;
    daemon.with(|s| s.create_vault("personal")).unwrap();

    let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
    let (_, write_half) = srv_sock.into_split();
    let (_closed_tx, closed_rx) = watch::channel(false);
    let (_ans_tx, ans_rx) = mpsc::channel(2);
    let conv = Conversation {
        write: tokio::sync::Mutex::new(write_half),
        answers: tokio::sync::Mutex::new(ans_rx),
        closed: closed_rx,
    };

    let daemon_bg = daemon.clone();
    let pair_task = tokio::spawn(async move {
        qr_admit(
            &daemon_bg,
            &conv,
            vec!["personal".into()],
            false,
            QrPairMode::Local {
                addr: "127.0.0.1:0".into(),
            },
        )
        .await
    });

    let mut lines = tokio::io::BufReader::new(client_sock).lines();
    let first_line = lines.next_line().await.unwrap().unwrap();
    let Message::Event {
        event: Event::QrReady(ready),
    } = serde_json::from_str(&first_line).unwrap()
    else {
        panic!("expected Event::QrReady");
    };
    let listen_addr: SocketAddr = ready
        .listen_hint
        .strip_prefix("Localhost · ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(tokio::net::TcpStream::connect(listen_addr).await.is_ok());

    // Locking the daemon while QR is waiting immediately cancels `daemon_qr_pair` with Locked!
    daemon.lock().await;
    let err = tokio::time::timeout(Duration::from_secs(2), pair_task)
        .await
        .expect("daemon_qr_pair must abort promptly on daemon.lock()")
        .unwrap()
        .unwrap_err();
    assert_eq!(crate::daemon::error_code(&err), ErrorCode::Locked.name());

    let closed_deadline = Instant::now() + Duration::from_secs(2);
    while tokio::net::TcpStream::connect(listen_addr).await.is_ok() {
        assert!(
            Instant::now() < closed_deadline,
            "LAN listener still bound after lock()"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A daemon whose gate admits the members `daemon.refresh` publishes, so a
/// paired phone can sync with it (the pairing-only helper above refuses all
/// sync connections).
async fn test_mac_daemon_with_sync(dir: &std::path::Path) -> Arc<Daemon> {
    let loaded =
        crate::daemon::session::Loaded::setup(dir, b"mac-passphrase", "Work Mac", FAST_CLI_KDF)
            .unwrap();
    let daemon = Daemon::new(crate::daemon::tests::test_paths(dir), true, FAST_CLI_KDF);
    daemon.ready.send_replace(true);
    let node = Node::spawn(
        NodeConfig::local_only(loaded.node_key()),
        daemon.test_gate(),
        crate::daemon::sync::Handler(daemon.clone()),
    )
    .await
    .unwrap();
    let session = crate::daemon::session::Session::new(loaded, node, daemon.next_epoch());
    daemon.refresh(&session);
    *daemon.session.lock().unwrap() = Some(session);
    daemon
}

/// Live Mac daemon interop: a real `MobileSession` pairs with a real daemon,
/// then each side's item travels over `deadbolt/sync/1` to the other. This is
/// the Mac build of the Pixel ↔ iPhone path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_daemon_and_mobile_session_sync_items_both_ways() {
    let mac_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let daemon = test_mac_daemon_with_sync(mac_dir.path()).await;

    let vid = daemon
        .with(|s| {
            let vid = s.create_vault("personal")?;
            deadbolt_engine::items::create(
                s,
                Some("personal"),
                "login",
                Some("GitHub".into()),
                vec![FieldInput {
                    name: "password".into(),
                    value: "gh-secret-999".into(),
                    kind: Some("secret".into()),
                }],
            )?;
            Ok(vid)
        })
        .unwrap();
    let mac_dev = daemon.with(|s| Ok(s.id)).unwrap();

    // The QR/LAN admission `deadbolt devices add` runs.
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
        qr_admit(
            &daemon_bg,
            &conv,
            Vec::new(),
            true,
            QrPairMode::Local {
                addr: "127.0.0.1:0".into(),
            },
        )
        .await
    });

    let mut lines = tokio::io::BufReader::new(client_sock).lines();
    let first_line = lines.next_line().await.unwrap().unwrap();
    let Message::Event {
        event: Event::QrReady(ready),
    } = serde_json::from_str(&first_line).unwrap()
    else {
        panic!("expected Event::QrReady, got {first_line}");
    };
    let qr_uri = ready.uri.expose().to_owned();
    drop(ans_tx);

    let phone = MobileSession::setup_with_params(
        phone_dir.path(),
        "iphone-strong-passphrase-42",
        "Sam's iPhone",
        MobileKdf::FAST_TEST,
    )
    .unwrap();
    phone
        .accept_qr_invite(qr_uri, vec![vid.to_string()], 0)
        .unwrap();
    let (device, _) = pair_task.await.unwrap().unwrap();
    assert_eq!(device.name.as_deref(), Some("Sam's iPhone"));

    // The phone's node, bound to loopback; each side learns the other's
    // direct address (as the relay/Hello exchange does on real devices).
    phone
        .start_network_bound("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let phone_dev = DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
    let mac_addr = daemon.with(|s| Ok(s.node.addr())).unwrap();
    let phone_addr = phone.node_addr().unwrap().unwrap();
    phone
        .learn_peer_addr(&mac_dev.to_string(), "Work Mac", mac_addr)
        .unwrap();
    daemon
        .with(|s| {
            deadbolt_net::application::State::learn(
                &mut **s,
                &phone_dev,
                "Sam's iPhone",
                Some(phone_addr.into()),
                Default::default(),
            )
        })
        .unwrap();

    // Mac -> phone.
    daemon
        .with(|s| {
            deadbolt_engine::items::create(
                s,
                Some("personal"),
                "login",
                Some("From Mac".into()),
                vec![FieldInput {
                    name: "password".into(),
                    value: "mac-secret".into(),
                    kind: Some("secret".into()),
                }],
            )?;
            Ok(())
        })
        .unwrap();
    let report = crate::daemon::sync::sync_all(&daemon, None).await.unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device.id == phone_dev.to_string() && peer.error.is_none()),
        "{report:?}"
    );
    let listed = phone
        .list_items(
            Some(vid.to_string()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert!(
        listed.iter().any(|item| item.label == "From Mac"),
        "{listed:?}"
    );

    // Phone -> Mac.
    phone
        .create_item(
            Some(vid.to_string()),
            "login".into(),
            Some("From iPhone".into()),
            vec![deadbolt_mobile::MobileFieldInput {
                name: "password".into(),
                value: "phone-secret".into(),
                kind: Some("secret".into()),
            }],
            false,
            Vec::new(),
        )
        .unwrap();
    let report = crate::daemon::sync::sync_all(&daemon, None).await.unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device.id == phone_dev.to_string() && peer.error.is_none()),
        "{report:?}"
    );
    let seen = daemon
        .with(|s| {
            Ok(s.vault(&vid)
                .iter_items_without_files()
                .any(|item| deadbolt_core::listing::label(&item) == "From iPhone"))
        })
        .unwrap();
    assert!(seen, "the daemon never saw the phone's item");

    daemon.lock().await;
    phone.stop_network();
}
