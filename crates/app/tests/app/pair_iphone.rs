//! Settings → Devices → **Pair iPhone**: 4-step sheet navigation, QR quiet-zone
//! canvas, countdown expiry, lock cancellation, and live daemon `qr-pair`
//! lifecycle + immediate socket teardown.

use deadbolt_app::model::{App, Screen};
use deadbolt_app::pair::Step;
use deadbolt_proto::daemon::VaultInfo;
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const FRAME: f64 = 1.0 / 60.0;

fn scene_runtime(scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        deadbolt_app::view::app,
        (820.0, 540.0),
        Env {
            system_dark: true,
            scale: 2.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.on_key(ev, tx));
    for _ in 0..30 {
        rt.frame(FRAME);
    }
    rt
}

fn tap(rt: &mut Runtime<App>, key: Key) {
    rt.key(KeyEvent {
        key,
        mods: Mods::default(),
    });
    rt.frame(FRAME);
}

fn command(rt: &mut Runtime<App>, c: char) {
    rt.key(KeyEvent {
        key: Key::Command(c),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
}

fn has_text(rt: &Runtime<App>, needle: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.text.as_deref() == Some(needle))
}

fn click_at(rt: &mut Runtime<App>, x: f32, y: f32) {
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(FRAME);
}

#[test]
fn settings_devices_pair_iphone_sheet_selects_vaults_counts_down_and_wipes_on_lock() {
    let mut rt = scene_runtime("vault");
    // Give the synthetic status three active member vaults.
    rt.update(|s, _| {
        if let Some(st) = &mut s.status {
            st.vaults = vec![
                VaultInfo {
                    id: "v-personal".into(),
                    name: "personal".into(),
                    default: true,
                    members: 1,
                    member: true,
                    error: None,
                },
                VaultInfo {
                    id: "v-work".into(),
                    name: "work".into(),
                    default: false,
                    members: 2,
                    member: true,
                    error: None,
                },
                VaultInfo {
                    id: "v-infra".into(),
                    name: "infra".into(),
                    default: false,
                    members: 1,
                    member: true,
                    error: None,
                },
            ];
        }
    });
    rt.frame(FRAME);

    // Open Devices via ⌃2, Add device with ↵, and its QR code.
    rt.key(KeyEvent {
        key: Key::Text("2".into()),
        mods: Mods {
            ctrl: true,
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
    assert!(rt.state.devices_open());
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.devices.mode, deadbolt_app::devices::Mode::Add);
    let (qx, qy) = rt.find("qr-link").expect("the QR code link");
    click_at(&mut rt, qx, qy);
    assert!(rt.state.pair_iphone.is_open());
    assert!(has_text(&rt, "3 of 3 selected"));
    assert!(rt.find("pair-transport-note").is_some());

    // Deselect one vault with Space, clear with None, restore with Select all.
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Text(" ".into()));
    assert!(has_text(&rt, "2 of 3 selected"));

    let (nx, ny) = rt.find("pair-select-none").expect("None button");
    click_at(&mut rt, nx, ny);
    assert!(has_text(&rt, "0 of 3 selected"));

    let (ax, ay) = rt.find("pair-select-all").expect("Select all button");
    click_at(&mut rt, ax, ay);
    assert!(has_text(&rt, "3 of 3 selected"));

    // Esc closes the Pair iPhone sheet while keeping Devices open underneath.
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.pair_iphone.is_open());
    assert!(rt.state.devices_open());

    // QR step renders sharp QR image, formatted safety code, listen_hint, and live countdown.
    let mut qr_rt = scene_runtime("pair-iphone-qr");
    assert!(qr_rt.find("qr-canvas").is_some());
    assert!(has_text(&qr_rt, "A1B2-C3D4"));
    assert!(has_text(&qr_rt, "Same Wi-Fi · 192.168.1.42:51234"));
    assert!(has_text(&qr_rt, "Expires in 4:58"));

    // Advance clock by 2 seconds -> countdown updates to 4:56; advance past 298s -> expires to Error step.
    qr_rt.frame(2.1);
    assert!(has_text(&qr_rt, "Expires in 4:56"));
    for _ in 0..5 {
        qr_rt.frame(60.0);
    }
    assert!(matches!(
        qr_rt.state.pair_iphone.step,
        Some(Step::Error { .. })
    ));
    assert!(qr_rt.find("pair-retry").is_some());

    // Non-ASCII 8-byte string never panics in `format_safety_code`.
    assert_eq!(
        deadbolt_app::pair::format_safety_code("é123456"),
        "é123456".to_ascii_uppercase()
    );

    // Confirm step renders "Add Sam's iPhone?", safety code, and selected vaults;
    // clicking backdrop does NOT dismiss Confirm, Esc is ignored once Approve is
    // in flight (`approving: true`), and ⌘L still locks and wipes pairing state.
    let mut confirm_rt = scene_runtime("pair-iphone-confirm");
    assert!(has_text(&confirm_rt, "Add Sam's iPhone?"));
    assert!(has_text(&confirm_rt, "A1B2-C3D4"));
    assert!(has_text(&confirm_rt, "personal, work"));
    click_at(&mut confirm_rt, 8.0, 8.0);
    assert!(
        confirm_rt.state.pair_iphone.is_open(),
        "backdrop click must not dismiss Confirm"
    );

    let (apx, apy) = confirm_rt.find("pair-approve").expect("Approve button");
    click_at(&mut confirm_rt, apx, apy);
    assert!(matches!(
        confirm_rt.state.pair_iphone.step,
        Some(Step::Confirm {
            approving: true,
            ..
        })
    ));
    tap(&mut confirm_rt, Key::Escape);
    assert!(
        confirm_rt.state.pair_iphone.is_open(),
        "Esc must be ignored while approving is in flight"
    );

    command(&mut confirm_rt, 'l');
    assert!(
        !confirm_rt.state.pair_iphone.is_open(),
        "⌘L immediately cancels and wipes active pairing sheet"
    );
    confirm_rt.update(|s, tx| s.apply(deadbolt_app::daemon::Done::Locked(Ok(())), tx));
    confirm_rt.frame(FRAME);
    assert_eq!(confirm_rt.state.screen, Screen::Locked);
}

#[cfg(debug_assertions)]
#[test]
fn live_daemon_qr_pair_renders_multi_vault_qr_and_tears_down_listener_on_cancel() {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    use deadbolt_app::daemon::{Daemon, Job, Window};
    use deadbolt_app::pair::Worker;
    use deadbolt_proto::daemon::QrPairMode;

    use crate::support::{Device, until};

    let device = Device::new();
    device.run(&["init"]);
    device.run(&["init", "work"]);

    let daemon = Daemon::spawn(device.paths(), device.launch(), Window::Main);
    let mut app = App::new(daemon);
    app.pair_iphone.worker = Worker::new(device.paths(), device.launch());
    app.pair_iphone.set_mode(QrPairMode::Local {
        addr: "127.0.0.1:0".into(),
    });

    let mut rt = Runtime::new(
        app,
        deadbolt_app::view::app,
        (820.0, 540.0),
        Env {
            system_dark: true,
            scale: 2.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.on_key(ev, tx));
    rt.state.daemon.send(Job::Connect);

    until(&mut rt, "unlocked vault", |s| {
        s.screen == Screen::Vault && s.status.as_ref().is_some_and(|st| st.vaults.len() == 2)
    });

    command(&mut rt, ',');
    rt.update(|s, tx| s.open_pair_iphone(tx));
    rt.frame(FRAME);
    assert!(has_text(&rt, "2 of 2 selected"));

    let (cx, cy) = rt.find("pair-continue").expect("Show QR Code button");
    click_at(&mut rt, cx, cy);

    until(&mut rt, "live QR ready", |s| {
        matches!(s.pair_iphone.step, Some(Step::Qr { .. }))
    });
    assert!(rt.find("qr-canvas").is_some());

    let (fingerprint, listen_addr): (String, SocketAddr) = match &rt.state.pair_iphone.step {
        Some(Step::Qr {
            fingerprint,
            listen_hint,
            vaults,
            ..
        }) => {
            assert_eq!(fingerprint.len(), 8);
            assert_eq!(vaults.len(), 2);
            let addr_str = listen_hint
                .strip_prefix("Localhost · ")
                .unwrap_or_else(|| panic!("expected Localhost hint, got {listen_hint:?}"));
            (fingerprint.clone(), addr_str.parse().unwrap())
        }
        _ => panic!("expected Step::Qr"),
    };
    assert!(has_text(
        &rt,
        &deadbolt_app::pair::format_safety_code(&fingerprint)
    ));
    assert!(
        TcpStream::connect_timeout(&listen_addr, Duration::from_secs(1)).is_ok(),
        "1-shot LAN HTTP listener must be accepting connections while QR is shown"
    );

    // Cancel via Esc -> drops socket immediately -> daemon shuts down listener and frees pairing lock!
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.pair_iphone.is_open());

    let start = std::time::Instant::now();
    while TcpStream::connect_timeout(&listen_addr, Duration::from_millis(100)).is_ok() {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "1-shot LAN listener must shut down promptly after sheet cancel"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Starting a second session right away succeeds cleanly without lock contention.
    rt.update(|s, tx| {
        s.open_pair_iphone(tx);
        s.begin_pair_iphone(tx);
    });
    until(&mut rt, "second live QR ready", |s| {
        matches!(s.pair_iphone.step, Some(Step::Qr { .. }))
    });
    rt.update(|s, tx| s.close(tx));
}
