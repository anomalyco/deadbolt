//! Two devices in one process, on local-only nodes: the extension's first
//! run, Add device and Join, sync, and the store surviving a reload.

mod files;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use deadbolt_net::{NodeConfig, PairingOptions};
use deadbolt_proto::browser::{Body, HostStatus, Request};
use serde_json::{Value, json};

use crate::device::Page;
use crate::files::Files;
use crate::{Device, Event, KdfParams};

struct Fixture {
    device: Device,
    events: Arc<Mutex<Vec<Event>>>,
}

fn device(files: Files) -> Fixture {
    let events = Arc::new(Mutex::new(Vec::new()));
    let heard = events.clone();
    let device = Device::new(
        files,
        Arc::new(move |e| heard.lock().unwrap().push(e)),
        KdfParams::FAST,
        Arc::new(NodeConfig::local_only),
        "test",
    )
    .with_pairing(PairingOptions {
        find_timeout: Duration::from_secs(10),
        ..PairingOptions::default()
    });
    Fixture { device, events }
}

async fn page(d: &Device, request: Value) -> anyhow::Result<Value> {
    d.page(serde_json::from_value::<Page>(request)?).await
}

async fn ok(d: &Device, request: Value) -> Value {
    page(d, request.clone())
        .await
        .unwrap_or_else(|e| panic!("{request}: {e:#}"))
}

async fn create(d: &Device) -> Value {
    ok(
        d,
        json!({"type": "create", "passphrase": "correct horse battery", "name": "Chrome on Linux"}),
    )
    .await
}

#[tokio::test]
async fn create_shows_the_kit_once_and_unlocks() {
    let f = device(Files::memory());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
    let weak = page(
        &f.device,
        json!({"type": "create", "passphrase": "short", "name": "x"}),
    )
    .await;
    assert!(weak.is_err(), "a passphrase under 8 characters is refused");
    let created = create(&f.device).await;
    assert_eq!(created["vault"], "personal");
    let kit = created["kit"].as_str().unwrap();
    assert_eq!(kit.split_whitespace().count(), 24);
    assert_eq!(f.device.status(), HostStatus::Ready);
    assert!(f.events.lock().unwrap().contains(&Event::Unlocked));
    let again = page(
        &f.device,
        json!({"type": "create", "passphrase": "another passphrase", "name": "x"}),
    )
    .await;
    assert!(again.is_err(), "a set-up device isn't set up twice");
}

#[tokio::test]
async fn lock_and_unlock_with_the_passphrase() {
    let f = device(Files::memory());
    create(&f.device).await;
    ok(&f.device, json!({"type": "lock"})).await;
    assert_eq!(f.device.status(), HostStatus::Locked);
    let Body::Error { code, .. } = f
        .device
        .browser(Request::List {
            origin: "https://example.com".into(),
        })
        .await
    else {
        panic!("a locked device lists nothing");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::Locked);
    let wrong = page(
        &f.device,
        json!({"type": "unlock", "passphrase": "not the passphrase"}),
    )
    .await
    .unwrap_err();
    assert_eq!(
        deadbolt_engine::code(&wrong),
        Some(deadbolt_proto::daemon::ErrorCode::WrongPassphrase)
    );
    ok(
        &f.device,
        json!({"type": "unlock", "passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(f.device.status(), HostStatus::Ready);
}

fn save(origin: &str, user: &str, password: &str) -> Request {
    serde_json::from_value(json!({
        "type": "save",
        "origin": origin,
        "entry": {"title": "Example", "url": format!("{origin}/login"), "username": user, "password": password},
    }))
    .unwrap()
}

#[tokio::test]
async fn saves_lists_and_fills_a_login() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    let Body::Save { login, created } = f.device.browser(save(origin, "ada", "hunter22!x")).await
    else {
        panic!("saved");
    };
    assert!(created);
    let Body::List { accounts, .. } = f
        .device
        .browser(Request::List {
            origin: origin.into(),
        })
        .await
    else {
        panic!("listed");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].username.as_deref(), Some("ada"));
    let fill: Request = serde_json::from_value(
        json!({"type": "fill", "origin": origin, "ref": login, "want": ["password"]}),
    )
    .unwrap();
    let Body::Fill { values } = f.device.browser(fill).await else {
        panic!("filled");
    };
    assert_eq!(values.password.unwrap().expose(), "hunter22!x");
    let other: Request = serde_json::from_value(
        json!({"type": "fill", "origin": "https://evil.test", "ref": login, "want": ["password"]}),
    )
    .unwrap();
    assert!(matches!(f.device.browser(other).await, Body::Error { .. }));
    let items = ok(&f.device, json!({"type": "items"})).await;
    assert_eq!(items["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_store_survives_a_reload_from_indexeddb() {
    let files = Files::load(Vec::new());
    let f = device(files.clone());
    let persist = {
        let files = files.clone();
        let stored = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let held = stored.clone();
        tokio::spawn(async move {
            loop {
                files.dirty().await;
                let (ops, written) = files.take();
                let mut stored = held.lock().unwrap();
                for op in ops {
                    files::apply(&mut stored, op);
                }
                drop(stored);
                files.flushed(written);
            }
        });
        stored
    };
    create(&f.device).await;
    f.device
        .browser(save("https://example.com", "ada", "hunter22!x"))
        .await;
    ok(&f.device, json!({"type": "lock"})).await;
    let chunks: Vec<_> = persist
        .lock()
        .unwrap()
        .iter()
        .map(|((path, at), bytes): (&(String, u64), &Vec<u8>)| (path.clone(), *at, bytes.clone()))
        .collect();
    let reloaded = device(Files::load(chunks));
    assert_eq!(reloaded.device.status(), HostStatus::Locked);
    ok(
        &reloaded.device,
        json!({"type": "unlock", "passphrase": "correct horse battery"}),
    )
    .await;
    let items = ok(&reloaded.device, json!({"type": "items"})).await;
    assert_eq!(items["items"].as_array().unwrap().len(), 1);
}

async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    for _ in 0..200 {
        if let Some(found) = probe().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_joins_with_the_code_another_shows_and_items_replicate() {
    let a = device(Files::memory());
    create(&a.device).await;
    let shown = ok(&a.device, json!({"type": "device-add"})).await;
    let code = shown["code"].as_str().unwrap().to_owned();
    assert_eq!(code.split('-').count(), 4, "{code}");
    let a = Arc::new(a);
    let inviter = a.clone();
    let waiting =
        tokio::spawn(
            async move { page(&inviter.device, json!({"type": "device-add-wait"})).await },
        );

    let b_files = Files::memory();
    let b = device(b_files.clone());
    let arrived = ok(
        &b.device,
        json!({"type": "join-start", "code": code, "name": "Phone"}),
    )
    .await;
    assert_eq!(arrived["vault"], "personal");
    assert_eq!(arrived["inviter"], "Chrome on Linux");
    // The vault waits in memory: nothing is stored before the passphrase.
    assert!(b_files.paths().is_empty(), "{:?}", b_files.paths());
    let status = ok(&b.device, json!({"type": "status"})).await;
    assert_eq!(status["joined"]["vault"], "personal");
    ok(
        &b.device,
        json!({"type": "join-finish", "passphrase": "another good passphrase"}),
    )
    .await;
    assert_eq!(b.device.status(), HostStatus::Ready);

    let added = waiting.await.unwrap().unwrap();
    assert_eq!(added["name"], "Phone");

    a.device
        .browser(save("https://example.com", "ada", "hunter22!x"))
        .await;
    eventually(async || {
        let items = ok(&b.device, json!({"type": "items"})).await;
        (items["items"].as_array().unwrap().len() == 1).then_some(())
    })
    .await;
    b.device
        .browser(save("https://other.example", "bob", "pa55word!!"))
        .await;
    eventually(async || {
        let items = ok(&a.device, json!({"type": "items"})).await;
        (items["items"].as_array().unwrap().len() == 2).then_some(())
    })
    .await;
    let devices = ok(&a.device, json!({"type": "devices"})).await;
    assert_eq!(devices["devices"].as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_join_before_the_passphrase_saves_nothing() {
    let a = Arc::new(device(Files::memory()));
    create(&a.device).await;
    let shown = ok(&a.device, json!({"type": "device-add"})).await;
    let code = shown["code"].as_str().unwrap().to_owned();
    let inviter = a.clone();
    let waiting =
        tokio::spawn(
            async move { page(&inviter.device, json!({"type": "device-add-wait"})).await },
        );
    let b_files = Files::memory();
    let b = device(b_files.clone());
    ok(
        &b.device,
        json!({"type": "join-start", "code": code, "name": "Laptop"}),
    )
    .await;
    waiting.await.unwrap().unwrap();
    ok(&b.device, json!({"type": "join-cancel"})).await;
    assert!(b_files.paths().is_empty());
    assert_eq!(b.device.status(), HostStatus::NotSetUp);
    let status = ok(&b.device, json!({"type": "status"})).await;
    assert!(status.get("joined").is_none());
}

fn request(value: Value) -> Request {
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn passkeys_register_and_sign_with_the_passphrase_as_verification() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    // 16 bytes of base64url.
    let challenge = "AAECAwQFBgcICQoLDA0ODw";
    let Body::Passkeys(listed) = f
        .device
        .browser(request(json!({"type": "passkey-list", "origin": origin})))
        .await
    else {
        panic!("listed");
    };
    assert!(listed.passkeys.is_empty());
    assert!(listed.can_verify_passphrase && !listed.can_verify);
    let create = |verify: &str, passphrase: Option<&str>| {
        let mut body = json!({
            "type": "passkey-create", "origin": origin, "challenge": challenge,
            "user": {"id": "dXNlcg", "name": "ada"}, "userVerification": verify,
        });
        if let Some(p) = passphrase {
            body["passphrase"] = json!(p);
        }
        request(body)
    };
    let Body::Error { code, .. } = f.device.browser(create("required", None)).await else {
        panic!("a site that requires verification gets the passphrase asked");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::Forbidden);
    let Body::Error { code, .. } = f
        .device
        .browser(create("required", Some("not it at all")))
        .await
    else {
        panic!("a wrong passphrase verifies nothing");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::WrongPassphrase);
    let Body::PasskeyCreated(made) = f
        .device
        .browser(create("required", Some("correct horse battery")))
        .await
    else {
        panic!("registered");
    };
    assert!(made.verified);
    let Body::PasskeyAssertion(signed) = f
        .device
        .browser(request(json!({
            "type": "passkey-get", "origin": origin, "ref": made.passkey,
            "challenge": challenge, "userVerification": "preferred",
        })))
        .await
    else {
        panic!("signed");
    };
    assert_eq!(signed.credential_id, made.credential_id);
    assert!(!signed.verified, "no passphrase: not verified");
    let Body::Error { code, .. } = f
        .device
        .browser(request(json!({
            "type": "passkey-get", "origin": "https://evil.test", "ref": made.passkey,
            "challenge": challenge, "userVerification": "preferred",
        })))
        .await
    else {
        panic!("another site gets no signature");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::DomainMismatch);
}

#[tokio::test]
async fn generated_passwords_are_saved_by_their_id() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    let Body::Generate {
        password,
        generated,
    } = f
        .device
        .browser(request(json!({"type": "generate", "origin": origin})))
        .await
    else {
        panic!("generated");
    };
    // It went into the page: kept until it's saved.
    let kept = f
        .device
        .browser(request(
            json!({"type": "generate-keep", "origin": origin, "generated": generated}),
        ))
        .await;
    assert!(matches!(kept, Body::GenerateKeep));
    let Body::Save { login, created } = f
        .device
        .browser(request(json!({
            "type": "save", "origin": origin,
            "entry": {"title": "Example", "url": "https://example.com/signup", "username": "ada", "generated": generated},
        })))
        .await
    else {
        panic!("saved");
    };
    assert!(created);
    let Body::Fill { values } = f
        .device
        .browser(request(
            json!({"type": "fill", "origin": origin, "ref": login, "want": ["password"]}),
        ))
        .await
    else {
        panic!("filled");
    };
    assert_eq!(values.password.unwrap().expose(), password.expose());
}

#[tokio::test]
async fn erasing_needs_the_passphrase_and_leaves_nothing() {
    let files = Files::memory();
    let f = device(files.clone());
    create(&f.device).await;
    assert!(
        page(
            &f.device,
            json!({"type": "forget", "passphrase": "wrong one!"})
        )
        .await
        .is_err()
    );
    assert_eq!(f.device.status(), HostStatus::Ready);
    ok(
        &f.device,
        json!({"type": "forget", "passphrase": "correct horse battery"}),
    )
    .await;
    assert!(files.paths().is_empty());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_nobody_shows_says_so_in_the_desktop_s_words_and_saves_nothing() {
    let files = Files::memory();
    let f = device(files.clone());
    let f = Fixture {
        device: f.device.with_pairing(PairingOptions {
            find_timeout: Duration::from_secs(2),
            ..PairingOptions::default()
        }),
        events: f.events,
    };
    let error = page(
        &f.device,
        json!({"type": "join-start", "code": "violin-garden-tiger-lamp", "name": "Chrome"}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "No device is showing that code.");
    assert!(files.paths().is_empty());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
}
