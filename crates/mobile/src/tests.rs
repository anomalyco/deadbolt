use std::path::Path;
use std::sync::Arc;

use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, VaultOffer,
    VaultWelcome, fetch_join, publish_offer, publish_welcome,
};
use crate::{KdfParams, MobileFieldInput, MobileRemoteConfig, MobileSession, MobileVaultInfo};
use deadbolt_core::{Author, Error, Vault};
use deadbolt_remote::{FaultyObjStore, MemObjStore, ObjStore, Outbox, plan_push, push};

mod approve;
mod hardening;
mod iroh;
mod leave;
mod lifecycle;
mod pair;
mod pending;
mod qr_guards;
mod remote_durability;
mod sync;

pub(crate) const NOW: u64 = 1_800_000_000;
pub(crate) const PASS: &str = "correct-horse-battery-staple-99";

pub(crate) fn test_session(dir: &Path, name: &str) -> Arc<MobileSession> {
    MobileSession::setup_with_params(dir, PASS, name, KdfParams::FAST_TEST).unwrap()
}

pub(crate) fn field(name: &str, value: &str) -> MobileFieldInput {
    MobileFieldInput {
        name: name.into(),
        value: value.into(),
        kind: None,
    }
}

pub(crate) fn mem_remote(label: &str) -> (MemObjStore, MobileRemoteConfig) {
    let store = MemObjStore::new();
    let url = crate::remote::register_mem_store(label, store.clone());
    (
        store,
        MobileRemoteConfig::Webdav {
            url,
            username: None,
            password: None,
        },
    )
}

pub(crate) fn faulty_remote(label: &str) -> (FaultyObjStore, MobileRemoteConfig) {
    let store = FaultyObjStore::new();
    let url = crate::remote::register_faulty_store(label, store.clone());
    (
        store,
        MobileRemoteConfig::Webdav {
            url,
            username: None,
            password: None,
        },
    )
}

pub(crate) fn slow_remote(
    label: &str,
    delay: std::time::Duration,
) -> (FaultyObjStore, MobileRemoteConfig) {
    let store = FaultyObjStore::new();
    let url = crate::remote::register_slow_store(label, store.clone(), delay);
    (
        store,
        MobileRemoteConfig::Webdav {
            url,
            username: None,
            password: None,
        },
    )
}

pub(crate) fn pair_vault_over_remote(
    store: &(impl ObjStore + Sync),
    cfg: &MobileRemoteConfig,
    mac: &Author,
    mac_vault: &mut Vault,
    phone: &MobileSession,
    now_unix: u64,
    push_frames: bool,
) -> MobileVaultInfo {
    let vid_str = mac_vault.id().to_string();
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr = invite.encode().unwrap().to_string();
    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: invite.expires_unix,
        vaults: vec![VaultOffer::from_vault(mac_vault, true)],
    };
    crate::remote::run_async(publish_offer(store, &invite, &offer)).unwrap();

    let mut joined = None;
    std::thread::scope(|s| {
        let h = s.spawn(|| {
            crate::remote::run_async(async {
                let j = loop {
                    if let Some(j) = fetch_join(store, &invite).await? {
                        break j;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                };
                let parsed = j.parse()?;
                let (_, consent) = parsed.vault_consents.into_iter().next().unwrap();
                mac_vault
                    .transact(
                        |w| {
                            w.add(mac, parsed.device_id, parsed.kem_pub, consent)?;
                            w.card(mac, parsed.device_id, parsed.net_pub, &parsed.device_name)?;
                            Ok::<_, Error>(())
                        },
                        |_, _| Ok(()),
                    )
                    .unwrap();
                if push_frames {
                    let all_frames: Vec<_> = mac_vault.frames().cloned().collect();
                    let plan = plan_push(
                        &mac_vault.id(),
                        Outbox {
                            frames: all_frames,
                            ..Outbox::default()
                        },
                    )
                    .unwrap();
                    push(store, &plan).await.unwrap();
                }
                let welcome = PairWelcome {
                    v: INVITE_VERSION,
                    inviter: mac.id().to_string(),
                    inviter_name: "Work Mac".into(),
                    vaults: vec![VaultWelcome::from_vault(mac_vault, None, Some(cfg.clone()))],
                };
                publish_welcome(store, &invite, &welcome).await
            })
        });
        let mut res = phone.accept_qr_invite(qr, vec![vid_str], now_unix).unwrap();
        h.join().unwrap().unwrap();
        joined = Some(res.remove(0));
    });
    joined.unwrap()
}
