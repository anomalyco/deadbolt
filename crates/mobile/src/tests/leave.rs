//! Leaving a vault from this device: a sole member deletes it, a member
//! hands its own removal to another over `deadbolt/sync/1`, and `force`
//! deletes here without the hand-off.

use std::path::Path;
use std::time::Duration;

use deadbolt_core::VaultId;
use deadbolt_net::{NodeConfig, PairingOptions, Rendezvous};

use super::{PASS, test_session};
use crate::{MobileError, MobileSession};

const PAIR_OPTIONS: PairingOptions = PairingOptions {
    ttl: Duration::from_secs(120),
    find_timeout: Duration::from_secs(30),
};

fn start_network(session: &MobileSession, rendezvous: &Path) {
    let key = {
        let guard = session.state.inner.lock().unwrap();
        *guard.as_ref().unwrap().engine.keys().net_key().to_bytes()
    };
    let mut config = NodeConfig::local_only(key);
    config.rendezvous = Rendezvous::Dir(rendezvous.to_path_buf());
    session.start_network_with_config(config).unwrap();
}

fn vault_dirs(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir.join("v"))
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_sole_member_deletes_only_when_asked_and_it_stays_gone() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "Sam's iPhone");
    let solo = session.create_vault("solo".into()).unwrap().vault;
    session.create_vault("kept".into()).unwrap();

    let refused = session.leave_vault(Some("solo".into()), false, false);
    assert!(
        matches!(refused, Err(MobileError::InvalidInput { .. })),
        "{refused:?}"
    );
    assert_eq!(session.list_vaults().unwrap().len(), 2);

    assert!(
        !session
            .leave_vault(Some("solo".into()), false, true)
            .unwrap()
    );
    let names: Vec<_> = session
        .list_vaults()
        .unwrap()
        .into_iter()
        .map(|v| v.name)
        .collect();
    assert_eq!(names, ["kept"]);
    assert!(!vault_dirs(dir.path()).contains(&solo.id));
    assert!(vault_dirs(dir.path()).iter().all(|n| !n.starts_with('.')));

    session.lock();
    let again =
        MobileSession::unlock_passphrase(dir.path().display().to_string(), PASS.into()).unwrap();
    let names: Vec<_> = again
        .list_vaults()
        .unwrap()
        .into_iter()
        .map(|v| v.name)
        .collect();
    assert_eq!(names, ["kept"]);
    again.create_vault("solo".into()).unwrap();
}

#[test]
fn force_deletes_here_without_a_hand_off() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    let b = test_session(b_dir.path(), "Beta iPhone");
    let vault = a.create_vault("work".into()).unwrap().vault;
    b.pair_local(&a, VaultId::from_hex(&vault.id).unwrap())
        .unwrap();
    assert_eq!(b.list_vaults().unwrap().len(), 1);

    assert!(!b.leave_vault(Some(vault.id.clone()), true, false).unwrap());
    assert!(b.list_vaults().unwrap().is_empty());
    assert!(!vault_dirs(b_dir.path()).contains(&vault.id));
    // Nothing reached A: it still lists B until someone removes it.
    assert_eq!(a.list_devices(Some(vault.id)).unwrap().len(), 2);
}

#[test]
fn an_offline_leave_reports_no_one_reachable_and_keeps_the_vault() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    let b = test_session(b_dir.path(), "Beta iPhone");
    let vault = a.create_vault("work".into()).unwrap().vault;
    b.pair_local(&a, VaultId::from_hex(&vault.id).unwrap())
        .unwrap();

    // Beta has no route to Alpha and no remote: the hand-off fails, and the
    // remote fallback fails too, but nothing is deleted here.
    let left = b.leave_vault(Some("work".into()), false, false);
    assert!(
        matches!(&left, Err(MobileError::Network { message })
            if message == "no other device in work is reachable"),
        "{left:?}"
    );
    assert_eq!(b.list_vaults().unwrap().len(), 1);
    assert!(vault_dirs(b_dir.path()).contains(&vault.id));
}

#[test]
fn leaving_hands_the_removal_to_another_member() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    let b = test_session(b_dir.path(), "Beta iPhone");
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());
    let vault = a.create_vault("work".into()).unwrap().vault;

    let handle = a
        .start_iroh_add_with_options(Some("work".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    let joiner = b.clone();
    let join = std::thread::spawn(move || joiner.join_iroh_with_options(code, PAIR_OPTIONS));
    handle.wait_for_device().unwrap();
    join.join().unwrap().unwrap();
    let b_device = b.device_id().unwrap();

    assert!(b.leave_vault(Some("work".into()), false, false).unwrap());
    assert!(b.list_vaults().unwrap().is_empty());
    let left = a.list_devices(Some(vault.id)).unwrap();
    assert!(left.iter().all(|d| d.id != b_device), "{left:?}");
}
