use std::path::Path;
use std::sync::Arc;

use crate::{KdfParams, MobileFieldInput, MobileRemoteConfig, MobileSession};
use deadbolt_remote::{FaultyObjStore, MemObjStore};

mod approve;
mod lifecycle;
mod pair;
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
