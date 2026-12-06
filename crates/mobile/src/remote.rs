//! Blind-store remote backends (`deadbolt-remote`), URL validation, and saved
//! sync metadata for `deadbolt-mobile`.

mod recover;
mod sync;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock, PoisonError};

use deadbolt_core::VaultId;
use deadbolt_engine::VaultStore;
use deadbolt_engine::store::{get_json, set_json};
use deadbolt_remote::sigv4::Credentials;
use deadbolt_remote::{
    Addressing, ByteRange, DavAuth, MemObjStore, ObjStore, PutOutcome, RemoteAnomaly, RemoteError,
    S3Config, S3ObjStore, SyncAnchor, WebDavConfig, WebDavObjStore,
};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

pub(crate) use recover::recover_from_remote;
pub(crate) use sync::{pull_vault, push_and_collect_vault};

use crate::types::{MobileError, MobileRemoteConfig, MobileRemoteInfo, Result};

const TEST_MEM_PREFIX: &str = "https://mem.deadbolt.test/";

static MEM_STORES: OnceLock<Mutex<BTreeMap<String, MemObjStore>>> = OnceLock::new();

fn mem_registry() -> &'static Mutex<BTreeMap<String, MemObjStore>> {
    MEM_STORES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Registers an in-memory `MemObjStore` at `https://mem.deadbolt.test/<name>/`
/// for deterministic offline sync, pairing, and approval integration tests.
#[doc(hidden)]
pub fn register_mem_store(name: &str, store: MemObjStore) -> String {
    let url = format!("{TEST_MEM_PREFIX}{}/", name.trim_matches('/'));
    mem_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(url.clone(), store);
    url
}

fn lookup_mem_store(url: &str) -> Option<MemObjStore> {
    if !url.starts_with(TEST_MEM_PREFIX) {
        return None;
    }
    let normalized = if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    };
    mem_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&normalized)
        .cloned()
}

/// Runs an async future on a shared Tokio runtime from a fresh OS thread so
/// synchronous UniFFI calls never panic even when invoked inside `#[tokio::test]`.
pub(crate) fn run_async<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    static RT: OnceLock<std::result::Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    let rt = RT
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| MobileError::Io { message: e.clone() })?;
    std::thread::scope(|s| {
        s.spawn(|| rt.block_on(fut)).join().unwrap_or_else(|_| {
            Err(MobileError::Io {
                message: "async runtime worker panicked".into(),
            })
        })
    })
}

pub(crate) fn remote_err(err: RemoteError) -> MobileError {
    match err {
        RemoteError::Config(message) => MobileError::InvalidInput { message },
        RemoteError::InvalidName(err) => MobileError::InvalidInput {
            message: err.to_string(),
        },
        other => MobileError::Network {
            message: other.to_string(),
        },
    }
}

/// Checks that a LAN pairing HTTP URL targets a local/private IP literal only
/// (never an arbitrary public internet host or credentialed URL).
pub fn validate_lan_pair_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|e| MobileError::InvalidInput {
        message: format!("invalid LAN pairing URL: {e}"),
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(MobileError::InvalidInput {
            message: "LAN pairing URL must be a bare http(s) IP endpoint".into(),
        });
    }
    let ip: IpAddr = match url.host() {
        Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
        Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6),
        _ => {
            return Err(MobileError::InvalidInput {
                message: "LAN pairing URL must target a local IP literal".into(),
            });
        }
    };
    let is_local = match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // RFC 6598 CGNAT / Tailscale 100.64.0.0/10
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    };
    if !is_local {
        return Err(MobileError::InvalidInput {
            message: format!("refusing non-local LAN pairing IP {ip}"),
        });
    }
    Ok(url)
}

pub enum RemoteBackend {
    S3(S3ObjStore),
    Dav(WebDavObjStore),
    Mem(MemObjStore),
}

impl RemoteBackend {
    pub fn open(config: &MobileRemoteConfig) -> Result<Self> {
        match config {
            MobileRemoteConfig::S3 {
                endpoint,
                bucket,
                region,
                prefix,
                path_style,
                access_key_id,
                secret_access_key,
                session_token,
            } => {
                let mut creds = Credentials::new(access_key_id, secret_access_key);
                if let Some(tok) = session_token {
                    creds = creds.with_session_token(tok);
                }
                let addressing = if *path_style {
                    Addressing::Path
                } else {
                    Addressing::VirtualHost
                };
                let cfg = S3Config::new(endpoint, bucket, region, prefix, addressing, creds)
                    .map_err(remote_err)?;
                if cfg.is_plaintext() {
                    return Err(MobileError::InvalidInput {
                        message: "refusing plaintext http:// S3 endpoint".into(),
                    });
                }
                Ok(Self::S3(S3ObjStore::new(cfg).map_err(remote_err)?))
            }
            MobileRemoteConfig::Webdav {
                url,
                username,
                password,
            } => {
                if let Some(mem) = lookup_mem_store(url) {
                    return Ok(Self::Mem(mem));
                }
                let auth = match (username, password) {
                    (Some(u), Some(p)) => DavAuth::Basic {
                        user: u.clone(),
                        password: Zeroizing::new(p.clone()),
                    },
                    (None, Some(tok)) => DavAuth::Bearer(Zeroizing::new(tok.clone())),
                    (Some(_), None) => {
                        return Err(MobileError::InvalidInput {
                            message: "WebDAV username requires a password".into(),
                        });
                    }
                    (None, None) => DavAuth::None,
                };
                let cfg = WebDavConfig::new(url, auth).map_err(remote_err)?;
                if cfg.is_plaintext() {
                    return Err(MobileError::InvalidInput {
                        message: "refusing plaintext http:// WebDAV endpoint".into(),
                    });
                }
                Ok(Self::Dav(WebDavObjStore::new(cfg).map_err(remote_err)?))
            }
        }
    }

    pub fn open_lan_pair(url: &str) -> Result<Self> {
        if let Some(mem) = lookup_mem_store(url) {
            return Ok(Self::Mem(mem));
        }
        validate_lan_pair_url(url)?;
        let cfg = WebDavConfig::new(url, DavAuth::None).map_err(remote_err)?;
        Ok(Self::Dav(WebDavObjStore::new(cfg).map_err(remote_err)?))
    }
}

impl ObjStore for RemoteBackend {
    async fn put(
        &self,
        name: &str,
        bytes: &[u8],
        create_only: bool,
    ) -> std::result::Result<PutOutcome, RemoteError> {
        match self {
            Self::S3(s) => s.put(name, bytes, create_only).await,
            Self::Dav(s) => s.put(name, bytes, create_only).await,
            Self::Mem(s) => s.put(name, bytes, create_only).await,
        }
    }

    async fn get(
        &self,
        name: &str,
        range: Option<ByteRange>,
    ) -> std::result::Result<Option<Vec<u8>>, RemoteError> {
        match self {
            Self::S3(s) => s.get(name, range).await,
            Self::Dav(s) => s.get(name, range).await,
            Self::Mem(s) => s.get(name, range).await,
        }
    }

    async fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
    ) -> std::result::Result<Vec<String>, RemoteError> {
        match self {
            Self::S3(s) => s.list(prefix, after).await,
            Self::Dav(s) => s.list(prefix, after).await,
            Self::Mem(s) => s.list(prefix, after).await,
        }
    }

    async fn delete(&self, name: &str) -> std::result::Result<(), RemoteError> {
        match self {
            Self::S3(s) => s.delete(name).await,
            Self::Dav(s) => s.delete(name).await,
            Self::Mem(s) => s.delete(name).await,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct SavedRemote {
    pub remote: MobileRemoteConfig,
    #[serde(default)]
    pub last_sync: Option<u64>,
}

fn meta_key(vault: &VaultId, suffix: &str) -> String {
    format!("vault/{vault}/{suffix}")
}

pub(crate) fn load_saved(store: &dyn VaultStore, vault: &VaultId) -> Result<Option<SavedRemote>> {
    get_json::<Option<SavedRemote>>(store, &meta_key(vault, "remote"))
        .map(Option::flatten)
        .map_err(MobileError::from_anyhow)
}

pub(crate) fn save_saved(
    store: &dyn VaultStore,
    vault: &VaultId,
    saved: Option<&SavedRemote>,
) -> Result<()> {
    set_json(store, &meta_key(vault, "remote"), &saved).map_err(MobileError::from_anyhow)
}

pub(crate) fn load_anchor(store: &dyn VaultStore, vault: &VaultId) -> Result<SyncAnchor> {
    match store
        .meta_get(&meta_key(vault, "anchor"))
        .map_err(MobileError::from_anyhow)?
    {
        Some(bytes) if !bytes.is_empty() => {
            SyncAnchor::decode(&bytes).map_err(|e| MobileError::Corrupt {
                message: format!("sync anchor: {e}"),
            })
        }
        _ => Ok(SyncAnchor::default()),
    }
}

pub(crate) fn save_anchor(
    store: &dyn VaultStore,
    vault: &VaultId,
    anchor: &SyncAnchor,
) -> Result<()> {
    store
        .meta_set(&meta_key(vault, "anchor"), &anchor.encode())
        .map_err(MobileError::from_anyhow)
}

pub(crate) fn remote_target_key(
    cfg: &MobileRemoteConfig,
) -> (String, String, Option<String>, Option<String>, String, bool) {
    match cfg {
        MobileRemoteConfig::S3 {
            endpoint,
            bucket,
            region,
            prefix,
            path_style,
            ..
        } => (
            "s3".into(),
            endpoint.clone(),
            Some(bucket.clone()),
            Some(region.clone()),
            prefix.clone(),
            *path_style,
        ),
        MobileRemoteConfig::Webdav { url, .. } => (
            "webdav".into(),
            url.clone(),
            None,
            None,
            String::new(),
            false,
        ),
    }
}

pub(crate) fn build_remote_info(
    vault: &VaultId,
    saved: &SavedRemote,
    anchor: &SyncAnchor,
) -> MobileRemoteInfo {
    match &saved.remote {
        MobileRemoteConfig::S3 {
            endpoint,
            bucket,
            region,
            prefix,
            ..
        } => MobileRemoteInfo {
            vault_id: vault.to_string(),
            kind: "s3".into(),
            url: endpoint.clone(),
            bucket: Some(bucket.clone()),
            region: Some(region.clone()),
            prefix: prefix.clone(),
            username: None,
            has_credentials: true,
            anchored_streams: anchor.seen.len() as u32,
            last_sync: saved.last_sync,
        },
        MobileRemoteConfig::Webdav {
            url,
            username,
            password,
        } => MobileRemoteInfo {
            vault_id: vault.to_string(),
            kind: "webdav".into(),
            url: url.clone(),
            bucket: None,
            region: None,
            prefix: String::new(),
            username: username.clone(),
            has_credentials: password.is_some(),
            anchored_streams: anchor.seen.len() as u32,
            last_sync: saved.last_sync,
        },
    }
}

pub(crate) fn describe_anomaly(anomaly: &RemoteAnomaly) -> String {
    match anomaly {
        RemoteAnomaly::RemoteRegressed {
            log,
            author,
            expected_seq,
            ..
        } => format!(
            "store lost or swapped {author}'s {log:?} frame {expected_seq} (rollback detected)"
        ),
        RemoteAnomaly::Withheld {
            author,
            required_seq,
            ..
        } => format!("store withholds {author}'s data frame {required_seq}"),
        RemoteAnomaly::StreamHole {
            log,
            author,
            missing_seq,
            ..
        } => format!("{author}'s {log:?} stream skips frame {missing_seq}"),
        RemoteAnomaly::StreamGap {
            log,
            author,
            observed_seq,
            ..
        } => format!("{author}'s {log:?} frame {observed_seq} skips unseen frames"),
        RemoteAnomaly::ChainBroken {
            log, author, seq, ..
        } => format!("{author}'s {log:?} frame {seq} breaks hash chain"),
        RemoteAnomaly::FraudWiped { .. } => "store deleted a fraud proof".into(),
        RemoteAnomaly::Mismatched { name, reason } => format!("{name}: {reason}"),
        RemoteAnomaly::SelfRollback(_) => {
            "this device's stream moved on the store without it; refusing to push".into()
        }
    }
}
