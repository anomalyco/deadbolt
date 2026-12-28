//! Blind-store remote backends (`deadbolt-remote`), strict LAN URL validation,
//! and saved sync metadata for `deadbolt-mobile`.

pub(crate) mod recover;
pub(crate) mod sync;

#[cfg(test)]
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::{Mutex, PoisonError};
use std::task::Poll;
#[cfg(test)]
use std::time::Duration;

use deadbolt_core::VaultId;
use deadbolt_engine::VaultStore;
use deadbolt_engine::store::{get_json, set_json};
use deadbolt_remote::sigv4::Credentials;
use deadbolt_remote::{
    Addressing, ByteRange, DavAuth, ObjStore, PutOutcome, RemoteAnomaly, RemoteError, S3Config,
    S3ObjStore, SyncAnchor, WebDavConfig, WebDavObjStore,
};
#[cfg(test)]
use deadbolt_remote::{FaultyObjStore, MemObjStore};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::types::{MobileError, MobileRemoteConfig, MobileRemoteInfo, Result};

#[cfg(test)]
pub(crate) use test_registry::{register_faulty_store, register_mem_store, register_slow_store};

/// The one Tokio runtime every mobile network task runs on: approved sync,
/// pairing and approval work all share its two worker threads.
pub(crate) fn shared_runtime() -> Result<&'static tokio::runtime::Runtime> {
    static RT: OnceLock<std::result::Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| MobileError::Io { message: e.clone() })
}

/// Runs an async future on a shared Tokio runtime from a fresh OS thread so
/// synchronous UniFFI calls never panic even when invoked inside `#[tokio::test]`.
pub(crate) fn run_async<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    let rt = shared_runtime()?;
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

/// Maximum number of concurrent object GET/DELETE requests in flight during a
/// remote sync or recovery pass.
pub(crate) const REMOTE_CONCURRENCY: usize = 16;

/// Drives `f` over `items` with up to `limit` futures in flight at once,
/// returning results in input order or the first error encountered.
///
/// Dropping the returned future cancels all in-flight operations.
pub(crate) async fn try_map_concurrent<I, T, O, E, F, Fut>(
    items: I,
    limit: usize,
    mut f: F,
) -> std::result::Result<Vec<O>, E>
where
    I: IntoIterator<Item = T>,
    F: FnMut(T) -> Fut,
    Fut: Future<Output = std::result::Result<O, E>>,
{
    let mut iter = items.into_iter().enumerate();
    let cap = limit.max(1);
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(cap);
    let mut results: Vec<Option<O>> = Vec::new();

    poll_fn(|cx| {
        while in_flight.len() < cap {
            let Some((idx, item)) = iter.next() else {
                break;
            };
            if idx >= results.len() {
                results.resize_with(idx + 1, || None);
            }
            in_flight.push((idx, Box::pin(f(item))));
        }

        let mut i = 0;
        while i < in_flight.len() {
            match in_flight[i].1.as_mut().poll(cx) {
                Poll::Ready(Ok(val)) => {
                    let (idx, _) = in_flight.swap_remove(i);
                    results[idx] = Some(val);
                    if let Some((next_idx, item)) = iter.next() {
                        if next_idx >= results.len() {
                            results.resize_with(next_idx + 1, || None);
                        }
                        in_flight.push((next_idx, Box::pin(f(item))));
                    }
                }
                Poll::Ready(Err(err)) => {
                    in_flight.clear();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    i += 1;
                }
            }
        }

        if in_flight.is_empty() {
            Poll::Ready(Ok(std::mem::take(&mut results)
                .into_iter()
                .flatten()
                .collect()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Whether `ip` is permitted for local/LAN QR pairing: ONLY explicit loopback
/// (`127.0.0.0/8`, `::1`), RFC 1918 private LAN (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`), or IPv6 ULA (`fc00::/7`).
pub fn is_allowed_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && (v4.is_loopback() || v4.is_private())
        }
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
            {
                return false;
            }
            if v6.segments()[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                return false;
            }
            v6.is_loopback() || v6.is_unique_local()
        }
    }
}

/// Checks that a LAN pairing HTTP URL targets a canonical literal loopback or
/// RFC 1918 / ULA IP with an explicit port.
pub fn validate_lan_pair_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| MobileError::InvalidInput {
            message: "LAN pairing URL must start with http:// or https://".into(),
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(MobileError::InvalidInput {
            message: "LAN pairing URL must be a bare IP:PORT endpoint".into(),
        });
    }
    let raw_ip: IpAddr = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (v6_str, port_part) =
            after_bracket
                .split_once(']')
                .ok_or_else(|| MobileError::InvalidInput {
                    message: "unclosed IPv6 bracket in LAN pairing URL".into(),
                })?;
        if !port_part
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(MobileError::InvalidInput {
                message: "LAN pairing URL must include an explicit port".into(),
            });
        }
        let v6: Ipv6Addr = v6_str.parse().map_err(|_| MobileError::InvalidInput {
            message: "LAN pairing URL must target a canonical IPv6 literal".into(),
        })?;
        IpAddr::V6(v6)
    } else {
        let (v4_str, port_str) =
            authority
                .rsplit_once(':')
                .ok_or_else(|| MobileError::InvalidInput {
                    message: "LAN pairing URL must include an explicit port".into(),
                })?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MobileError::InvalidInput {
                message: "LAN pairing URL has an invalid port".into(),
            });
        }
        let v4: Ipv4Addr = v4_str.parse().map_err(|_| MobileError::InvalidInput {
            message: "LAN pairing URL must target a canonical IPv4 literal".into(),
        })?;
        if v4.to_string() != v4_str {
            return Err(MobileError::InvalidInput {
                message: "non-canonical IPv4 literal in LAN pairing URL".into(),
            });
        }
        IpAddr::V4(v4)
    };

    let url = Url::parse(trimmed).map_err(|e| MobileError::InvalidInput {
        message: format!("invalid LAN pairing URL: {e}"),
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port().is_none_or(|p| p == 0)
        || url.path() != "/"
        || trimmed.contains("..")
    {
        return Err(MobileError::InvalidInput {
            message: "LAN pairing URL must be a bare http(s) IP:PORT endpoint".into(),
        });
    }
    let parsed_ip = match url.host() {
        Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
        Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6),
        _ => {
            return Err(MobileError::InvalidInput {
                message: "LAN pairing URL must target a literal IP address".into(),
            });
        }
    };
    if parsed_ip != raw_ip || !is_allowed_lan_ip(parsed_ip) {
        return Err(MobileError::InvalidInput {
            message: format!("refusing non-LAN or reserved pairing IP {parsed_ip}"),
        });
    }
    Ok(url)
}

pub enum RemoteBackend {
    S3(S3ObjStore),
    Dav(WebDavObjStore),
    #[cfg(test)]
    Mem {
        store: FaultyObjStore,
        delay: Duration,
    },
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
                #[cfg(test)]
                if let Some(entry) = test_registry::lookup(url) {
                    return Ok(Self::Mem {
                        store: entry.store,
                        delay: entry.delay,
                    });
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
        validate_lan_pair_url(url)?;
        let cfg = WebDavConfig::new(url, DavAuth::None).map_err(remote_err)?;
        Ok(Self::Dav(WebDavObjStore::new(cfg).map_err(remote_err)?))
    }
}

#[cfg(test)]
async fn sleep_delay(delay: Duration) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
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
            #[cfg(test)]
            Self::Mem { store, delay } => {
                sleep_delay(*delay).await;
                store.put(name, bytes, create_only).await
            }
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
            #[cfg(test)]
            Self::Mem { store, delay } => {
                sleep_delay(*delay).await;
                store.get(name, range).await
            }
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
            #[cfg(test)]
            Self::Mem { store, delay } => {
                sleep_delay(*delay).await;
                store.list(prefix, after).await
            }
        }
    }

    async fn delete(&self, name: &str) -> std::result::Result<(), RemoteError> {
        match self {
            Self::S3(s) => s.delete(name).await,
            Self::Dav(s) => s.delete(name).await,
            #[cfg(test)]
            Self::Mem { store, delay } => {
                sleep_delay(*delay).await;
                store.delete(name).await
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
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
    let (kind, url, bucket, region, prefix, path_style) = remote_target_key(&saved.remote);
    let (username, has_credentials, has_session_token) = match &saved.remote {
        MobileRemoteConfig::S3 { session_token, .. } => (None, true, session_token.is_some()),
        MobileRemoteConfig::Webdav {
            username, password, ..
        } => (username.clone(), password.is_some(), false),
    };
    MobileRemoteInfo {
        vault_id: vault.to_string(),
        kind,
        url,
        bucket,
        region,
        prefix,
        username,
        has_credentials,
        path_style,
        has_session_token,
        anchored_streams: anchor.seen.len() as u32,
        last_sync: saved.last_sync,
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

#[cfg(test)]
mod test_registry {
    use super::*;

    const TEST_MEM_PREFIX: &str = "https://mem.deadbolt.test/";

    #[derive(Clone)]
    pub(super) struct TestStoreEntry {
        pub(super) store: FaultyObjStore,
        pub(super) delay: Duration,
    }

    static MEM_STORES: OnceLock<Mutex<BTreeMap<String, TestStoreEntry>>> = OnceLock::new();

    fn mem_registry() -> &'static Mutex<BTreeMap<String, TestStoreEntry>> {
        MEM_STORES.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    pub fn register_mem_store(name: &str, store: MemObjStore) -> String {
        register_faulty_store(name, FaultyObjStore::wrap(store))
    }

    pub fn register_faulty_store(name: &str, store: FaultyObjStore) -> String {
        register_slow_store(name, store, Duration::ZERO)
    }

    pub fn register_slow_store(name: &str, store: FaultyObjStore, delay: Duration) -> String {
        let url = format!("{TEST_MEM_PREFIX}{}/", name.trim_matches('/'));
        mem_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(url.clone(), TestStoreEntry { store, delay });
        url
    }

    pub(super) fn lookup(url: &str) -> Option<TestStoreEntry> {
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
}
