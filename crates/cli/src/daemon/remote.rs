//! A vault's blind remote (S3/R2/MinIO or WebDAV): its config and
//! credentials, the sync anchor, `remote-sync` ([`sync`]) and zero-state
//! `recover` ([`recover`]).
//!
//! Everything here lives in the vault's own sealed local state
//! (`v/<vault>/local-<m>.sealed`, `vault/<id>/<name>` metadata):
//!
//! ```text
//! vault/<id>/remote   JSON {remote, last_sync}: where, and the credentials
//! vault/<id>/anchor   SyncAnchor: every stream tip this device accepted
//! vault/<id>/proofs   fraud proofs fetched from x/ (engine-owned)
//! ```
//!
//! Credentials arrive in [`Secret`]s, are sealed at rest, and never leave
//! the daemon: [`RemoteInfo`] says only whether one is set.

mod recover;
pub(crate) mod store;
mod sync;
#[cfg(test)]
mod tests;

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use anyhow::{Context, Result, bail};
use deadbolt_core::VaultId;
use deadbolt_proto::daemon::{RemoteInfo, RemoteInput, VaultState};
use deadbolt_remote::SyncAnchor;
use serde::{Deserialize, Serialize};

use super::session::{get_json, set_json};
use super::{Daemon, Session};
use crate::protocol::{Command, Reply};

pub(crate) use store::Remote;

/// Maximum number of concurrent object GET/DELETE requests in flight during a
/// remote sync or recovery pass.
pub(super) const REMOTE_CONCURRENCY: usize = 16;

/// Drives `f` over `items` with up to `limit` futures in flight at once,
/// returning results in input order or the first error encountered.
///
/// Dropping the returned future cancels all in-flight operations.
pub(super) async fn try_map_concurrent<I, T, O, E, F, Fut>(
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

/// A vault's remote as stored.
#[derive(Serialize, Deserialize)]
pub(crate) struct Saved {
    pub remote: RemoteInput,
    #[serde(default)]
    pub last_sync: Option<u64>,
}

fn meta(vault: &VaultId, name: &str) -> String {
    format!("vault/{vault}/{name}")
}

pub(crate) fn load(s: &Session, vault: &VaultId) -> Result<Option<Saved>> {
    Ok(get_json::<Option<Saved>>(s.store(), &meta(vault, "remote"))?.flatten())
}

pub(crate) fn save(s: &Session, vault: &VaultId, saved: Option<&Saved>) -> Result<()> {
    set_json(s.store(), &meta(vault, "remote"), &saved)
}

pub(super) fn load_anchor(s: &Session, vault: &VaultId) -> Result<SyncAnchor> {
    match s.store().meta_get(&meta(vault, "anchor"))? {
        Some(bytes) if !bytes.is_empty() => {
            SyncAnchor::decode(&bytes).context("reading the sync anchor")
        }
        _ => Ok(SyncAnchor::default()),
    }
}

pub(super) fn save_anchor(s: &Session, vault: &VaultId, anchor: &SyncAnchor) -> Result<()> {
    s.store().meta_set(&meta(vault, "anchor"), &anchor.encode())
}

pub(super) type TargetKey = (String, String, Option<String>, Option<String>, String, bool);

/// Which store `saved` names (credentials aside).
pub(super) fn target(vault: &VaultId, saved: &Saved) -> TargetKey {
    let i = info(vault, saved, &SyncAnchor::default());
    let path_style = matches!(
        &saved.remote,
        RemoteInput::S3 {
            path_style: true,
            ..
        }
    );
    (i.kind, i.url, i.bucket, i.region, i.prefix, path_style)
}

/// Verifies that the active session epoch and stored remote target for `vault`
/// still match what a sync started with, before persisting `SyncAnchor` or
/// `last_sync`.
pub(super) fn ensure_remote_unchanged(
    s: &Session,
    vault: &VaultId,
    epoch: u64,
    expected: &TargetKey,
) -> Result<()> {
    if s.epoch != epoch {
        bail!("session changed during remote sync; anchor not saved");
    }
    let current = load(s, vault)?.map(|saved| target(vault, &saved));
    if current.as_ref() != Some(expected) {
        bail!("remote configuration changed during sync; anchor not saved");
    }
    Ok(())
}

/// What `remote show` says: where, never the secrets.
pub(super) fn info(vault: &VaultId, saved: &Saved, anchor: &SyncAnchor) -> RemoteInfo {
    let mut info = RemoteInfo {
        vault: vault.to_string(),
        kind: String::new(),
        url: String::new(),
        bucket: None,
        region: None,
        prefix: String::new(),
        username: None,
        credentials: true,
        anchored: anchor.seen.len(),
        last_sync: saved.last_sync,
    };
    match &saved.remote {
        RemoteInput::S3 {
            endpoint,
            bucket,
            region,
            prefix,
            ..
        } => {
            info.kind = "s3".into();
            info.url = endpoint.clone();
            info.bucket = Some(bucket.clone());
            info.region = Some(region.clone());
            info.prefix = prefix.clone();
        }
        RemoteInput::Webdav {
            url,
            username,
            password,
        } => {
            info.kind = "webdav".into();
            info.url = url.clone();
            info.username = username.clone();
            info.credentials = password.is_some();
        }
    }
    info
}

/// A vault's whole state: the engine's, plus its pack and its remote.
pub(super) fn vault_state(s: &Session, vault: &VaultId) -> Result<VaultState> {
    let mut state = s.vault_state(vault);
    state.generation = s.store.pack_generation(*vault)?;
    state.remote = load(s, vault)?
        .map(|saved| info(vault, &saved, &load_anchor(s, vault).unwrap_or_default()));
    Ok(state)
}

impl Daemon {
    pub(super) async fn remote_command(&self, command: Command) -> Result<Reply> {
        match command {
            Command::RemoteSet { vault, remote } => {
                // Refuse a config no request could be made with, before storing it.
                Remote::open(&remote)?;
                let id = self.with(|s| s.resolve(vault.as_deref()))?;
                let lock = self.remote_lock(id);
                let _guard = lock.lock().await;
                self.with(|s| {
                    if s.resolve(vault.as_deref())? != id {
                        bail!("vault changed while waiting for remote sync; try again");
                    }
                    let before = load(s, &id)?.map(|old| target(&id, &old));
                    let saved = Saved {
                        remote,
                        last_sync: None,
                    };
                    // Another store: what this device accepted from the old
                    // one says nothing about it. The anchor goes first, so a
                    // crash between the two writes can't leave a fresh store
                    // judged by an old anchor (a false `RemoteRegressed`).
                    if before != Some(target(&id, &saved)) {
                        save_anchor(s, &id, &SyncAnchor::default())?;
                    }
                    save(s, &id, Some(&saved))?;
                    let info = info(&id, &saved, &load_anchor(s, &id)?);
                    Ok(Reply::Remote { remote: Some(info) })
                })
            }
            Command::RemoteShow { vault } => self.with(|s| {
                let id = s.resolve(vault.as_deref())?;
                let anchor = load_anchor(s, &id)?;
                let remote = load(s, &id)?.map(|saved| info(&id, &saved, &anchor));
                Ok(Reply::Remote { remote })
            }),
            Command::RemoteRemove { vault } => {
                let id = self.with(|s| s.resolve(vault.as_deref()))?;
                let lock = self.remote_lock(id);
                let _guard = lock.lock().await;
                self.with(|s| {
                    if s.resolve(vault.as_deref())? != id {
                        bail!("vault changed while waiting for remote sync; try again");
                    }
                    save(s, &id, None)?;
                    save_anchor(s, &id, &SyncAnchor::default())?;
                    Ok(Reply::Remote { remote: None })
                })
            }
            Command::RemoteSync { vault } => {
                let id = self.with(|s| s.resolve(vault.as_deref()))?;
                let report = self.remote_sync(id).await?;
                Ok(Reply::RemoteSynced { report })
            }
            Command::Recover {
                vault,
                words,
                remote,
            } => self.recover(&vault, &words, remote).await,
            _ => bail!("not a remote command"),
        }
    }
}

#[cfg(test)]
mod concurrency_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::try_map_concurrent;

    #[tokio::test]
    async fn bounds_in_flight_and_preserves_order() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let limit = 4;

        let out = try_map_concurrent(0usize..24, limit, |i| {
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(((24 - i) % 5) as u64)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, ()>(i * 10)
            }
        })
        .await
        .unwrap();

        assert_eq!(out, (0usize..24).map(|i| i * 10).collect::<Vec<_>>());
        assert!(max_seen.load(Ordering::SeqCst) <= limit);
        assert!(max_seen.load(Ordering::SeqCst) > 1);
    }

    #[tokio::test]
    async fn propagates_error_and_stops_launching() {
        let started = Arc::new(AtomicUsize::new(0));
        let err = try_map_concurrent(0usize..32, 4, |i| {
            let started = Arc::clone(&started);
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                if i == 2 {
                    return Err("boom");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(i)
            }
        })
        .await
        .unwrap_err();

        assert_eq!(err, "boom");
        assert!(started.load(Ordering::SeqCst) <= 8);
    }
}
