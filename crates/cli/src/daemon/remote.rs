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

use anyhow::{Context, Result, bail};
use deadbolt_core::VaultId;
use deadbolt_proto::daemon::{RemoteInfo, RemoteInput, VaultState};
use deadbolt_remote::SyncAnchor;
use serde::{Deserialize, Serialize};

use super::session::{get_json, set_json};
use super::{Daemon, Session};
use crate::protocol::{Command, Reply};

pub(crate) use store::Remote;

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
