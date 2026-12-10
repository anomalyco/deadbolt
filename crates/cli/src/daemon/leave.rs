//! Leaving a vault from this device (`vault-leave`): it signs its own
//! removal, hands it to another member, then deletes the vault here. The
//! others drop it and rotate past the key its removal minted on their next
//! write. A vault this device alone is in is deleted outright.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use deadbolt_engine::fail;

use super::{Daemon, sync};
use crate::protocol::{ErrorCode, Reply};

/// How long another member has to take the removal.
fn hand_off_for() -> Duration {
    crate::config::test_env("DEADBOLT_TEST_LEAVE_SECS")
        .and_then(|secs| secs.parse().ok())
        .map_or(Duration::from_secs(10), Duration::from_secs)
}

/// Between rounds that reached no one.
const RETRY: Duration = Duration::from_millis(500);

pub(super) async fn leave(
    daemon: &Arc<Daemon>,
    vault: Option<String>,
    force: bool,
    delete: bool,
) -> Result<Reply> {
    let (id, info, sole) = daemon.with(|s| {
        let id = s.resolve(vault.as_deref())?;
        let v = s.vault(&id);
        let sole = v.is_member(&s.id) && v.members().all(|member| member == s.id);
        Ok((id, s.vault_info(&id), sole))
    })?;
    if sole && !delete {
        bail!(
            "this device is the only member of {}: leaving deletes it and its items",
            info.name
        );
    }
    if !sole && !force {
        daemon.with(|s| {
            let me = s.id;
            if s.vault(&id).is_member(&me) {
                s.update(id, |v, secret| {
                    v.remove(secret, me).context("removing this device")
                })?;
                daemon.refresh(s);
            }
            Ok(())
        })?;
        let deadline = tokio::time::Instant::now() + hand_off_for();
        loop {
            if sync::hand_off(daemon, id).await? {
                break;
            }
            if tokio::time::Instant::now() + RETRY > deadline {
                return Err(fail(
                    ErrorCode::Unreachable,
                    format!("no other device in {} is reachable", info.name),
                ));
            }
            tokio::time::sleep(RETRY).await;
        }
    }
    daemon.with(|s| {
        s.delete_vault(id)?;
        daemon.refresh(s);
        Ok(())
    })?;
    Ok(Reply::VaultLeft {
        vault: info,
        handed_off: !sole && !force,
    })
}
