//! Leaving a vault from this device, as the daemon's `vault-leave`: it signs
//! its own removal, hands it to another member over `deadbolt/sync/1` (or
//! the vault's remote), then deletes the vault here. A vault this device
//! alone is in is deleted outright.

use std::time::Duration;

use deadbolt_net::PeerAddr;
use tokio::task::JoinSet;

use super::peer_addr_for;
use super::sync::PEER_SYNC_TIMEOUT;
use crate::session::MobileSession;
use crate::types::{MobileError, Result};

/// How long another member has to take the removal.
const HAND_OFF_FOR: Duration = Duration::from_secs(10);
/// Between rounds that reached no one.
const RETRY: Duration = Duration::from_millis(500);

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Takes this device out of `vault` (the default with `None`) and
    /// deletes it here. `force` deletes without handing the removal to
    /// another member (they can remove this device later); `delete` is
    /// needed for a vault this device is the only member of, which loses
    /// its items. Returns whether another member took the removal; fails
    /// `Network` when none did in time.
    pub fn leave_vault(&self, vault: Option<String>, force: bool, delete: bool) -> Result<bool> {
        let (generation, id, name, sole, targets) = {
            let (mut s, generation) = self.lock_gen()?;
            let id = s
                .engine
                .resolve(vault.as_deref())
                .map_err(MobileError::from_anyhow)?;
            let me = s.engine.id;
            let held = s.engine.vault(&id);
            let member = held.is_member(&me);
            let others: Vec<_> = held.members().filter(|m| *m != me).collect();
            let sole = member && others.is_empty();
            let name = s.engine.vault_info(&id).name;
            if sole && !delete {
                return Err(MobileError::InvalidInput {
                    message: format!(
                        "this device is the only member of {name}: leaving deletes it and its items"
                    ),
                });
            }
            let mut targets: Vec<PeerAddr> = Vec::new();
            if !sole && !force {
                if member {
                    s.engine
                        .update(id, |v, a| Ok(v.remove(a, me)?))
                        .map_err(MobileError::from_anyhow)?;
                    // Tell every other member before the hand-off below, so
                    // the scheduler forwards the removal even if the direct
                    // round misses.
                    self.state.push_changes();
                }
                targets = others
                    .iter()
                    .filter_map(|d| peer_addr_for(&s.engine, d))
                    .collect();
            }
            (generation, id, name, sole, targets)
        };
        self.state.refresh_network_membership();
        let handed_off = !sole && !force;
        let taken = if handed_off {
            match self.hand_off(generation, targets) {
                Ok(taken) => taken,
                // A locked session must not fall through: the caller retries
                // after unlocking. Anything else (offline, timeout) leaves the
                // removal to the vault's remote below.
                Err(MobileError::Locked) => return Err(MobileError::Locked),
                Err(error) => {
                    tracing::debug!(%error, "hand-off to another member failed; trying the remote");
                    false
                }
            }
        } else {
            false
        };
        if handed_off && !taken {
            let remote = self
                .sync_and_repack(Some(id.to_string()), 0)
                .is_ok_and(|report| report.pushed > 0);
            if !remote {
                return Err(MobileError::Network {
                    message: format!("no other device in {name} is reachable"),
                });
            }
        }
        let mut s = self.commit_gen(generation)?;
        s.engine
            .delete_vault(id)
            .map_err(MobileError::from_anyhow)?;
        drop(s);
        self.state.refresh_network_membership();
        Ok(handed_off)
    }
}

impl MobileSession {
    /// Rounds with `targets` until one of them takes this device's frames,
    /// or `HAND_OFF_FOR` passes.
    fn hand_off(&self, generation: u64, targets: Vec<PeerAddr>) -> Result<bool> {
        if targets.is_empty() {
            return Ok(false);
        }
        let state = self.state.clone();
        self.run_net(generation, HAND_OFF_FOR + PEER_SYNC_TIMEOUT, async move {
            state.ensure_network().await?;
            let net = state.net_arc()?;
            let deadline = tokio::time::Instant::now() + HAND_OFF_FOR;
            loop {
                let mut tasks = JoinSet::new();
                for addr in targets.iter().cloned() {
                    let node = net.node.clone();
                    tasks.spawn(async move {
                        matches!(
                            tokio::time::timeout(PEER_SYNC_TIMEOUT, node.sync(addr)).await,
                            Ok(Ok(_))
                        )
                    });
                }
                while let Some(joined) = tasks.join_next().await {
                    if matches!(joined, Ok(true)) {
                        return Ok(true);
                    }
                }
                if tokio::time::Instant::now() + RETRY > deadline {
                    return Ok(false);
                }
                tokio::time::sleep(RETRY).await;
            }
        })
    }
}
