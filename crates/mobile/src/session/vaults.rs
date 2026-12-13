//! Vault, device, recovery-kit, and remote configuration methods on `MobileSession`.

use std::collections::HashSet;
use std::time::Duration;

use deadbolt_core::v2::RecoverySecret;
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_engine::Engine;
use zeroize::Zeroizing;

use super::{MobileSession, SessionInner};
use crate::remote::recover::{commit_recovered, prepare_recover};
use crate::remote::{
    RemoteBackend, SavedRemote, build_remote_info, load_anchor, load_saved, remote_target_key,
    save_anchor, save_saved,
};
use crate::types::*;

const RECOVER_PASS_BUDGET: Duration = Duration::from_secs(60);

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn list_vaults(&self) -> Result<Vec<MobileVaultInfo>> {
        let s = self.lock_inner()?;
        s.engine
            .vault_infos()
            .into_iter()
            .map(|info| vault_info_of(&s, info))
            .collect()
    }

    pub fn create_vault(&self, name: String) -> Result<MobileVaultCreated> {
        let mut s = self.lock_inner()?;
        let (id, words) = s
            .engine
            .create_vault_with_kit(&name)
            .map_err(MobileError::from_anyhow)?;
        let vault = vault_info_of(&s, s.engine.vault_info(&id))?;
        drop(s);
        self.state.refresh_network_membership();
        self.state.push_changes();
        Ok(MobileVaultCreated {
            vault,
            recovery_kit: words.to_string(),
        })
    }

    pub fn rename_vault(&self, vault: String, new_name: String) -> Result<MobileVaultInfo> {
        let mut s = self.lock_inner()?;
        let id = s
            .engine
            .resolve(Some(&vault))
            .map_err(MobileError::from_anyhow)?;
        if s.engine.name_taken(&new_name, Some(id)) {
            return Err(MobileError::Conflict {
                message: format!("a vault named {new_name} already exists"),
            });
        }
        s.engine
            .update(id, |v, a| Ok(v.rename(a, new_name)?))
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        vault_info_of(&s, s.engine.vault_info(&id))
    }

    pub fn set_default_vault(&self, vault: String) -> Result<MobileVaultInfo> {
        let mut s = self.lock_inner()?;
        let id = s
            .engine
            .resolve(Some(&vault))
            .map_err(MobileError::from_anyhow)?;
        s.engine.meta.default_vault = Some(id);
        s.engine.save_meta().map_err(MobileError::from_anyhow)?;
        vault_info_of(&s, s.engine.vault_info(&id))
    }

    pub fn list_devices(&self, vault: Option<String>) -> Result<Vec<MobileDeviceInfo>> {
        let s = self.lock_inner()?;
        let id = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let connected = HashSet::new();
        let mut devs: Vec<MobileDeviceInfo> = s
            .engine
            .vault(&id)
            .members()
            .map(|m| {
                let d = s.engine.device_info(&m, &connected);
                MobileDeviceInfo {
                    id: d.id,
                    name: d.name,
                    is_this_device: d.this,
                    last_seen: d.last_seen,
                }
            })
            .collect();
        devs.sort_by(|a, b| {
            (!a.is_this_device, &a.name, &a.id).cmp(&(!b.is_this_device, &b.name, &b.id))
        });
        Ok(devs)
    }

    pub fn remove_device(
        &self,
        vault: Option<String>,
        device: String,
        stolen: bool,
        since_unix: Option<u64>,
    ) -> Result<()> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let target = s
            .engine
            .resolve_device(&vid, &device)
            .map_err(MobileError::from_anyhow)?;
        if target == s.engine.id {
            return Err(MobileError::InvalidInput {
                message: "cannot remove this device from itself".into(),
            });
        }
        if stolen {
            s.engine
                .remove_stolen(vid, target, since_unix.map(|t| t.saturating_mul(1000)))
                .map_err(MobileError::from_anyhow)?;
        } else {
            s.engine
                .update(vid, |v, a| Ok(v.remove(a, target)?))
                .map_err(MobileError::from_anyhow)?;
        }
        drop(s);
        self.state.refresh_network_membership();
        self.state.push_changes();
        Ok(())
    }

    pub fn confirm_reinstated_device(&self, vault: Option<String>, device: String) -> Result<()> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let target = device_id_from_query(&s.engine, &vid, &device)?;
        s.engine
            .confirm_reinstated(vid, target)
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        Ok(())
    }

    pub fn rotate_recovery_kit(
        &self,
        vault: Option<String>,
        current_words: String,
    ) -> Result<String> {
        let words = Zeroizing::new(current_words);
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let next = RecoverySecret::generate().map_err(|e| MobileError::Io {
            message: e.to_string(),
        })?;
        let kit = s
            .engine
            .rotate_recovery(vid, &words, &next)
            .map(|enc| enc.to_string())
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        Ok(kit)
    }

    pub fn get_remote(&self, vault: Option<String>) -> Result<Option<MobileRemoteInfo>> {
        let s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let anchor = load_anchor(s.engine.store(), &vid)?;
        Ok(load_saved(s.engine.store(), &vid)?
            .map(|saved| build_remote_info(&vid, &saved, &anchor)))
    }

    pub fn set_remote(
        &self,
        vault: Option<String>,
        config: MobileRemoteConfig,
    ) -> Result<MobileRemoteInfo> {
        let mut s = self.lock_inner()?;
        RemoteBackend::open(&config)?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        s.bump_remote_rev(vid);
        let prev = load_saved(s.engine.store(), &vid)?.map(|old| remote_target_key(&old.remote));
        if prev.as_ref() != Some(&remote_target_key(&config)) {
            save_anchor(s.engine.store(), &vid, &Default::default())?;
        }
        let saved = SavedRemote {
            remote: config,
            last_sync: None,
        };
        save_saved(s.engine.store(), &vid, Some(&saved))?;
        let anchor = load_anchor(s.engine.store(), &vid)?;
        Ok(build_remote_info(&vid, &saved, &anchor))
    }

    pub fn remove_remote(&self, vault: Option<String>) -> Result<()> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        s.bump_remote_rev(vid);
        save_saved(s.engine.store(), &vid, None)?;
        save_anchor(s.engine.store(), &vid, &Default::default())
    }

    pub fn recover_vault(
        &self,
        vault_id: String,
        words: String,
        config: MobileRemoteConfig,
    ) -> Result<MobileVaultInfo> {
        let words = Zeroizing::new(words);
        let vid = VaultId::from_hex(&vault_id.trim().to_ascii_lowercase()).ok_or_else(|| {
            MobileError::InvalidInput {
                message: "vault_id must be 64 hex digits".into(),
            }
        })?;
        let (g, author) = {
            let (s, g) = self.lock_gen()?;
            s.engine.available(vid).map_err(MobileError::from_anyhow)?;
            if s.engine.contains_vault(&vid) {
                return Err(MobileError::Conflict {
                    message: "this device already holds that vault".into(),
                });
            }
            (g, s.engine.author())
        };
        let prepared = self.run_net(
            g,
            RECOVER_PASS_BUDGET,
            prepare_recover(vid, &words, config, author),
        )?;
        let mut s = self.commit_gen(g)?;
        let adopted = commit_recovered(&mut s.engine, prepared)?;
        let info = vault_info_of(&s, s.engine.vault_info(&adopted))?;
        drop(s);
        self.state.refresh_network_membership();
        self.state.push_changes();
        Ok(info)
    }
}

fn device_id_from_query(engine: &Engine, vault: &VaultId, query: &str) -> Result<DeviceId> {
    if let Some(id) = DeviceId::from_hex(&query.trim().to_ascii_lowercase()) {
        return Ok(id);
    }
    engine
        .resolve_device(vault, query)
        .map_err(MobileError::from_anyhow)
}

pub(crate) fn vault_info_of(
    s: &SessionInner,
    info: deadbolt_proto::daemon::VaultInfo,
) -> Result<MobileVaultInfo> {
    let vid = VaultId::from_hex(&info.id).ok_or_else(|| MobileError::Corrupt {
        message: "invalid vault id".into(),
    })?;
    let vault_dir = s.store.shared_vault_path(vid).display().to_string();
    let generation = s.store.pack_generation(vid).ok().flatten();
    let has_remote = load_saved(s.engine.store(), &vid)?.is_some();
    let parked_reasons = s
        .engine
        .held(&vid)
        .map(|v| {
            v.parked()
                .iter()
                .map(deadbolt_core::parking_message)
                .collect()
        })
        .unwrap_or_default();
    Ok(MobileVaultInfo {
        id: info.id,
        name: info.name,
        vault_dir,
        is_default: info.default,
        members: info.members as u32,
        is_member: info.member,
        generation,
        has_remote,
        parked_reasons,
        error: info.error,
    })
}
