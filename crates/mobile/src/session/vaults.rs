//! Vault, device, recovery-kit, and remote configuration helpers for `MobileSession`.

use std::collections::HashSet;

use deadbolt_core::v2::RecoverySecret;
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_engine::Engine;

use super::SessionInner;
use crate::remote::{
    RemoteBackend, SavedRemote, build_remote_info, load_anchor, load_saved, recover_from_remote,
    remote_target_key, run_async, save_anchor, save_saved,
};
use crate::types::*;

pub(super) fn list_vaults(s: &mut SessionInner) -> Result<Vec<MobileVaultInfo>> {
    let mut out = Vec::new();
    for info in s.engine.vault_infos() {
        out.push(vault_info_of(s, info)?);
    }
    Ok(out)
}

pub(super) fn create_vault(s: &mut SessionInner, name: &str) -> Result<MobileVaultCreated> {
    let (id, words) = s
        .engine
        .create_vault_with_kit(name)
        .map_err(MobileError::from_anyhow)?;
    let vault = vault_info_of(s, s.engine.vault_info(&id))?;
    Ok(MobileVaultCreated {
        vault,
        recovery_kit: words.to_string(),
    })
}

pub(super) fn rename_vault(
    s: &mut SessionInner,
    vault: &str,
    new_name: &str,
) -> Result<MobileVaultInfo> {
    let id = s
        .engine
        .resolve(Some(vault))
        .map_err(MobileError::from_anyhow)?;
    if s.engine.name_taken(new_name, Some(id)) {
        return Err(MobileError::Conflict {
            message: format!("a vault named {new_name} already exists"),
        });
    }
    s.engine
        .update(id, |v, a| Ok(v.rename(a, new_name.to_owned())?))
        .map_err(MobileError::from_anyhow)?;
    vault_info_of(s, s.engine.vault_info(&id))
}

pub(super) fn set_default_vault(s: &mut SessionInner, vault: &str) -> Result<MobileVaultInfo> {
    let id = s
        .engine
        .resolve(Some(vault))
        .map_err(MobileError::from_anyhow)?;
    s.engine.meta.default_vault = Some(id);
    s.engine.save_meta().map_err(MobileError::from_anyhow)?;
    vault_info_of(s, s.engine.vault_info(&id))
}

pub(super) fn list_devices(
    s: &mut SessionInner,
    vault: Option<&str>,
) -> Result<Vec<MobileDeviceInfo>> {
    let id = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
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

pub(super) fn remove_device(
    s: &mut SessionInner,
    vault: Option<&str>,
    device: &str,
    stolen: bool,
    since_unix: Option<u64>,
) -> Result<()> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let target = s
        .engine
        .resolve_device(&vid, device)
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
    Ok(())
}

pub(super) fn confirm_reinstated_device(
    s: &mut SessionInner,
    vault: Option<&str>,
    device: &str,
) -> Result<()> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let target = device_id_from_query(&s.engine, &vid, device)?;
    s.engine
        .confirm_reinstated(vid, target)
        .map_err(MobileError::from_anyhow)
}

pub(super) fn rotate_recovery_kit(
    s: &mut SessionInner,
    vault: Option<&str>,
    current_words: &str,
) -> Result<String> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let next = RecoverySecret::generate().map_err(|e| MobileError::Io {
        message: e.to_string(),
    })?;
    let encoded = s
        .engine
        .rotate_recovery(vid, current_words, &next)
        .map_err(MobileError::from_anyhow)?;
    Ok(encoded.to_string())
}

pub(super) fn get_remote(
    s: &mut SessionInner,
    vault: Option<&str>,
) -> Result<Option<MobileRemoteInfo>> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let anchor = load_anchor(s.engine.store(), &vid)?;
    Ok(load_saved(s.engine.store(), &vid)?.map(|saved| build_remote_info(&vid, &saved, &anchor)))
}

pub(super) fn set_remote(
    s: &mut SessionInner,
    vault: Option<&str>,
    config: MobileRemoteConfig,
) -> Result<MobileRemoteInfo> {
    RemoteBackend::open(&config)?;
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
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

pub(super) fn remove_remote(s: &mut SessionInner, vault: Option<&str>) -> Result<()> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    save_saved(s.engine.store(), &vid, None)?;
    save_anchor(s.engine.store(), &vid, &Default::default())
}

pub(super) fn recover_vault(
    s: &mut SessionInner,
    vault_id: &str,
    words: &str,
    config: MobileRemoteConfig,
) -> Result<MobileVaultInfo> {
    let vid = run_async(recover_from_remote(&mut s.engine, vault_id, words, config))?;
    vault_info_of(s, s.engine.vault_info(&vid))
}

fn device_id_from_query(engine: &Engine, vault: &VaultId, query: &str) -> Result<DeviceId> {
    if let Some(id) = DeviceId::from_hex(&query.trim().to_ascii_lowercase()) {
        return Ok(id);
    }
    engine
        .resolve_device(vault, query)
        .map_err(MobileError::from_anyhow)
}

pub(super) fn vault_info_of(
    s: &SessionInner,
    info: deadbolt_proto::daemon::VaultInfo,
) -> Result<MobileVaultInfo> {
    let vid = VaultId::from_hex(&info.id).ok_or_else(|| MobileError::Corrupt {
        message: "invalid vault id".into(),
    })?;
    let vault_dir = s.store.vault_path(vid).display().to_string();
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
