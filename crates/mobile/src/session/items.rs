//! Item CRUD, TOTP generation, and password health evaluation for `MobileSession`.

use std::collections::BTreeMap;
use std::time::Duration;

use deadbolt_core::health::{FindingKind, IGNORE_ALWAYS, build_memo, evaluate};
use deadbolt_core::{DataOp, ItemId};
use deadbolt_engine::items;
use deadbolt_proto::daemon::FieldInput;
use zeroize::Zeroizing;

use super::SessionInner;
use crate::types::*;

pub(super) fn list_items(
    s: &SessionInner,
    vault: Option<&str>,
    query: &[String],
    kind: Option<&str>,
    tags: &[String],
    favorites_only: bool,
    deleted: bool,
) -> Result<Vec<MobileItemSummary>> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let list = items::list_filtered(
        &s.engine,
        Some(&vhex),
        query,
        kind,
        deleted,
        tags,
        favorites_only,
    )
    .map_err(MobileError::from_anyhow)?;
    Ok(list.into_iter().map(|i| summary_of(&vhex, i)).collect())
}

pub(super) fn list_tags(s: &SessionInner, vault: Option<&str>) -> Result<Vec<MobileTagCount>> {
    let counts = items::tags(&s.engine, vault).map_err(MobileError::from_anyhow)?;
    Ok(counts
        .into_iter()
        .map(|t| MobileTagCount {
            tag: t.tag,
            count: t.count as u32,
        })
        .collect())
}

pub(super) fn item_totp(
    s: &SessionInner,
    vault: Option<&str>,
    item_id_or_query: &str,
    now_unix_ms: u64,
) -> Result<MobileTotp> {
    let now = if now_unix_ms > 0 {
        Duration::from_millis(now_unix_ms)
    } else {
        s.engine.wall_clock()
    };
    let q = item_id_or_query.to_owned();
    let code = items::code(&s.engine, vault, std::slice::from_ref(&q), now)
        .map_err(MobileError::from_anyhow)?;
    Ok(MobileTotp {
        code: code.code.expose().to_owned(),
        period: u32::try_from(code.period).unwrap_or(30),
        valid_until: code.valid_until,
        remaining_ms: code.remaining_ms,
    })
}

pub(super) fn create_item(
    s: &mut SessionInner,
    vault: Option<&str>,
    kind: &str,
    name: Option<String>,
    fields: Vec<MobileFieldInput>,
    favorite: bool,
    tags: Vec<String>,
) -> Result<MobileItemDetail> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let inputs = fields
        .into_iter()
        .map(|f| FieldInput {
            name: f.name,
            value: f.value,
            kind: f.kind,
        })
        .collect();
    let created = items::create_with(
        &mut s.engine,
        Some(&vhex),
        kind,
        name,
        inputs,
        favorite,
        tags,
    )
    .map_err(MobileError::from_anyhow)?;
    detail_of(s, Some(&vhex), &created.id, false)
}

#[expect(
    clippy::too_many_arguments,
    reason = "atomic item update mirrors Engine::set_with"
)]
pub(super) fn update_item(
    s: &mut SessionInner,
    vault: Option<&str>,
    item_id: &str,
    name: Option<String>,
    set_fields: Vec<MobileFieldInput>,
    unset_fields: &[String],
    favorite: Option<bool>,
    add_tags: &[String],
    remove_tags: &[String],
) -> Result<MobileItemDetail> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let inputs = set_fields
        .into_iter()
        .map(|f| FieldInput {
            name: f.name,
            value: f.value,
            kind: f.kind,
        })
        .collect();
    let q = item_id.to_owned();
    let updated = items::set_with(
        &mut s.engine,
        Some(&vhex),
        std::slice::from_ref(&q),
        inputs,
        name,
        unset_fields,
        favorite,
        add_tags,
        remove_tags,
    )
    .map_err(MobileError::from_anyhow)?;
    detail_of(s, Some(&vhex), &updated.id, false)
}

pub(super) fn delete_item(
    s: &mut SessionInner,
    vault: Option<&str>,
    item_id: &str,
) -> Result<MobileItemSummary> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let q = item_id.to_owned();
    let removed = items::remove(&mut s.engine, Some(&vhex), std::slice::from_ref(&q))
        .map_err(MobileError::from_anyhow)?;
    Ok(summary_of(&vhex, removed))
}

pub(super) fn restore_item(
    s: &mut SessionInner,
    vault: Option<&str>,
    item_id: &str,
) -> Result<MobileItemDetail> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let q = item_id.to_owned();
    let restored = items::restore(&mut s.engine, Some(&vhex), std::slice::from_ref(&q))
        .map_err(MobileError::from_anyhow)?;
    detail_of(s, Some(&vhex), &restored.id, false)
}

pub(super) fn ignore_health_finding(
    s: &mut SessionInner,
    vault: Option<&str>,
    item_id: &str,
    finding_kind: &str,
    ignored: bool,
) -> Result<MobileHealthReport> {
    let kind = FindingKind::parse(finding_kind).ok_or_else(|| MobileError::InvalidInput {
        message: format!("unknown health finding kind {finding_kind:?}"),
    })?;
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let q = item_id.to_owned();
    let item = items::find_live(s.engine.vault(&vid), std::slice::from_ref(&q))
        .map_err(MobileError::from_anyhow)?;
    let at = if ignored {
        if kind.binds_to_password() {
            Some(item.password_entry.unwrap_or(IGNORE_ALWAYS))
        } else {
            Some(IGNORE_ALWAYS)
        }
    } else {
        None
    };
    s.engine
        .update(vid, |v, a| {
            Ok(v.write(a, vec![DataOp::ignore(item.id, kind.as_str(), at)])?)
        })
        .map_err(MobileError::from_anyhow)?;
    compute_health(s, vault)
}

fn summary_of(vault_id: &str, i: deadbolt_proto::daemon::ItemInfo) -> MobileItemSummary {
    MobileItemSummary {
        id: i.id,
        short_id: i.short,
        vault_id: vault_id.to_owned(),
        kind: i.kind,
        label: i.label,
        detail: i.detail,
        favorite: i.favorite,
        tags: i.tags,
        deleted_at: i.deleted_at,
    }
}

pub(super) fn detail_of(
    s: &SessionInner,
    vault: Option<&str>,
    query: &str,
    deleted: bool,
) -> Result<MobileItemDetail> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let vhex = vid.to_string();
    let q = query.to_owned();
    let info = items::get(
        &s.engine,
        Some(&vhex),
        std::slice::from_ref(&q),
        true,
        true,
        &[],
        deleted,
    )
    .map_err(MobileError::from_anyhow)?;
    let iid = ItemId::from_hex(&info.id).ok_or_else(|| MobileError::Corrupt {
        message: "invalid item id".into(),
    })?;
    let raw_item = if deleted {
        s.engine
            .vault(&vid)
            .deleted_without_files()
            .into_iter()
            .find(|d| d.item.id == iid)
            .map(|d| d.item)
    } else {
        s.engine.vault(&vid).item_without_files(&iid)
    };
    let has_totp = info
        .fields
        .iter()
        .any(|f| f.kind == "otp" && !f.value.is_empty());
    Ok(MobileItemDetail {
        id: info.id,
        short_id: info.short,
        vault_id: vhex,
        kind: info.kind,
        name: raw_item.as_ref().and_then(|r| r.name.clone()),
        label: info.label,
        detail: info.detail,
        fields: info
            .fields
            .iter()
            .map(|f| MobileField {
                name: f.name.clone(),
                kind: f.kind.clone(),
                value: f.value.clone(),
            })
            .collect(),
        favorite: info.favorite,
        tags: info.tags,
        has_totp,
        password_changed: raw_item.and_then(|r| r.password_changed),
        deleted_at: info.deleted_at,
    })
}

pub(super) fn compute_health(
    s: &SessionInner,
    vault_query: Option<&str>,
) -> Result<MobileHealthReport> {
    let target = match vault_query {
        Some("*") | None if vault_query == Some("*") => None,
        other => {
            if s.engine.vaults.is_empty() {
                None
            } else {
                Some(
                    s.engine
                        .resolve(other)
                        .map_err(MobileError::from_anyhow)?
                        .to_string(),
                )
            }
        }
    };
    let reuse_key = Zeroizing::new(blake3::derive_key(
        "deadbolt mobile health reuse v1",
        s.engine.store().device_seed(),
    ));
    let hibp_key = Zeroizing::new(blake3::derive_key(
        "deadbolt mobile health hibp v1",
        s.engine.store().device_seed(),
    ));
    let mut memos = Vec::new();
    for (&vid, vault) in &s.engine.vaults {
        let vhex = vid.to_string();
        let vname = vault.name().to_owned();
        for item in vault.iter_items_without_files() {
            memos.push(build_memo(
                &reuse_key, &hibp_key, &vhex, &vname, &item, None,
            ));
        }
    }
    let (counts, items) = evaluate(&memos, target.as_deref(), &BTreeMap::new(), None);
    let map_finding = |f: deadbolt_core::health::Finding| -> MobileHealthFinding {
        let doc_url = match &f {
            deadbolt_core::health::Finding::MissingTwoFactor { doc_url }
            | deadbolt_core::health::Finding::PasskeyAvailable { doc_url, .. } => doc_url.clone(),
            _ => None,
        };
        MobileHealthFinding {
            kind: f.kind().as_str().to_owned(),
            summary: f.summary(),
            is_risk: f.kind().is_risk(),
            doc_url,
        }
    };
    Ok(MobileHealthReport {
        vault_id: target,
        counts: MobileHealthCounts {
            risk_items: counts.risk_items as u32,
            breached: counts.breached as u32,
            site_breach: counts.site_breach as u32,
            reused: counts.reused as u32,
            weak: counts.weak as u32,
            missing_two_factor: counts.missing_two_factor as u32,
            passkeys_available: counts.passkeys_available as u32,
            ignored: counts.ignored as u32,
        },
        items: items
            .into_iter()
            .map(|ih| MobileHealthItem {
                vault_id: ih.vault,
                vault_name: ih.vault_name,
                item_id: ih.id,
                kind: ih.kind,
                label: ih.label,
                detail: ih.detail,
                site_url: ih.site_url,
                change_url: ih.change_url,
                password_changed: ih.password_changed,
                risk: ih.risk.map(|r| match r {
                    deadbolt_core::health::RiskLevel::Caution => "caution".into(),
                    deadbolt_core::health::RiskLevel::Danger => "danger".into(),
                }),
                findings: ih.findings.into_iter().map(map_finding).collect(),
                ignored: ih.ignored.into_iter().map(map_finding).collect(),
            })
            .collect(),
    })
}
