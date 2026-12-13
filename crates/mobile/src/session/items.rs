//! Item CRUD, TOTP generation, secret-free AutoFill identities, and password
//! health evaluation methods on `MobileSession`.

use std::collections::BTreeMap;
use std::time::Duration;

use deadbolt_core::health::{FindingKind, IGNORE_ALWAYS, build_memo, evaluate};
use deadbolt_core::{DataOp, FieldType, Item, ItemId, site, webauthn};
use deadbolt_engine::items;
use deadbolt_proto::daemon::FieldInput;
use zeroize::Zeroizing;

use super::{MobileSession, SessionInner};
use crate::types::*;

fn to_field_inputs(fields: Vec<MobileFieldInput>) -> Vec<FieldInput> {
    fields
        .into_iter()
        .map(|f| FieldInput {
            name: f.name,
            value: f.value,
            kind: f.kind,
        })
        .collect()
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn list_items(
        &self,
        vault: Option<String>,
        query: Vec<String>,
        kind: Option<String>,
        tags: Vec<String>,
        favorites_only: bool,
        deleted: bool,
    ) -> Result<Vec<MobileItemSummary>> {
        let s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let vhex = vid.to_string();
        let v = s.engine.vault(&vid);
        let deleted_map: BTreeMap<ItemId, Item> = if deleted {
            v.deleted_without_files()
                .into_iter()
                .map(|d| (d.item.id, d.item))
                .collect()
        } else {
            BTreeMap::new()
        };
        let list = items::list_filtered(
            &s.engine,
            Some(&vhex),
            &query,
            kind.as_deref(),
            deleted,
            &tags,
            favorites_only,
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(list
            .into_iter()
            .map(|i| {
                let raw = ItemId::from_hex(&i.id).and_then(|iid| {
                    if deleted {
                        deleted_map.get(&iid).cloned()
                    } else {
                        v.item_without_files(&iid)
                    }
                });
                summary_of(&vhex, i, raw.as_ref())
            })
            .collect())
    }

    pub fn list_autofill_identities(&self) -> Result<Vec<MobileAutofillIdentity>> {
        let s = self.lock_inner()?;
        Ok(collect_autofill_identities(&s))
    }

    pub fn list_tags(&self, vault: Option<String>) -> Result<Vec<MobileTagCount>> {
        let s = self.lock_inner()?;
        let counts = items::tags(&s.engine, vault.as_deref()).map_err(MobileError::from_anyhow)?;
        Ok(counts
            .into_iter()
            .map(|t| MobileTagCount {
                tag: t.tag,
                count: t.count as u32,
            })
            .collect())
    }

    pub fn get_item(
        &self,
        vault: Option<String>,
        item_id_or_query: String,
        deleted: bool,
    ) -> Result<MobileItemDetail> {
        let s = self.lock_inner()?;
        detail_of(&s, vault.as_deref(), &item_id_or_query, deleted)
    }

    pub fn item_totp(
        &self,
        vault: Option<String>,
        item_id_or_query: String,
        now_unix_ms: u64,
    ) -> Result<MobileTotp> {
        let s = self.lock_inner()?;
        let now = if now_unix_ms > 0 {
            Duration::from_millis(now_unix_ms)
        } else {
            s.engine.wall_clock()
        };
        let code = items::code(
            &s.engine,
            vault.as_deref(),
            std::slice::from_ref(&item_id_or_query),
            now,
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(MobileTotp {
            code: code.code.expose().to_owned(),
            period: u32::try_from(code.period).unwrap_or(30),
            valid_until: code.valid_until,
            remaining_ms: code.remaining_ms,
        })
    }

    pub fn create_item(
        &self,
        vault: Option<String>,
        kind: String,
        name: Option<String>,
        fields: Vec<MobileFieldInput>,
        favorite: bool,
        tags: Vec<String>,
    ) -> Result<MobileItemDetail> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let vhex = vid.to_string();
        let created = items::create_with(
            &mut s.engine,
            Some(&vhex),
            &kind,
            name,
            to_field_inputs(fields),
            favorite,
            tags,
        )
        .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        detail_of(&s, Some(&vhex), &created.id, false)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic item update mirrors Engine::set_with"
    )]
    pub fn update_item(
        &self,
        vault: Option<String>,
        item_id: String,
        name: Option<String>,
        set_fields: Vec<MobileFieldInput>,
        unset_fields: Vec<String>,
        favorite: Option<bool>,
        add_tags: Vec<String>,
        remove_tags: Vec<String>,
    ) -> Result<MobileItemDetail> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let vhex = vid.to_string();
        let updated = items::set_with(
            &mut s.engine,
            Some(&vhex),
            std::slice::from_ref(&item_id),
            to_field_inputs(set_fields),
            name,
            &unset_fields,
            favorite,
            &add_tags,
            &remove_tags,
        )
        .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        detail_of(&s, Some(&vhex), &updated.id, false)
    }

    pub fn delete_item(&self, vault: Option<String>, item_id: String) -> Result<MobileItemSummary> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let vhex = vid.to_string();
        let pre = items::find_live(s.engine.vault(&vid), std::slice::from_ref(&item_id)).ok();
        let removed = items::remove(&mut s.engine, Some(&vhex), std::slice::from_ref(&item_id))
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        Ok(summary_of(&vhex, removed, pre.as_ref()))
    }

    pub fn restore_item(&self, vault: Option<String>, item_id: String) -> Result<MobileItemDetail> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let vhex = vid.to_string();
        let restored = items::restore(&mut s.engine, Some(&vhex), std::slice::from_ref(&item_id))
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        detail_of(&s, Some(&vhex), &restored.id, false)
    }

    pub fn health_report(&self, vault: Option<String>) -> Result<MobileHealthReport> {
        let s = self.lock_inner()?;
        compute_health(&s, vault.as_deref())
    }

    pub fn ignore_health_finding(
        &self,
        vault: Option<String>,
        item_id: String,
        finding_kind: String,
        ignored: bool,
    ) -> Result<MobileHealthReport> {
        let mut s = self.lock_inner()?;
        let kind = FindingKind::parse(&finding_kind).ok_or_else(|| MobileError::InvalidInput {
            message: format!("unknown health finding kind {finding_kind:?}"),
        })?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let item = items::find_live(s.engine.vault(&vid), std::slice::from_ref(&item_id))
            .map_err(MobileError::from_anyhow)?;
        let at = ignored.then(|| {
            if kind.binds_to_password() {
                item.password_entry.unwrap_or(IGNORE_ALWAYS)
            } else {
                IGNORE_ALWAYS
            }
        });
        s.engine
            .update(vid, |v, a| {
                Ok(v.write(a, vec![DataOp::ignore(item.id, kind.as_str(), at)])?)
            })
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        compute_health(&s, vault.as_deref())
    }
}

fn collect_autofill_identities(s: &SessionInner) -> Vec<MobileAutofillIdentity> {
    let mut out = Vec::new();
    for (&vid, vault) in &s.engine.vaults {
        if s.is_self_rolled_back(vid)
            || !vault.is_member(&s.engine.id)
            || !vault.parked().is_empty()
        {
            continue;
        }
        let vault_id = vid.to_string();
        for item in vault.iter_items_without_files() {
            if !matches!(item.kind.as_str(), "login" | "passkey") {
                continue;
            }
            let is_passkey = item.kind == "passkey";
            if is_passkey
                && item
                    .fields
                    .get("rp-unknown")
                    .is_some_and(|f| f.kind != FieldType::Secret && f.value.as_str() == "1")
            {
                continue;
            }
            let has_password = item
                .fields
                .get("password")
                .is_some_and(|f| f.kind == FieldType::Secret && !f.value.is_empty());
            let has_totp = item
                .fields
                .values()
                .any(|f| f.kind == FieldType::Otp && !f.value.is_empty());
            if !is_passkey && !has_password && !has_totp {
                continue;
            }
            let text_field = |name: &str| {
                item.fields
                    .get(name)
                    .filter(|f| f.kind != FieldType::Secret && !f.value.is_empty())
                    .map(|f| f.value.to_string())
            };
            let title = deadbolt_core::listing::label(&item);
            let username = if is_passkey {
                Some(
                    text_field("username")
                        .or_else(|| text_field("display-name"))
                        .unwrap_or_default(),
                )
            } else {
                text_field("username")
            };
            let (urls, domains) = if !is_passkey {
                let urls: Vec<String> = item
                    .fields
                    .values()
                    .filter(|f| f.kind == FieldType::Url && !f.value.is_empty())
                    .map(|f| f.value.to_string())
                    .collect();
                let domains = site::login_domains(urls.iter().map(String::as_str));
                (urls, domains)
            } else {
                (Vec::new(), Vec::new())
            };
            let rp_id = is_passkey
                .then(|| item.fields.get("rp-id"))
                .flatten()
                .map(|f| f.value.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty())
                .and_then(|v| site::valid_rp_id(&v).ok());
            let credential_id = is_passkey
                .then(|| item.fields.get("credential-id"))
                .flatten()
                .and_then(|f| webauthn::unb64(&f.value).ok())
                .filter(|b| !b.is_empty());
            let user_handle = is_passkey
                .then(|| item.fields.get("user-handle"))
                .flatten()
                .and_then(|f| webauthn::unb64(&f.value).ok());

            out.push(MobileAutofillIdentity {
                vault_id: vault_id.clone(),
                item_id: item.id.to_string(),
                kind: item.kind,
                title,
                username,
                urls,
                has_totp,
                rp_id,
                credential_id,
                user_handle,
                has_password,
                domains,
            });
        }
    }
    out.sort_by(|a, b| {
        (a.title.to_ascii_lowercase(), &a.vault_id, &a.item_id).cmp(&(
            b.title.to_ascii_lowercase(),
            &b.vault_id,
            &b.item_id,
        ))
    });
    out
}

fn summary_flags(item: Option<&Item>) -> (bool, bool, bool) {
    let Some(item) = item else {
        return (false, false, false);
    };
    let has_totp = item
        .fields
        .values()
        .any(|f| f.kind == FieldType::Otp && !f.value.is_empty());
    let is_passkey = item.kind == "passkey";
    let flag = |name: &str| {
        is_passkey
            && item
                .fields
                .get(name)
                .is_some_and(|f| f.kind != FieldType::Secret && f.value.as_str() == "1")
    };
    (has_totp, flag("unconfirmed"), flag("rp-unknown"))
}

fn summary_of(
    vault_id: &str,
    i: deadbolt_proto::daemon::ItemInfo,
    raw: Option<&Item>,
) -> MobileItemSummary {
    let (has_totp, unconfirmed, rp_unknown) = summary_flags(raw);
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
        has_totp,
        unconfirmed,
        rp_unknown,
    }
}

fn detail_of(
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
    let is_passkey = info.kind == "passkey";
    let has_totp = info
        .fields
        .iter()
        .any(|f| f.kind == "otp" && !f.value.is_empty());
    let fields: Vec<MobileField> = info
        .fields
        .iter()
        .filter(|f| !(is_passkey && f.name == "private-key"))
        .map(|f| MobileField {
            name: f.name.clone(),
            kind: f.kind.clone(),
            value: f.value.clone(),
        })
        .collect();
    Ok(MobileItemDetail {
        id: info.id,
        short_id: info.short,
        vault_id: vhex,
        kind: info.kind,
        name: raw_item.as_ref().and_then(|r| r.name.clone()),
        label: info.label,
        detail: info.detail,
        fields,
        favorite: info.favorite,
        tags: info.tags,
        has_totp,
        password_changed: raw_item.and_then(|r| r.password_changed),
        deleted_at: info.deleted_at,
    })
}

fn compute_health(s: &SessionInner, vault_query: Option<&str>) -> Result<MobileHealthReport> {
    let target = match vault_query {
        Some("*") => None,
        _ if s.engine.vaults.is_empty() => None,
        other => Some(
            s.engine
                .resolve(other)
                .map_err(MobileError::from_anyhow)?
                .to_string(),
        ),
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
