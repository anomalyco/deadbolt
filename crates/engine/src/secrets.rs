//! Secrets for commands (`docs/secrets.md`): `resolve` finds the fields
//! secret references name, for `deadbolt run`, `inject` and `read`. Like
//! `deadbolt get`, any caller gets what it names while the vault is
//! unlocked; Activity records which items and fields, never values.

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_core::totp::Totp;
use deadbolt_core::{FieldType, Item, ItemId, VaultId};
use deadbolt_proto::daemon::{ErrorCode, Reference, ResolvedSecret, Secret};
use zeroize::Zeroizing;

use crate::items::{Listing, label, line};
use crate::{Engine, fail};

/// The one item in `vault` that `query` names: its title (any case), its
/// whole id or an id prefix of at least 4 characters. None or several is an
/// error, listing the candidates by short id. The scan holds ids, not items:
/// a title comes from a projection without file contents, and only the one
/// item the reference names is read whole, so `find` can hand out a file.
fn item(s: &Engine, vault: VaultId, query: &str) -> Result<Item> {
    let held = s.vault(&vault);
    let lower = query.trim().to_lowercase();
    let hex = lower.len() >= 4 && lower.bytes().all(|b| b.is_ascii_hexdigit());
    let found: Vec<ItemId> = held
        .iter_items_without_files()
        .filter(|item| {
            label(item).to_lowercase() == lower || (hex && item.id.to_string().starts_with(&lower))
        })
        .map(|item| item.id)
        .collect();
    let vault_name = held.name();
    let missing = || {
        fail(
            ErrorCode::NotFound,
            format!("no item titled {query:?} (or with that id) in vault {vault_name}"),
        )
    };
    if found.len() > 1 {
        let listing = Listing::new(held);
        let mut lines: Vec<String> = found
            .iter()
            .filter_map(|id| held.item_without_files(id))
            .map(|item| line(&listing.info(&item, false, false)))
            .collect();
        lines.sort();
        return Err(fail(
            ErrorCode::Failed,
            format!(
                "{query:?} names {} items in vault {vault_name}; use its short id instead:\n{}",
                found.len(),
                lines.join("\n")
            ),
        ));
    }
    let id = found.first().ok_or_else(missing)?;
    held.item(id).ok_or_else(missing)
}

/// A value a reference names, and whether a host must ask the user before
/// it leaves.
#[derive(Debug)]
pub struct Found {
    pub secret: ResolvedSecret,
    /// The private half of an SSH key ([`crate::ssh_keys::private`]): the
    /// same value `ItemGet` withholds without `ssh_private`.
    pub ssh_private: bool,
    /// A live one-time password code computed from an `otp` field: never
    /// brokered over HTTP (`deadbolt ask`).
    pub otp: bool,
}

impl Found {
    /// Refuses fields an HTTP broker (`deadbolt ask`) must never hand out:
    /// SSH private material (`private-key` / `passphrase`), file attachments,
    /// and live one-time password codes (`FieldType::Otp`).
    pub fn ensure_brokerable(&self) -> Result<()> {
        if self.ssh_private {
            return Err(fail(
                ErrorCode::Forbidden,
                "requested credential cannot be brokered; SSH private material is not supported",
            ));
        }
        if self.secret.file {
            return Err(fail(
                ErrorCode::Failed,
                "requested credential cannot be brokered; file fields are not supported",
            ));
        }
        if self.otp {
            return Err(fail(
                ErrorCode::Forbidden,
                "requested credential cannot be brokered; one-time password codes are not supported",
            ));
        }
        Ok(())
    }
}

/// The value `reference` names at `now`: a one-time password field gives
/// its current code, never its secret.
pub fn find(s: &Engine, reference: &Reference, now: Duration) -> Result<ResolvedSecret> {
    lookup(s, reference, now).map(|found| found.secret)
}

/// [`find`], saying too whether the value is an SSH key's private half, so
/// a host that asks before exporting one decides from the very item it read.
pub fn lookup(s: &Engine, reference: &Reference, now: Duration) -> Result<Found> {
    let vault = s.resolve(reference.vault.as_deref())?;
    let item = item(s, vault, &reference.item)?;
    let title = label(&item);
    let field = item
        .fields
        .get(&reference.field)
        .filter(|_| !crate::passkeys::private(&item, &reference.field));
    let Some(field) = field else {
        let names: Vec<&str> = item
            .fields
            .keys()
            .map(String::as_str)
            .filter(|name| !crate::passkeys::private(&item, name))
            .collect();
        return Err(fail(
            ErrorCode::NotFound,
            format!(
                "{title} has no field {:?}; its fields are {}",
                reference.field,
                names.join(", ")
            ),
        ));
    };
    let value = match field.kind {
        FieldType::Otp => {
            let totp = Totp::parse(&field.value)
                .map_err(|e| anyhow!("the one-time password of {title} is invalid: {e}"))?;
            Zeroizing::new(totp.code(now.as_secs()))
        }
        _ => field.value.clone(),
    };
    if value.is_empty() {
        bail!("{title} › {} is empty", reference.field);
    }
    Ok(Found {
        ssh_private: crate::ssh_keys::private(&item, &reference.field),
        otp: field.kind == FieldType::Otp,
        secret: ResolvedSecret {
            vault: s.vault(&vault).name().into(),
            item: item.id.to_string(),
            title,
            field: reference.field.clone(),
            value: Secret::from(value),
            file: field.kind == FieldType::File,
        },
    })
}

/// "personal › GitHub › token".
pub fn named(found: &ResolvedSecret) -> String {
    format!("{} › {} › {}", found.vault, found.title, found.field)
}

/// The reference that names `found`, by vault and title.
pub fn reference_of(found: &ResolvedSecret) -> String {
    Reference {
        vault: Some(found.vault.clone()),
        item: found.title.clone(),
        field: found.field.clone(),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A title with a `/` or `%` in it comes back as the same reference:
    /// the parts are percent-escaped, not pasted in raw.
    #[test]
    fn references_round_trip_titles_with_slashes_and_percents() {
        for title in ["GitHub", "ACME/Prod", "100%", "a/b%c"] {
            let found = ResolvedSecret {
                vault: "personal".into(),
                item: "i1".into(),
                title: title.into(),
                field: "password".into(),
                value: Secret::new("hunter2"),
                file: false,
            };
            let text = reference_of(&found);
            let parsed = Reference::parse(&text).expect("a reference this made");
            assert_eq!(parsed.vault.as_deref(), Some("personal"), "{text}");
            assert_eq!(parsed.item, title, "{text}");
            assert_eq!(parsed.field, "password", "{text}");
        }
    }

    #[test]
    fn ensure_brokerable_refuses_ssh_private_before_file_and_allows_normal_secrets() {
        let make = |ssh_private: bool, file: bool, otp: bool| Found {
            secret: ResolvedSecret {
                vault: "personal".into(),
                item: "i1".into(),
                title: "Deploy Key".into(),
                field: "private-key".into(),
                value: Secret::new("top-secret-value"),
                file,
            },
            ssh_private,
            otp,
        };

        let ssh_err = make(true, false, false).ensure_brokerable().unwrap_err();
        assert_eq!(crate::code(&ssh_err), Some(ErrorCode::Forbidden));
        assert!(ssh_err.to_string().contains("SSH private"));

        // File-typed SSH private fields must still return Forbidden, not Failed.
        let ssh_file_err = make(true, true, false).ensure_brokerable().unwrap_err();
        assert_eq!(crate::code(&ssh_file_err), Some(ErrorCode::Forbidden));

        let file_err = make(false, true, false).ensure_brokerable().unwrap_err();
        assert_eq!(crate::code(&file_err), Some(ErrorCode::Failed));

        let otp_err = make(false, false, true).ensure_brokerable().unwrap_err();
        assert_eq!(crate::code(&otp_err), Some(ErrorCode::Forbidden));

        assert!(make(false, false, false).ensure_brokerable().is_ok());
    }
}
