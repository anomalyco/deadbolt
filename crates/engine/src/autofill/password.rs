//! A value-free snapshot of exactly what a browser password approval covers.
//! The generated value leaves the engine only after the vault append succeeds.

use anyhow::{Result, ensure};
use deadbolt_core::{DataOp, Field, FieldType, Hash, VaultId, autofill, password};
use deadbolt_proto::daemon::{FieldInput, LoginRef, Secret, SiteField};

use super::{find_owned, login_ref, site, value};
use crate::{Engine, generate, items};

#[derive(PartialEq, Eq)]
pub struct PasswordPlan {
    origin: String,
    vault: VaultId,
    vault_name: String,
    title: String,
    username: String,
    update: Option<(LoginRef, Hash)>,
}

impl PasswordPlan {
    pub fn create(
        s: &Engine,
        origin: &str,
        vault: Option<&str>,
        title: &str,
        username: &str,
    ) -> Result<Self> {
        site(origin)?;
        let vault = s.resolve(vault)?;
        ensure!(
            !title.trim().is_empty() && !username.trim().is_empty(),
            "missing login details"
        );
        Ok(Self {
            origin: origin.into(),
            vault,
            vault_name: s.vault(&vault).name().to_owned(),
            title: title.into(),
            username: username.into(),
            update: None,
        })
    }

    pub fn update(s: &Engine, origin: &str, login: &LoginRef) -> Result<Self> {
        let (vault, item) = find_owned(s, login, &site(origin)?)?;
        ensure!(
            item.source.is_none() && value(&item, "password").is_some(),
            "not an editable password login"
        );
        let entry = item
            .password_entry
            .ok_or_else(|| anyhow::anyhow!("missing password revision"))?;
        Ok(Self {
            origin: origin.into(),
            vault,
            vault_name: s.vault(&vault).name().to_owned(),
            title: items::label(&item),
            username: value(&item, "username").unwrap_or_default().into(),
            update: Some((login_ref(&vault, &item.id), entry)),
        })
    }

    pub fn vault_name(&self) -> &str {
        &self.vault_name
    }
    pub fn title(&self) -> &str {
        &self.title
    }
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn commit(self, s: &mut Engine, field: &SiteField) -> Result<Secret> {
        let id = self.vault.to_string();
        ensure!(
            s.resolve(Some(&id))? == self.vault && s.vault(&self.vault).name() == self.vault_name,
            "vault changed"
        );
        let generated = generate::generate(&self.origin, &generate::field_rules(field))?;
        ensure!(
            generated.len() >= *password::LENGTHS.start(),
            "password too short"
        );
        let password = Secret::from(generated);
        if let Some((login, entry)) = &self.update {
            ensure!(
                Self::update(s, &self.origin, login)? == self,
                "login changed"
            );
            let (_, item) = find_owned(s, login, &site(&self.origin)?)?;
            // SiteSave stamps the date but does not retain previous values. Keep
            // each as a separate secret register, never clobber a custom field.
            let history = format!("password-history-{}", &entry.to_string()[..24]);
            ensure!(!item.fields.contains_key(&history), "history field exists");
            let previous =
                value(&item, "password").ok_or_else(|| anyhow::anyhow!("missing password"))?;
            let mut ops = autofill::password_update_at(item.id, password.expose(), &s.today());
            ops.push(DataOp::set(
                item.id,
                history,
                Field::new(FieldType::Secret, previous),
            ));
            s.update(self.vault, |v, author| Ok(v.write(author, ops)?))?;
        } else {
            let input = |name: &str, value: &str| FieldInput {
                name: name.into(),
                kind: None,
                value: value.into(),
            };
            items::create(
                s,
                Some(&id),
                "login",
                Some(self.title),
                vec![
                    input("url", &self.origin),
                    input("username", &self.username),
                    input("password", password.expose()),
                ],
            )?;
        }
        Ok(password)
    }
}
