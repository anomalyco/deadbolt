//! `Copy current password` (`⇧⌘C`) and the site's page while a new password
//! is under way, and site-url-aware password generation.

use rune::{KeyEvent, Tx};

use super::Form;
use crate::keys::ctrl;
use crate::model::App;

impl Form {
    /// URL currently in the form (`url` or `admin-console`), used so `Generate`
    /// honors `password-rules.json` site quirks.
    pub fn site_url(&self) -> Option<String> {
        self.fields
            .iter()
            .find(|f| f.name == "url" || f.name == "admin-console")
            .and_then(|f| f.value())
            .map(str::to_owned)
    }

    /// Saved password on `base` before this edit started, if non-empty.
    pub fn base_password(&self) -> Option<(&str, &str)> {
        let base = self.base.as_ref()?;
        let field = deadbolt_proto::daemon::audited_password_field(&self.kind)?;
        let val = base.value(field).filter(|v| !v.is_empty())?;
        Some((field, val))
    }

    pub fn has_base_password(&self) -> bool {
        self.base_password().is_some()
    }
}

pub(crate) fn is_copy_current_shortcut(ev: &KeyEvent) -> bool {
    ev.is_command('c') && ev.mods.shift && !ev.mods.alt && !ctrl(ev.mods)
}

impl App {
    /// Copies the saved (`base`) password to the concealed clipboard without
    /// overwriting the newly generated candidate in the form (`⇧⌘C`).
    pub fn copy_base_password(&mut self, tx: &mut Tx) -> bool {
        let Some(form) = self.edit.form.as_ref() else {
            return false;
        };
        let Some((field, current)) = form.base_password() else {
            return false;
        };
        let saved = form
            .base
            .as_ref()
            .map(|b| (b.0.id.clone(), b.0.label.clone()));
        let (field_name, secret) = (field.to_owned(), current.to_owned());
        self.copy_value(saved, field_name, secret, tx);
        true
    }

    /// Opens the form's site from inside the form (`⌘O`).
    pub fn open_form_site(&mut self, tx: &mut Tx) {
        let Some(url) = self
            .edit
            .form
            .as_ref()
            .and_then(Form::site_url)
            .and_then(|u| crate::keys::safe_web_url(&u))
        else {
            return;
        };
        if let Err(e) = tx.open_url(&url) {
            self.notice = Some(format!("Couldn't open {url}: {e}"));
        }
    }

    /// Label for the form's site button (`"Open github.com"`), if it has a web URL.
    pub fn form_site_label(&self, f: &Form) -> Option<String> {
        let url = crate::keys::safe_web_url(&f.site_url()?)?;
        let parsed = url::Url::parse(&url).ok()?;
        Some(format!("Open {}", parsed.host_str()?))
    }
}
