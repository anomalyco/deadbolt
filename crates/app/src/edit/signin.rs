//! Login form pickers for `sign-in-with` (provider) and optional `sign-in-account`.

use deadbolt_core::listing::{SIGN_IN_PROVIDERS, SIGN_IN_SAVED_HOSTS, sign_in_name};
use deadbolt_proto::daemon::ItemInfo;
use rune::{Color, Cursor, El, col, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Placement, Popover};

use super::Form;
use crate::model::App;
use crate::view::scroll_col;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInMenu {
    Provider,
    Account,
}

impl App {
    pub fn toggle_sign_in_menu(&mut self, menu: SignInMenu) {
        if let Some(form) = self.edit.form.as_mut().filter(|f| !f.saving) {
            form.sign_in_menu = if form.sign_in_menu == Some(menu) {
                None
            } else {
                Some(menu)
            };
        }
    }

    pub fn close_sign_in_menu(&mut self) {
        if let Some(form) = self.edit.form.as_mut() {
            form.sign_in_menu = None;
        }
    }

    pub fn set_form_sign_in_provider(&mut self, provider: Option<String>) {
        if let Some(form) = self.edit.form.as_mut().filter(|f| !f.saving) {
            if form.sign_in_provider != provider {
                form.sign_in_provider = provider;
                form.sign_in_account = None;
            }
            form.sign_in_menu = None;
            self.form_changed();
        }
    }

    pub fn set_form_sign_in_account(&mut self, account: Option<String>) {
        if let Some(form) = self.edit.form.as_mut().filter(|f| !f.saving) {
            form.sign_in_account = account;
            form.sign_in_menu = None;
            self.form_changed();
        }
    }
}

fn account_label(item: &ItemInfo) -> String {
    item.detail
        .as_deref()
        .filter(|d| !d.is_empty())
        .map_or_else(|| item.label.clone(), |d| format!("{} · {d}", item.label))
}

/// Candidate logins for `sign-in-account`, putting logins whose name matches
/// `provider` first and excluding the item currently being edited.
fn candidate_accounts<'a>(
    items: &'a [ItemInfo],
    self_id: Option<&str>,
    provider: &str,
) -> Vec<&'a ItemInfo> {
    let needle = sign_in_name(provider).to_lowercase();
    let mut matches: Vec<&ItemInfo> = items
        .iter()
        .filter(|i| i.kind == "login" && Some(i.id.as_str()) != self_id)
        .collect();
    matches.sort_by_key(|i| {
        let hit = i.label.to_lowercase().contains(&needle)
            || i.detail
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&needle));
        (!hit, i.label.to_lowercase())
    });
    matches
}

fn option_row(
    k: &Kit,
    key: String,
    label: String,
    selected: bool,
    on_press: impl Fn(&mut App) + 'static,
) -> El {
    let check = icon(k.glyph.check_small, 14.0)
        .color(k.c.icon_base)
        .opacity(if selected { 1.0 } else { 0.0 });
    row()
        .key(key)
        .role("option")
        .label(label.clone())
        .w_full()
        .h(28.0)
        .px(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(Color::TRANSPARENT)
        .hover(k.c.hover)
        .cursor(Cursor::Pointer)
        .child(check)
        .child(
            text(label)
                .font(k.ty.ui)
                .color(k.c.text_strong)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
        .on_press(on_press)
}

/// Renders the "Sign in with" provider + optional linked-account pickers on Login forms.
pub fn field(s: &App, k: &Kit, f: &Form, layer: &mut Vec<El>) -> El {
    let provider_open = f.sign_in_menu == Some(SignInMenu::Provider) && !f.saving;
    let provider_label = f
        .sign_in_provider
        .as_deref()
        .map_or_else(|| "None".to_owned(), |p| sign_in_name(p).to_owned());
    let provider_chevron = if provider_open {
        k.glyph.chevron_up
    } else {
        k.glyph.chevron_down
    };
    let p_text = provider_label.clone();
    let provider_trigger = Button::new(provider_label.clone())
        .label_with(move |font, ink| {
            row()
                .gap(4.0)
                .center_y()
                .child(text(p_text.clone()).font(font).color(ink))
                .child(icon(provider_chevron, 14.0).color(ink))
        })
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Regular)
        .expanded(provider_open)
        .disabled(f.saving)
        .on_press(|s: &mut App| s.toggle_sign_in_menu(SignInMenu::Provider))
        .build(k)
        .key("sign-in-provider");

    let mut provider_pop = Popover::new("sign-in-provider-pop")
        .trigger(provider_trigger)
        .placement(Placement::BottomStart)
        .open(provider_open)
        .on_close(|s: &mut App| s.close_sign_in_menu());
    if provider_open {
        let mut rows = col().key("provider-rows").role("listbox").w(200.0).gap(1.0);
        rows = rows.child(option_row(
            k,
            "provider-none".into(),
            "None".into(),
            f.sign_in_provider.is_none(),
            |s: &mut App| s.set_form_sign_in_provider(None),
        ));
        for &(id, name, _) in &SIGN_IN_PROVIDERS {
            let pid = id.to_owned();
            rows = rows.child(option_row(
                k,
                format!("provider-{id}"),
                name.to_owned(),
                f.sign_in_provider.as_deref() == Some(id),
                move |s: &mut App| s.set_form_sign_in_provider(Some(pid.clone())),
            ));
        }
        provider_pop = provider_pop.child(scroll_col("provider-scroll").max_h(220.0).child(rows));
    }

    let mut controls = row()
        .key("sign-in-controls")
        .w_full()
        .gap(8.0)
        .center_y()
        .child(provider_pop.build(k, layer));

    if let Some(provider_id) = f.sign_in_provider.as_deref()
        && SIGN_IN_SAVED_HOSTS.iter().any(|(id, _)| *id == provider_id)
    {
        let account_open = f.sign_in_menu == Some(SignInMenu::Account) && !f.saving;
        let current_account_label = f.sign_in_account.as_deref().map_or_else(
            || "Provider only".to_owned(),
            |id| {
                s.items
                    .iter()
                    .find(|i| i.id == id)
                    .map_or_else(|| "Linked account".to_owned(), account_label)
            },
        );
        let account_chevron = if account_open {
            k.glyph.chevron_up
        } else {
            k.glyph.chevron_down
        };
        let a_text = current_account_label.clone();
        let account_trigger = Button::new(current_account_label)
            .label_with(move |font, ink| {
                row()
                    .gap(4.0)
                    .center_y()
                    .child(
                        text(a_text.clone())
                            .font(font)
                            .color(ink)
                            .max_w(220.0)
                            .truncate(),
                    )
                    .child(icon(account_chevron, 14.0).color(ink))
            })
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Regular)
            .expanded(account_open)
            .disabled(f.saving)
            .on_press(|s: &mut App| s.toggle_sign_in_menu(SignInMenu::Account))
            .build(k)
            .key("sign-in-account");

        let mut account_pop = Popover::new("sign-in-account-pop")
            .trigger(account_trigger)
            .placement(Placement::BottomStart)
            .open(account_open)
            .on_close(|s: &mut App| s.close_sign_in_menu());
        if account_open {
            let mut rows = col().key("account-rows").role("listbox").w(260.0).gap(1.0);
            rows = rows.child(option_row(
                k,
                "account-none".into(),
                "Provider only".into(),
                f.sign_in_account.is_none(),
                |s: &mut App| s.set_form_sign_in_account(None),
            ));
            for item in candidate_accounts(&s.items, f.id.as_deref(), provider_id) {
                let id = item.id.clone();
                rows = rows.child(option_row(
                    k,
                    format!("account-{}", item.id),
                    account_label(item),
                    f.sign_in_account.as_deref() == Some(item.id.as_str()),
                    move |s: &mut App| s.set_form_sign_in_account(Some(id.clone())),
                ));
            }
            account_pop = account_pop.child(scroll_col("account-scroll").max_h(220.0).child(rows));
        }
        controls = controls.child(account_pop.build(k, layer));
    }

    col()
        .key("field-sign-in-with")
        .w_full()
        .gap(5.0)
        .child(
            text("Sign in with")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(controls)
}
