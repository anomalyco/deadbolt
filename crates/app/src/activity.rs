//! Activity, a section of the rail: what callers asked the daemon for, and
//! what this app showed or copied, newest first, as the daemon recorded it.
//! Never values. The app tells the daemon about its own reveals and copies,
//! which the daemon can't see. What it names lately is Items' Recent too.

use deadbolt_client::Paths;
use deadbolt_proto::daemon::{ActivityEntry, AppAction, Command, Outcome, Reply};
use rune::{El, Tx, col, row, text};
use rune_kit::Kit;

use crate::daemon::{Done, Failure, Job};
use crate::model::{App, Screen, VaultPane};
use crate::view::theme::PAGE_W;
use crate::view::{LIST_EDGE, scroll_col};

/// How many of the newest entries the page shows.
const SHOWN: u32 = 50;
/// How many items Recent lists.
pub const RECENT: usize = 8;

#[derive(Default)]
pub struct Activity {
    pub loading: bool,
    pub entries: Vec<ActivityEntry>,
    pub error: Option<String>,
    /// The list asked for: a reply to an earlier ask is dropped.
    seq: u64,
}

impl Activity {
    /// Empties the page, and drops the reply to an ask on its way.
    pub(crate) fn forget(&mut self) {
        self.seq += 1;
        *self = Activity {
            seq: self.seq,
            ..Activity::default()
        };
    }
}

impl App {
    /// Activity beside the rail, its newest entries asked for.
    pub fn open_activity(&mut self) {
        if self.screen != Screen::Vault || self.panel.is_some() {
            return;
        }
        if self.editing() || self.deleting() {
            return;
        }
        self.cancel_delete();
        self.import.hover = false;
        self.set_pane(VaultPane::Activity);
        self.activity.forget();
        self.nav = crate::keys::Nav::default();
        self.load_activity();
    }

    fn load_activity(&mut self) {
        self.activity.seq += 1;
        self.activity.loading = true;
        self.daemon.send(Job::Activity {
            seq: self.activity.seq,
        });
    }

    /// The daemon recorded something: an open page asks again.
    pub(crate) fn on_activity_changed(&mut self) {
        if self.activity_open() {
            self.load_activity();
        }
    }

    /// What Activity named lately, after what this window already counts
    /// as recent. Items lists them once there's nothing typed.
    pub(crate) fn on_recent(&mut self, result: Result<Vec<String>, Failure>, tx: &mut Tx) {
        let ids = match result {
            Ok(ids) => ids,
            Err(failure) if failure.locked() => return self.on_locked(tx),
            // Recent stays as this window has it.
            Err(_) => return,
        };
        for id in ids {
            if self.recent.len() >= RECENT {
                break;
            }
            if !self.recent.contains(&id) {
                self.recent.push(id);
            }
        }
        if self.selected.is_none() {
            tx.instant();
        }
        self.keep_selection_visible();
    }

    pub(crate) fn on_activity(
        &mut self,
        seq: u64,
        result: Result<Vec<ActivityEntry>, Failure>,
        tx: &mut Tx,
    ) {
        if !self.activity_open() || seq != self.activity.seq {
            return;
        }
        self.activity.loading = false;
        match result {
            Ok(mut entries) => {
                entries.retain(|e| self.in_vault(e));
                self.activity.entries = entries;
                self.activity.error = None;
            }
            Err(failure) if failure.locked() => {
                self.activity.forget();
                self.on_locked(tx);
            }
            Err(failure) => self.activity.error = Some(failure.message),
        }
    }

    /// Tells the daemon this app showed or copied `field` of the shown item.
    pub(crate) fn report(&self, action: AppAction, field: &str) {
        let Some(item) = self.page() else { return };
        self.report_item(action, &item.id, &item.label, field);
    }

    /// Tells the daemon this app showed or copied `field` of the item `id`.
    pub(crate) fn report_item(&self, action: AppAction, id: &str, title: &str, field: &str) {
        self.daemon.send(Job::Report {
            action,
            item: id.into(),
            title: title.into(),
            field: field.into(),
        });
    }
}

pub(crate) async fn list(paths: &Paths, seq: u64) -> Done {
    let command = Command::ActivityList {
        since: None,
        limit: Some(SHOWN),
        before: None,
    };
    let result = crate::daemon::call(paths, command, |r| match r {
        Reply::Activity { entries } => Some(entries),
        _ => None,
    })
    .await;
    Done::Activity { seq, result }
}

/// The items the newest entries name, newest first, each once.
pub(crate) async fn recent(paths: &Paths, generation: u64) -> Done {
    let command = Command::ActivityList {
        since: None,
        limit: Some(SHOWN),
        before: None,
    };
    let result = crate::daemon::call(paths, command, |r| match r {
        Reply::Activity { entries } => Some(named(&entries)),
        _ => None,
    })
    .await;
    Done::Recent { generation, result }
}

/// The ids `entries` name, in order, each once.
fn named(entries: &[ActivityEntry]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for id in entries
        .iter()
        .filter(|e| e.outcome == Outcome::Allowed)
        .flat_map(|e| e.items.iter().filter_map(|i| i.id.clone()))
    {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

pub(crate) async fn report(
    paths: &Paths,
    vault: Option<String>,
    action: AppAction,
    item: String,
    title: String,
    field: String,
) -> Done {
    let command = Command::ActivityReport {
        action,
        vault,
        item,
        title,
        field,
    };
    // A report the daemon missed (locked, gone) isn't the user's problem.
    drop(deadbolt_client::simple(paths, command).await);
    Done::Reported
}

/// "2m · Ghostty › zsh › deadbolt · Read · GitHub": an entry in one line,
/// as assistive technology reads its row.
fn line(entry: &ActivityEntry, now: u64) -> String {
    let item = item(entry);
    let mut line = format!(
        "{} · {} · {}",
        when(entry.time, now),
        entry.caller.label,
        action(entry)
    );
    if !item.is_empty() {
        line.push_str(" · ");
        line.push_str(&item);
    }
    line
}

/// How long ago, short: "now", "2m", "3h", "yesterday", "5d".
fn when(time: u64, now: u64) -> String {
    match now.saturating_sub(time) {
        0..60 => "now".into(),
        age @ 60..3600 => format!("{}m", age / 60),
        age @ 3600..86400 => format!("{}h", age / 3600),
        86400..172800 => "yesterday".into(),
        age => format!("{}d", age / 86400),
    }
}

/// What happened, in plain words: a refusal says so whatever was asked.
fn action(entry: &ActivityEntry) -> String {
    match entry.outcome {
        Outcome::Refused => return "Refused".into(),
        Outcome::Locked => return "Locked out".into(),
        Outcome::Failed => return "Failed".into(),
        Outcome::Allowed => {}
    }
    let words = match entry.command.as_str() {
        "copy" => "Copied",
        "reveal" => "Revealed",
        "item-get" | "resolve-read" => "Read",
        "item-code" => "Code",
        "item-list" | "passkey-list" | "site-logins" | "tag-list" => "Listed",
        "item-new" => "Added",
        "item-set" | "item-unset" => "Changed",
        "item-remove" => "Deleted",
        "item-restore" => "Restored",
        "autofill" | "autofill-fill" | "browser-fill" | "site-fill" | "form-fill" => "Autofilled",
        "autofill-passkey-get" | "passkey-get" => "Signed in",
        "autofill-passkey-create" | "passkey-create" => "Saved passkey",
        "site-save" => "Saved",
        "generate" | "site-generate" | "ssh-generate" => "Generated",
        "resolve-run" => "Ran with",
        "resolve-inject" => "Injected",
        "ask" | "ask-decide" => "Approved",
        "ask-auto" => "Auto-approved",
        "import" => "Imported",
        "send-create" => "Sent",
        "send-revoke" => "Revoked",
        "device-remove" | "device-remove-stolen" => "Removed device",
        "device-add" => "Added device",
        "join" => "Joined",
        "unlock" | "unlock-biometric" => "Unlocked",
        "lock" => "Locked",
        "settings-set" | "breach-checks-set" | "touch-id-set" => "Changed settings",
        "more-past-limit" | "more-while-locked" | "more-past-budget" => "More",
        other => return plain(other),
    };
    words.into()
}

/// A command the words above don't know, as words: "vault-rename" is
/// "Vault rename".
fn plain(command: &str) -> String {
    let mut words = command.replace('-', " ");
    if let Some(first) = words.get(..1) {
        let upper = first.to_uppercase();
        words.replace_range(..1, &upper);
    }
    words
}

/// The items named, with the field only when it isn't what the action is
/// for (a login's password, a code's code), and how many more were folded in.
fn item(entry: &ActivityEntry) -> String {
    let mut item = entry
        .items
        .iter()
        .map(|i| i.title.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let obvious = |f: &str| f == "password" || (f == "otp" && entry.command == "item-code");
    let fields: Vec<&str> = entry
        .fields
        .iter()
        .map(String::as_str)
        .filter(|f| !obvious(f))
        .collect();
    if !fields.is_empty() {
        if !item.is_empty() {
            item.push_str(" · ");
        }
        item.push_str(&fields.join(", "));
    }
    if entry.more > 0 {
        if !item.is_empty() {
            item.push(' ');
        }
        item.push_str(&format!("+{}", entry.more));
    }
    item
}

#[expect(
    clippy::disallowed_methods,
    reason = "wall clock for how long ago an entry was"
)]
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The page: what was asked for over who asked, with when at the row's end.
pub fn page(s: &App, k: &Kit) -> El {
    let a = &s.activity;
    let quiet = |key: &str, words: String, ink| {
        text(words)
            .key(key.to_owned())
            .font(k.ty.text_small)
            .color(ink)
            .wrap()
            .w_full()
    };
    let now = now();
    let list = if let Some(error) = &a.error {
        quiet("activity-error", error.clone(), k.c.danger.fg)
    } else if a.entries.is_empty() && !a.loading {
        quiet("activity-empty", "Nothing yet".into(), k.c.text_faint)
    } else {
        col()
            .key("activity-rows")
            .w_full()
            .children(a.entries.iter().map(|entry| entry_row(k, entry, now)))
    };
    col().key("activity").w_full().h_full().min_h(0.0).child(
        scroll_col("activity-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll_margin(LIST_EDGE)
            .child(
                col()
                    .key("activity-page")
                    .w_full()
                    .items_center()
                    .px(40.0)
                    .pt(14.0)
                    .pb(32.0)
                    .child(col().key("activity-col").w_full().max_w(PAGE_W).child(list)),
            ),
    )
}

/// The columns' widths: when, who, and what; the item takes the rest.
const WHEN_W: f32 = 64.0;
const APP_W: f32 = 176.0;
const ACTION_W: f32 = 104.0;
/// A row: one line.
const ROW_H: f32 = 32.0;

/// An entry as a table row: when, the app, what it did, and to which item.
fn entry_row(k: &Kit, entry: &ActivityEntry, now: u64) -> El {
    let allowed = entry.outcome == Outcome::Allowed;
    let cell = |key: &str, words: String, ink| {
        text(words)
            .key(key.to_owned())
            .font(k.ty.text_small)
            .color(ink)
            .truncate()
    };
    row()
        .key(format!("activity-{}", entry.id))
        .role("group")
        .label(line(entry, now))
        .w_full()
        .h(ROW_H)
        .gap(12.0)
        .center_y()
        .child(
            cell("when", when(entry.time, now), k.c.text_faint)
                .font(crate::view::tnum(k.ty.text_small))
                .w(WHEN_W)
                .a11y_hidden(),
        )
        .child(
            cell("app", entry.caller.label.clone(), k.c.text_muted)
                .w(APP_W)
                .a11y_hidden(),
        )
        .child(
            cell(
                "action",
                action(entry),
                if allowed {
                    k.c.text_base
                } else {
                    k.c.text_faint
                },
            )
            .w(ACTION_W)
            .a11y_hidden(),
        )
        .child(
            cell(
                "item",
                item(entry),
                if allowed {
                    k.c.text_strong
                } else {
                    k.c.text_muted
                },
            )
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .a11y_hidden(),
        )
}

#[cfg(test)]
mod tests {
    use deadbolt_proto::daemon::{ActivityItem, CallerInfo, Tier};

    use super::*;

    #[test]
    fn a_line_says_when_who_did_what_to_which_item() {
        let entry = ActivityEntry {
            id: 3,
            time: 1_000,
            caller: CallerInfo::unverified("Ghostty › zsh › deadbolt"),
            tier: Tier::Read,
            command: "item-get".into(),
            items: vec![ActivityItem {
                vault: None,
                id: Some("i1".into()),
                title: "GitHub".into(),
            }],
            fields: vec!["password".into()],
            outcome: Outcome::Allowed,
            more: 0,
        };
        assert_eq!(
            line(&entry, 1_120),
            "2m · Ghostty › zsh › deadbolt · Read · GitHub"
        );
        let username = ActivityEntry {
            command: "copy".into(),
            fields: vec!["username".into()],
            outcome: Outcome::Allowed,
            ..entry.clone()
        };
        assert_eq!(
            line(&username, 1_000 + 30 * 3600),
            "yesterday · Ghostty › zsh › deadbolt · Copied · GitHub · username"
        );
        let refused = ActivityEntry {
            outcome: Outcome::Refused,
            ..entry.clone()
        };
        assert_eq!(action(&refused), "Refused");
        let unknown = ActivityEntry {
            command: "vault-rename".into(),
            ..entry.clone()
        };
        assert_eq!(action(&unknown), "Vault rename");
        let folded = ActivityEntry {
            command: "more-past-limit".into(),
            items: Vec::new(),
            fields: Vec::new(),
            more: 25,
            ..entry
        };
        assert_eq!(
            line(&folded, 1_120),
            "2m · Ghostty › zsh › deadbolt · More · +25"
        );
    }

    #[test]
    fn recent_names_each_allowed_item_once_newest_first() {
        let entry = |id: u64, items: &[&str], outcome| ActivityEntry {
            id,
            time: 1_000 - id,
            caller: CallerInfo::unverified("deadbolt"),
            tier: Tier::Read,
            command: "item-get".into(),
            items: items
                .iter()
                .map(|i| ActivityItem {
                    vault: None,
                    id: Some((*i).into()),
                    title: (*i).into(),
                })
                .collect(),
            fields: Vec::new(),
            outcome,
            more: 0,
        };
        let entries = [
            entry(1, &["b"], Outcome::Allowed),
            entry(2, &["x"], Outcome::Refused),
            entry(3, &["a", "b"], Outcome::Allowed),
            entry(4, &["c"], Outcome::Allowed),
        ];
        assert_eq!(named(&entries), ["b", "a", "c"]);
    }
}
