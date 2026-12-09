//! Activity, a section of the rail: what callers asked the daemon for, and
//! what this app showed or copied, newest first, as the daemon recorded it.
//! Never values. The app tells the daemon about its own reveals and copies,
//! which the daemon can't see. What it names lately is Items' Recent too.

use deadbolt_client::Paths;
use deadbolt_proto::daemon::{ActivityEntry, AppAction, Command, Outcome, Reply};
use rune::{El, KeyEvent, Tx, col, row, text};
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

    /// The keys while Activity shows: Esc goes back to Items, and typing
    /// goes there to search. Nothing else reaches the items behind it.
    pub(crate) fn activity_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        match &ev.key {
            rune::Key::Escape if crate::keys::plain(ev) => {
                tx.instant();
                self.open_section(crate::model::Section::Items);
            }
            rune::Key::Text(t)
                if !ev.mods.cmd && !ev.mods.alt && !ev.mods.ctrl && !t.trim().is_empty() =>
            {
                tx.instant();
                self.open_section(crate::model::Section::Items);
                self.search.set_caret(self.search.text.len());
                self.search.insert(t);
                self.search_changed();
            }
            _ => {}
        }
        true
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
            Ok(entries) => {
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
    action: AppAction,
    item: String,
    title: String,
    field: String,
) -> Done {
    let command = Command::ActivityReport {
        action,
        vault: None,
        item,
        title,
        field,
    };
    // A report the daemon missed (locked, gone) isn't the user's problem.
    drop(deadbolt_client::simple(paths, command).await);
    Done::Reported
}

/// "2m ago · Ghostty › zsh › deadbolt · item-get GitHub (password)": an
/// entry in one line, as assistive technology reads its row.
fn line(entry: &ActivityEntry, now: u64) -> String {
    let (ago, what) = parts(entry, now);
    format!("{ago} · {} · {what}", entry.caller.label)
}

/// How long ago an entry was, and what was asked for.
fn parts(entry: &ActivityEntry, now: u64) -> (String, String) {
    let age = now.saturating_sub(entry.time);
    let ago = match age {
        0..60 => "now".to_string(),
        60..3600 => format!("{}m ago", age / 60),
        3600..86400 => format!("{}h ago", age / 3600),
        _ => format!("{}d ago", age / 86400),
    };
    let mut what = entry.command.clone();
    let items: Vec<&str> = entry.items.iter().map(|i| i.title.as_str()).collect();
    if !items.is_empty() {
        what.push(' ');
        what.push_str(&items.join(", "));
    }
    if !entry.fields.is_empty() {
        what.push_str(&format!(" ({})", entry.fields.join(", ")));
    }
    match entry.outcome {
        Outcome::Allowed => {}
        Outcome::Locked => what.push_str(", locked"),
        Outcome::Refused => what.push_str(", refused"),
        Outcome::Failed => what.push_str(", failed"),
    }
    if entry.more > 0 {
        what.push_str(&format!(", {} more", entry.more));
    }
    (ago, what)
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
    col()
        .key("activity")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(crate::vault::toolbar_rule(k))
        .child(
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
                        .pt(12.0)
                        .pb(32.0)
                        .child(col().key("activity-col").w_full().max_w(PAGE_W).child(list)),
                ),
        )
}

/// An entry: what was asked for over who asked, and how long ago.
fn entry_row(k: &Kit, entry: &ActivityEntry, now: u64) -> El {
    let (ago, what) = parts(entry, now);
    row()
        .key(format!("activity-{}", entry.id))
        .role("group")
        .label(line(entry, now))
        .w_full()
        .py(9.0)
        .gap(12.0)
        .center_y()
        .child(
            col()
                .key("words")
                .w(120.0)
                .min_w(120.0)
                .grow(1.0)
                .gap(2.0)
                .a11y_hidden()
                .child(
                    text(what)
                        .key("what")
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(entry.caller.label.clone())
                        .key("who")
                        .font(crate::view::theme::FACT)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            text(ago)
                .key("when")
                .font(crate::view::tnum(k.ty.small))
                .color(k.c.text_faint)
                .a11y_hidden(),
        )
}

#[cfg(test)]
mod tests {
    use deadbolt_proto::daemon::{ActivityItem, CallerInfo, Tier};

    use super::*;

    #[test]
    fn a_line_says_who_did_what_to_which_field() {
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
            "2m ago · Ghostty › zsh › deadbolt · item-get GitHub (password)"
        );
        let folded = ActivityEntry {
            command: "more-past-limit".into(),
            items: Vec::new(),
            fields: Vec::new(),
            more: 25,
            ..entry
        };
        assert_eq!(
            line(&folded, 1_120),
            "2m ago · Ghostty › zsh › deadbolt · more-past-limit, 25 more"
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
