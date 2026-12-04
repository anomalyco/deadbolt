//! Settings' Activity: what callers asked the daemon for, and what this app
//! showed or copied, newest first, as the daemon recorded it. Never values.
//! The app tells the daemon about its own reveals and copies, which the daemon
//! can't see.

use deadbolt_client::Paths;
use deadbolt_proto::daemon::{ActivityEntry, AppAction, Command, Outcome, Reply};
use rune::{El, Tx, col, row, text};
use rune_kit::Kit;

use crate::daemon::{Done, Failure, Job};
use crate::model::App;

/// How many of the newest entries Settings shows.
const SHOWN: u32 = 50;

#[derive(Default)]
pub struct Activity {
    pub open: bool,
    pub loading: bool,
    pub entries: Vec<ActivityEntry>,
    pub error: Option<String>,
    /// The list asked for: a reply to an earlier ask is dropped.
    seq: u64,
}

impl Activity {
    /// Closes the list, and drops the reply to an ask on its way.
    pub(crate) fn forget(&mut self) {
        self.seq += 1;
        *self = Activity {
            seq: self.seq,
            ..Activity::default()
        };
    }
}

impl App {
    /// Shows or hides the list. It opens under the page's last row, below
    /// the fold, so the page scrolls to it, and again once its entries land.
    pub fn toggle_activity(&mut self, tx: &mut Tx) {
        if self.activity.open {
            self.activity.forget();
        } else {
            self.activity.open = true;
            self.load_activity();
            tx.scroll_into_view("activity");
        }
    }

    fn load_activity(&mut self) {
        self.activity.seq += 1;
        self.activity.loading = true;
        self.daemon.send(Job::Activity {
            seq: self.activity.seq,
        });
    }

    /// The daemon recorded something: an open list asks again.
    pub(crate) fn on_activity_changed(&mut self) {
        if self.activity.open {
            self.load_activity();
        }
    }

    pub(crate) fn on_activity(
        &mut self,
        seq: u64,
        result: Result<Vec<ActivityEntry>, Failure>,
        tx: &mut Tx,
    ) {
        if !self.activity.open || seq != self.activity.seq {
            return;
        }
        self.activity.loading = false;
        match result {
            Ok(entries) => {
                // The first entries make the list taller than the "Loading…"
                // the page scrolled to. A later refresh leaves the page
                // where the person has it.
                if self.activity.entries.is_empty() {
                    tx.scroll_into_view("activity");
                }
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

/// Settings' Activity row: its Show or Hide button, and once open, the
/// newest entries under the row.
pub fn setting(s: &App, k: &Kit) -> (El, Option<El>) {
    let a = &s.activity;
    let button = crate::settings::button(if a.open { "Hide" } else { "Show" })
        .on_press_tx(|s: &mut App, tx| {
            s.press_setting(crate::settings::Row::Activity);
            s.toggle_activity(tx);
        })
        .build(k)
        .key("activity-button")
        .focusable(false);
    if !a.open {
        return (button, None);
    }
    let quiet = |key: &str, words: String, ink| {
        text(words)
            .key(key.to_owned())
            .font(k.ty.small)
            .color(ink)
            .wrap()
            .w_full()
    };
    let list = if let Some(error) = &a.error {
        quiet("activity-error", error.clone(), k.c.danger.fg)
    } else if a.entries.is_empty() {
        let empty = if a.loading {
            "Loading…"
        } else {
            "Nothing yet"
        };
        quiet("activity-empty", empty.into(), k.c.text_muted)
    } else {
        let now = now();
        // What was asked for over who asked, with when at the row's end.
        crate::view::scroll_col("activity-list")
            .w_full()
            .max_h(220.0)
            .gap(8.0)
            .children(a.entries.iter().map(|entry| {
                let (ago, what) = parts(entry, now);
                row()
                    .key(format!("activity-{}", entry.id))
                    .role("group")
                    .label(line(entry, now))
                    .w_full()
                    .gap(12.0)
                    .child(
                        col()
                            .key("words")
                            .w(120.0)
                            .min_w(120.0)
                            .grow(1.0)
                            .a11y_hidden()
                            .child(
                                text(what)
                                    .key("what")
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                text(entry.caller.label.clone())
                                    .key("who")
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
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
            }))
    };
    (
        button,
        Some(col().key("activity").w_full().px(14.0).py(12.0).child(list)),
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
}
