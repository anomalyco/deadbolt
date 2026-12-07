//! Shared login fields and comparison rules for the native daemon and browser device.

use std::cmp::Reverse;

use crate::site::{Closeness, closeness};
use crate::{DataOp, Field, FieldType, Item, ItemId};

/// How a submitted login compares with the site's saved logins, in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    New,
    Update,
    Same,
}

/// Callers supply only live logins on the page's site. Without a username,
/// any username with the same password is `Same`, and nothing is `Update`.
pub fn check(
    items: impl IntoIterator<Item = Item>,
    username: Option<&str>,
    password: &str,
) -> (Status, Vec<ItemId>) {
    let mut same = Vec::new();
    let mut other = Vec::new();
    for item in items {
        if !username.is_none_or(|u| same_username(value(&item, "username"), u)) {
            continue;
        }
        if same_password(value(&item, "password"), password) {
            same.push(item.id);
        } else {
            other.push(item.id);
        }
    }
    if !same.is_empty() {
        (Status::Same, same)
    } else if !other.is_empty() && username.is_some() {
        (Status::Update, other)
    } else {
        (Status::New, Vec::new())
    }
}

/// A login's name, else its URL host, username, or kind. Never a secret.
pub fn login_title(item: &Item) -> String {
    item.name.clone().unwrap_or_else(|| {
        value(item, "url")
            .map(crate::listing::host)
            .filter(|host| !host.is_empty())
            .or_else(|| value(item, "username").map(str::to_owned))
            .unwrap_or_else(|| "login".into())
    })
}

/// Half-life of autofill frecency decay: 14 days in seconds.
pub const FRECENCY_HALF_LIFE_SECS: u64 = 14 * 24 * 60 * 60;
/// Fixed-point unit (1.0 fill = 1_000_000) for deterministic integer frecency scoring.
pub const FRECENCY_UNIT: u64 = 1_000_000;
/// Repeated fills or picks within this window count as one sign-in session
/// (advancing `last_at` without double-counting multi-step tile + password + TOTP flows).
pub const FRECENCY_COALESCE_SECS: u64 = 60;
/// After 65 half-lives even `u64::MAX` decays below 0.5 fixed-point units (rounds to 0).
const MAX_DECAY_ELAPSED_SECS: u64 = 65 * FRECENCY_HALF_LIFE_SECS;

/// Per-device exponentially decayed fill usage for a login.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Decayed fill count in fixed-point millionths as of `last_at`.
    pub score: u64,
    /// Most recent fill timestamp in Unix seconds.
    pub last_at: u64,
}

impl Usage {
    /// A single recorded fill at `at` Unix seconds (0 produces empty usage).
    pub const fn single(at: u64) -> Self {
        if at == 0 {
            Self {
                score: 0,
                last_at: 0,
            }
        } else {
            Self {
                score: FRECENCY_UNIT,
                last_at: at,
            }
        }
    }

    /// Decays `score` forward to `now` using a 14-day half-life.
    pub fn decayed_at(self, now: u64) -> u64 {
        if self.score == 0 {
            return 0;
        }
        let elapsed = now.saturating_sub(self.last_at);
        if elapsed == 0 {
            return self.score;
        }
        if elapsed >= MAX_DECAY_ELAPSED_SECS {
            return 0;
        }
        let factor = 0.5_f64.powf(elapsed as f64 / FRECENCY_HALF_LIFE_SECS as f64);
        let scaled = (self.score as f64 * factor).round();
        if !scaled.is_finite() || scaled <= 0.0 {
            0
        } else if scaled >= u64::MAX as f64 {
            u64::MAX
        } else {
            scaled as u64
        }
    }

    /// Records a fill at `at` Unix seconds, handling out-of-order timestamps
    /// (such as drained offline mobile fills) by decaying the older sample
    /// relative to `last_at`.
    pub fn record(self, at: u64) -> Self {
        if at == 0 {
            return self;
        }
        if self.score == 0 && self.last_at == 0 {
            return Self::single(at);
        }
        if at >= self.last_at {
            if at - self.last_at < FRECENCY_COALESCE_SECS {
                return Self {
                    score: self.score,
                    last_at: at,
                };
            }
            Self {
                score: self.decayed_at(at).saturating_add(FRECENCY_UNIT),
                last_at: at,
            }
        } else {
            if self.last_at - at < FRECENCY_COALESCE_SECS {
                return self;
            }
            let add = Self::single(at).decayed_at(self.last_at);
            Self {
                score: self.score.saturating_add(add),
                last_at: self.last_at,
            }
        }
    }
}

/// Closest site match, then starred, then highest decayed frecency, then most
/// recently filled, title and username. Callers break remaining ties by vault
/// and item reference.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rank {
    closeness: Closeness,
    favorite: Reverse<bool>,
    frecency: Reverse<u64>,
    used: Reverse<u64>,
    title: String,
    username: Option<String>,
}

pub fn rank(origin: &str, item: &Item, usage: Usage, now: u64) -> Rank {
    Rank {
        closeness: urls(item)
            .filter_map(|url| closeness(origin, url))
            .min()
            .unwrap_or(Closeness::Shared),
        favorite: Reverse(item.favorite),
        frecency: Reverse(usage.decayed_at(now)),
        used: Reverse(usage.last_at),
        title: login_title(item).to_lowercase(),
        username: value(item, "username").map(str::to_owned),
    }
}

/// A submitted page may update only the saved password, never other fields.
pub fn password_update(id: ItemId, password: &str) -> DataOp {
    DataOp::set(id, "password", Field::new(FieldType::Secret, password))
}

/// Updates a login's saved password and records `date` (`YYYY-MM-DD`) as when
/// it changed.
pub fn password_update_at(id: ItemId, password: &str, date: &str) -> Vec<DataOp> {
    vec![
        password_update(id, password),
        DataOp::password_changed(id, Some(date.into())),
    ]
}

/// A plain field by name: never a file field, whose value a projection
/// without file contents keeps as the file's name rather than its payload.
pub fn value<'a>(item: &'a Item, field: &str) -> Option<&'a str> {
    item.fields
        .get(field)
        .filter(|f| f.kind != FieldType::File)
        .map(|f| f.value.as_str())
        .filter(|v| !v.is_empty())
}

/// A login's URLs: its fields of type url (`url`, and `url-2`… from imports).
pub fn urls(item: &Item) -> impl Iterator<Item = &str> {
    field_urls(item.fields.values())
}

pub(crate) fn field_urls<'a>(
    fields: impl Iterator<Item = &'a Field>,
) -> impl Iterator<Item = &'a str> {
    fields
        .filter(|f| f.kind == FieldType::Url)
        .map(|f| f.value.as_str())
}

/// The `otp` field, else the first of type otp, as `ItemCode` picks it.
pub fn otp(item: &Item) -> Option<&Field> {
    item.fields
        .get("otp")
        .filter(|f| f.kind == FieldType::Otp)
        .or_else(|| item.fields.values().find(|f| f.kind == FieldType::Otp))
}

pub fn same_username(saved: Option<&str>, typed: &str) -> bool {
    saved.unwrap_or_default().trim().to_lowercase() == typed.trim().to_lowercase()
}

/// Constant-time: BLAKE3 hashes compare in constant time, and hashing
/// first hides the lengths too.
pub fn same_password(saved: Option<&str>, typed: &str) -> bool {
    blake3::hash(saved.unwrap_or_default().as_bytes()) == blake3::hash(typed.as_bytes())
}

/// The longest item name the vault takes.
const MAX_NAME: usize = 128;

/// A page title as an item name: runs of spaces and control characters
/// become one space, trimmed, and cut to [`MAX_NAME`] characters.
pub fn item_name(title: &str) -> String {
    let mut name = String::new();
    for word in title.split(|c: char| c.is_whitespace() || c.is_control()) {
        if word.is_empty() {
            continue;
        }
        if !name.is_empty() {
            name.push(' ');
        }
        name.push_str(word);
    }
    if let Some((end, _)) = name.char_indices().nth(MAX_NAME) {
        name.truncate(end);
        name.truncate(name.trim_end().len());
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn login(title: &str, url: &str, favorite: bool) -> Item {
        use std::collections::BTreeSet;
        let mut fields = BTreeMap::new();
        fields.insert(
            "url".into(),
            Field {
                kind: FieldType::Url,
                value: url.to_string().into(),
            },
        );
        fields.insert(
            "username".into(),
            Field {
                kind: FieldType::Text,
                value: format!("{title}@acme.test").into(),
            },
        );
        Item {
            id: ItemId::from_bytes([1; 16]),
            kind: "login".into(),
            name: Some(title.into()),
            fields,
            source: None,
            favorite,
            tags: BTreeSet::new(),
            password_entry: None,
            password_changed: None,
            ignored: BTreeMap::new(),
            deleted: false,
            file_sizes: BTreeMap::new(),
        }
    }

    #[test]
    fn usage_decays_with_fourteen_day_half_life_and_handles_out_of_order() {
        assert_eq!(Usage::single(0), Usage::default());
        let base = 1_700_000_000_u64;
        let once = Usage::single(base);
        assert_eq!(once.decayed_at(base), FRECENCY_UNIT);
        assert_eq!(once.decayed_at(base - 500), FRECENCY_UNIT);
        assert_eq!(
            once.decayed_at(base + FRECENCY_HALF_LIFE_SECS),
            FRECENCY_UNIT / 2
        );
        assert_eq!(
            once.decayed_at(base + 2 * FRECENCY_HALF_LIFE_SECS),
            FRECENCY_UNIT / 4
        );
        assert_eq!(once.decayed_at(base + MAX_DECAY_ELAPSED_SECS), 0);

        // Repeated uses accumulate over decayed history.
        let twice = once.record(base + FRECENCY_HALF_LIFE_SECS);
        assert_eq!(twice.last_at, base + FRECENCY_HALF_LIFE_SECS);
        assert_eq!(twice.score, FRECENCY_UNIT + FRECENCY_UNIT / 2);

        // Out-of-order older fill decays relative to last_at without moving last_at backward.
        let newer = Usage::single(base + FRECENCY_HALF_LIFE_SECS);
        let merged = newer.record(base);
        assert_eq!(merged.last_at, base + FRECENCY_HALF_LIFE_SECS);
        assert_eq!(merged.score, FRECENCY_UNIT + FRECENCY_UNIT / 2);

        // Zero timestamp is a no-op; multi-step fills within FRECENCY_COALESCE_SECS count once.
        assert_eq!(Usage::default().record(0), Usage::default());
        assert_eq!(once.record(0), once);
        let burst = once.record(base + 5).record(base + 15);
        assert_eq!(burst.score, FRECENCY_UNIT);
        assert_eq!(burst.last_at, base + 15);
        let burst_ooo = burst.record(base + 10);
        assert_eq!(burst_ooo, burst);

        // Even u64::MAX decays to 0 after MAX_DECAY_ELAPSED_SECS (65 half-lives).
        let huge = Usage {
            score: u64::MAX,
            last_at: base,
        };
        assert_eq!(huge.decayed_at(base + MAX_DECAY_ELAPSED_SECS), 0);
    }

    #[test]
    fn rank_prefers_frecency_below_closeness_and_favorite() {
        let day = 24 * 60 * 60_u64;
        let now = 1_700_000_000_u64;
        let work = login("work", "https://accounts.acme.test", false);
        let alt = login("alt", "https://accounts.acme.test", false);
        let starred = login("starred", "https://accounts.acme.test", true);
        let sub = login("sub", "https://acme.test", false);

        // Work used 5 times up to 1 day ago beats alt used once 1 hour ago.
        let mut work_u = Usage::default();
        for d in [5, 4, 3, 2, 1] {
            work_u = work_u.record(now - d * day);
        }
        let alt_u = Usage::single(now - 3600);
        let origin = "https://accounts.acme.test";
        assert!(rank(origin, &work, work_u, now) < rank(origin, &alt, alt_u, now));

        // Equal single fills still prefer the more recent one.
        let older_u = Usage::single(now - 14 * day);
        assert!(rank(origin, &alt, alt_u, now) < rank(origin, &work, older_u, now));

        // Starred login and closer origin still outrank higher frecency.
        assert!(rank(origin, &starred, Usage::default(), now) < rank(origin, &work, work_u, now));
        assert!(rank(origin, &alt, Usage::default(), now) < rank(origin, &sub, work_u, now));
    }
}
