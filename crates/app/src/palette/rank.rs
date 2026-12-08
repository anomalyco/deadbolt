//! How well what's typed into `⌘K` names an action: its label from the
//! start beats a word in it, an alias, anywhere in it, then its letters in
//! order. Case doesn't matter, and a query of several words matches when
//! every word does.

/// The label starts with the query (`cop` → Copy password).
const PREFIX: u32 = 1000;
/// The query is one of the action's aliases (`pw` → Copy password).
const ALIAS_EXACT: u32 = 900;
/// A word in the label starts with the query (`user` → Copy username).
const WORD: u32 = 800;
/// One of the action's aliases starts with the query (`pref` → Settings).
const ALIAS: u32 = 700;
/// The query is somewhere in the label (`name` → Copy username).
const SUBSTRING: u32 = 500;
/// The query's letters are in the label, in order (`cyu` → Copy username).
const SUBSEQUENCE: u32 = 300;

/// How well `query` names an action labelled `label` with these `aliases`:
/// higher is better, `None` when it doesn't. Within a tier a shorter label
/// (or tighter letters) ranks higher; tiers never overlap.
pub fn score(query: &str, label: &str, aliases: &[&str]) -> Option<u32> {
    let query = fold(query);
    if query.is_empty() {
        return Some(0);
    }
    let label = fold(label);
    let aliases: Vec<String> = aliases.iter().map(|a| fold(a)).collect();
    let words: Vec<&str> = query.split(' ').collect();
    // `user copy` names Copy username: each word on its own, ranked by the
    // weakest, just below the whole matching as well. It also beats the
    // whole's letters merely scattered in order (`copy code`).
    let by_words = (words.len() > 1)
        .then(|| {
            words
                .iter()
                .map(|w| whole(w, &label, &aliases))
                .collect::<Option<Vec<u32>>>()
        })
        .flatten()
        .and_then(|each| each.into_iter().min())
        .map(|s| s.saturating_sub(1));
    whole(&query, &label, &aliases).max(by_words)
}

/// Lower case, with runs of space as one.
fn fold(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn whole(query: &str, label: &str, aliases: &[String]) -> Option<u32> {
    let alias = aliases
        .iter()
        .filter_map(|a| {
            if a == query {
                Some(ALIAS_EXACT)
            } else if a.starts_with(query) {
                Some(ALIAS)
            } else {
                None
            }
        })
        .max();
    tier(query, label).max(alias)
}

fn tier(query: &str, label: &str) -> Option<u32> {
    let shorter = 99 - label.chars().count().min(99) as u32;
    if label.starts_with(query) {
        return Some(PREFIX - 99 + shorter);
    }
    let at_word = label.match_indices(query).any(|(i, _)| {
        label[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric())
    });
    if at_word {
        return Some(WORD - 99 + shorter);
    }
    if label.contains(query) {
        return Some(SUBSTRING - 99 + shorter);
    }
    // A lone letter anywhere already matched above; one scattered through
    // the label would match nearly everything.
    let letters: Vec<char> = query.chars().filter(|c| !c.is_whitespace()).collect();
    if letters.len() < 2 {
        return None;
    }
    subsequence(&letters, label).map(|gaps| SUBSEQUENCE - gaps.min(99))
}

/// Whether `letters` appear in `label` in order, and how many characters lie
/// between the first of them and the last.
fn subsequence(letters: &[char], label: &str) -> Option<u32> {
    let mut want = letters.iter().peekable();
    let (mut started, mut gaps) = (false, 0u32);
    for c in label.chars() {
        match want.peek() {
            Some(&&w) if w == c => {
                want.next();
                started = true;
            }
            Some(_) if started => gaps += 1,
            Some(_) => {}
            None => break,
        }
    }
    want.peek().is_none().then_some(gaps)
}

#[cfg(test)]
mod tests {
    use super::score;

    type Labels<'a> = &'a [(&'a str, &'a [&'a str])];

    fn rank<'a>(query: &str, labels: Labels<'a>) -> Vec<&'a str> {
        let mut found: Vec<(u32, &str)> = labels
            .iter()
            .filter_map(|(l, a)| score(query, l, a).map(|s| (s, *l)))
            .collect();
        found.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
        found.into_iter().map(|(_, l)| l).collect()
    }

    #[test]
    fn prefix_beats_word_beats_substring_beats_letters() {
        let labels: Labels = &[
            ("Copy username", &[]),
            ("Open website", &[]),
            ("Copy one-time code", &[]),
            ("Lock", &[]),
        ];
        assert_eq!(
            rank("o", labels),
            [
                "Open website",
                "Copy one-time code",
                "Lock",
                "Copy username"
            ]
        );
        assert_eq!(
            rank("co", labels)[..2],
            ["Copy username", "Copy one-time code"]
        );
        assert_eq!(rank("time", labels), ["Copy one-time code"]);
        assert_eq!(rank("ern", labels), ["Copy username"]);
        assert_eq!(rank("cyu", labels), ["Copy username"]);
    }

    #[test]
    fn case_and_space_do_not_matter() {
        assert!(score("  COPY   user ", "Copy username", &[]).is_some());
        assert_eq!(score("", "Lock", &[]), Some(0));
    }

    #[test]
    fn aliases_name_an_action_its_label_does_not() {
        assert!(score("pw", "Copy password", &["pw", "passwd"]).unwrap() >= 900);
        assert!(score("2fa", "Copy one-time code", &["2fa", "totp"]).is_some());
        assert!(score("pref", "Settings", &["preferences", "prefs"]).is_some());
        assert_eq!(score("zz", "Settings", &["prefs"]), None);
    }

    #[test]
    fn every_word_of_a_longer_query_must_match() {
        assert!(score("user copy", "Copy username", &[]).is_some());
        assert_eq!(score("user lock", "Copy username", &[]), None);
        // The whole matching outranks its words matching apart.
        assert!(
            score("copy user", "Copy username", &[]) > score("user copy", "Copy username", &[])
        );
    }

    #[test]
    fn words_in_order_beat_their_letters_scattered() {
        let labels: Labels = &[("Copy one-time code", &[]), ("Copy username", &[])];
        assert!(score("copy code", "Copy one-time code", &[]).unwrap() > 700);
        assert_eq!(rank("copy code", labels), ["Copy one-time code"]);
        assert!(score("filter tag", "Filter by tag…", &[]) > Some(700));
    }

    #[test]
    fn a_lone_letter_never_matches_scattered() {
        assert_eq!(score("z", "Lock", &[]), None);
        assert_eq!(score("lk", "Lock", &[]).map(|s| s / 100), Some(2));
    }
}
