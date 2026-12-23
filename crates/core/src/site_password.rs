//! New passwords for web sign-up and change-password forms, and the
//! pending ones the daemon holds until a sign-up or change goes through.
//!
//! A site's rules come from Apple's password-manager-resources quirks
//! (`data/password-rules`, compiled in), else from the field's
//! `passwordrules` attribute. Rules that allow only weak passwords get none.
//!
//! Nothing is saved when a password is made. It's a candidate, bound to the
//! page's origin, until the extension says it went into the page (it's then
//! pending) or didn't (it's forgotten). A pending one waits until the
//! extension saves it after a successful submit, it expires, newer pending
//! ones push it out or the daemon locks (the session holding it is dropped
//! and the values wiped). Candidates never push out a pending password.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use crate::bundled::load_table;
use crate::password_rules::{self, CharSet, Refused, Rules};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::site::{Site, registrable_domain, url_host};

/// How long a generated password waits for its sign-up to go through.
pub const PENDING_TTL: Duration = Duration::from_secs(15 * 60);
/// How long a candidate waits to go into the page.
pub const CANDIDATE_TTL: Duration = Duration::from_secs(2 * 60);
/// The most pending passwords held at once; the oldest goes first.
const MAX_PENDING: usize = 16;
/// The most candidates held at once, apart from those; the oldest goes first.
const MAX_CANDIDATES: usize = 4;
/// The longest `passwordrules` or `pattern` set taken from a page.
const MAX_RULES: usize = 1024;

#[derive(Deserialize)]
struct Quirk {
    #[serde(rename = "password-rules")]
    rules: String,
}

static QUIRKS: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    load_table::<BTreeMap<String, Quirk>>(include_str!(
        "../data/password-rules/password-rules.json"
    ))
    .into_iter()
    .map(|(k, v)| (k, v.rules))
    .collect()
});

/// The quirk for `host`, or for the nearest parent of it on its site.
fn quirk(host: &str) -> Option<&'static str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let site = registrable_domain(host);
    let mut name = host;
    loop {
        if let Some(rules) = QUIRKS.get(name) {
            return Some(rules);
        }
        if name == site {
            return None;
        }
        name = name.split_once('.')?.1;
    }
}

/// What a page says about the fields a password is for: the first field's
/// `passwordrules` and the confirm field's when it differs, their length
/// limits, the characters their `pattern`s take, and the character sets
/// those patterns' lookaheads require one of each of.
#[derive(Debug, Default)]
pub struct FieldRules<'a> {
    pub rules: Option<&'a str>,
    pub confirm_rules: Option<&'a str>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub allowed: Option<&'a str>,
    pub required: &'a [String],
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Origin(String),
    #[error("the field's rules are too long")]
    RulesTooLong,
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error("the generated password has expired")]
    Expired,
    #[error(transparent)]
    Identifier(#[from] crate::password::LengthError),
}

type Result<T> = std::result::Result<T, Error>;

/// The rules and limits a password for the field on the page at `origin`
/// follows.
fn rules_for(origin: &str, field: &FieldRules) -> Result<(Rules, password_rules::Field)> {
    Site::from_origin(origin).map_err(|reason| Error::Origin(format!("{origin}: {reason}")))?;
    let host = url_host(origin).ok_or_else(|| Error::Origin(format!("{origin}: no host")))?;
    if field.rules.is_some_and(|r| r.len() > MAX_RULES)
        || field.confirm_rules.is_some_and(|r| r.len() > MAX_RULES)
        || field.allowed.is_some_and(|a| a.len() > MAX_RULES)
        || field.required.len() > 12
        || field.required.iter().any(|set| set.len() > MAX_RULES)
    {
        return Err(Error::RulesTooLong);
    }
    // A quirk stands in for both fields' `passwordrules`, as it did for
    // one; the patterns' lookahead sets are the fields' own limits and
    // apply either way.
    let rules = match quirk(&host) {
        Some(text) => Rules::parse(text),
        None => match (field.rules, field.confirm_rules) {
            (Some(a), Some(b)) => Rules::parse(a).merge(&Rules::parse(b)),
            (Some(a), None) => Rules::parse(a),
            (None, Some(b)) => Rules::parse(b),
            (None, None) => Rules::default(),
        },
    };
    let limits = password_rules::Field {
        min_length: field.min_length,
        max_length: field.max_length,
        allowed: field.allowed.map(CharSet::of),
        required: field.required.iter().map(|set| CharSet::of(set)).collect(),
    };
    Ok((rules, limits))
}

/// Whether [`generate`] would make a password for the field.
pub fn check(origin: &str, field: &FieldRules) -> Result<()> {
    let (rules, limits) = rules_for(origin, field)?;
    password_rules::strength(&rules, limits).map_err(Error::from)?;
    Ok(())
}

/// A password for the field on the page at `origin`.
pub fn generate(origin: &str, field: &FieldRules) -> Result<Zeroizing<String>> {
    let (rules, limits) = rules_for(origin, field)?;
    password_rules::generate(&rules, limits).map_err(Error::from)
}

/// The vendored `passwordrules` quirk for `url`'s host, if any.
pub fn quirk_for_url(url: &str) -> Option<&'static str> {
    let host = url_host(url)?;
    quirk(&host)
}

/// True when `url` is on a site whose vendored quirk caps passwords below
/// [`password_rules::MIN_BITS`] (for example a bank requiring 6 digits).
pub fn site_caps_weak(url: &str) -> bool {
    let Some(text) = quirk_for_url(url) else {
        return false;
    };
    let rules = Rules::parse(text);
    matches!(
        password_rules::strength(&rules, password_rules::Field::default()),
        Err(Refused::Weak)
    )
}

/// Generates a password at `length` (with `symbols`), adapting to `url`'s
/// vendored site rules when `url` has a quirk that still allows a strong
/// password.
pub fn generate_for_url(
    url: Option<&str>,
    length: usize,
    symbols: bool,
) -> std::result::Result<Zeroizing<String>, crate::password::LengthError> {
    if let Some(text) = url.and_then(quirk_for_url) {
        let mut rules = Rules::parse(text);
        rules.min_length = Some(rules.min_length.map_or(length, |min| min.max(length)));
        if let Some(max) = rules.max_length
            && rules.min_length.is_some_and(|min| min > max)
        {
            rules.min_length = Some(max);
        }
        let field = if !symbols && !rules.has_classes() {
            password_rules::Field {
                allowed: Some(CharSet::LOWER.union(CharSet::UPPER).union(CharSet::DIGIT)),
                ..password_rules::Field::default()
            }
        } else {
            password_rules::Field::default()
        };
        if let Ok(password) = password_rules::generate(&rules, field) {
            return Ok(password);
        }
    }
    crate::password::generate(length, symbols)
}

struct Held {
    id: String,
    origin: String,
    password: Zeroizing<String>,
    made: Duration,
}

/// Generated passwords: candidates not yet in a page, and pending ones
/// waiting for their sign-up to go through. Timestamps are elapsed time from
/// a caller-owned monotonic clock; the same clock must serve every operation.
#[derive(Default)]
pub struct Pending {
    candidates: Vec<Held>,
    pending: Vec<Held>,
}

impl Pending {
    /// Holds `password` for `origin` as a candidate; returns the id that
    /// names it. Only another candidate makes room for it.
    pub fn offer(
        &mut self,
        origin: &str,
        password: Zeroizing<String>,
        now: Duration,
    ) -> Result<String> {
        self.expire(now);
        if self.candidates.len() >= MAX_CANDIDATES {
            self.candidates.remove(0);
        }
        let id = crate::password::generate(16, false)?.to_string();
        self.candidates.push(Held {
            id: id.clone(),
            origin: origin.to_string(),
            password,
            made: now,
        });
        Ok(id)
    }

    /// The candidate `id` went into the page at `origin`: it's pending from
    /// now, and the oldest pending password makes room for it.
    pub fn keep(&mut self, origin: &str, id: &str, now: Duration) -> Result<()> {
        self.expire(now);
        let at = self
            .candidates
            .iter()
            .position(|h| h.id == id && h.origin == origin)
            .ok_or(Error::Expired)?;
        let mut held = self.candidates.remove(at);
        held.made = now;
        if self.pending.len() >= MAX_PENDING {
            self.pending.remove(0);
        }
        self.pending.push(held);
        Ok(())
    }

    /// Forgets the candidate `id` for `origin`.
    pub fn drop_candidate(&mut self, origin: &str, id: &str) {
        self.candidates
            .retain(|h| !(h.id == id && h.origin == origin));
    }

    /// The pending password named by `id` on the page at `origin`.
    /// Candidates cannot be resolved before they are kept.
    pub fn resolve(&mut self, origin: &str, id: &str, now: Duration) -> Result<Zeroizing<String>> {
        self.expire(now);
        self.pending
            .iter()
            .find(|h| h.id == id && h.origin == origin)
            .map(|h| h.password.clone())
            .ok_or(Error::Expired)
    }

    /// Forgets a pending password after the caller durably saves it.
    pub fn saved(&mut self, id: &str) {
        self.pending.retain(|h| h.id != id);
    }

    /// Wipes expired values, including on requests using a typed password.
    pub fn expire(&mut self, now: Duration) {
        self.pending
            .retain(|h| now.saturating_sub(h.made) < PENDING_TTL);
        self.candidates
            .retain(|h| now.saturating_sub(h.made) < CANDIDATE_TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_quirk_parses_and_generates_or_is_weak() {
        // Every entry loads: one that failed to parse would empty the table.
        let raw: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(include_str!("../data/password-rules/password-rules.json"))
                .unwrap();
        assert_eq!(QUIRKS.len(), raw.len());
        assert!(QUIRKS.len() > 400, "{}", QUIRKS.len());
        let mut weak = 0;
        for (domain, text) in QUIRKS.iter() {
            let rules = Rules::parse(text);
            assert_ne!(rules, Rules::default(), "{domain}: {text}");
            let password = match password_rules::generate(&rules, password_rules::Field::default())
            {
                Err(Refused::Weak) => {
                    weak += 1;
                    continue;
                }
                result => result.unwrap_or_else(|_| panic!("{domain}: {text}")),
            };
            if let Some(max) = rules.max_length {
                assert!(password.len() <= max, "{domain}");
            }
            if let Some(min) = rules.min_length {
                assert!(password.len() >= min.min(256), "{domain}");
            }
            for set in &rules.required {
                assert!(password.bytes().any(|b| set.contains(b)), "{domain}");
            }
            if let Some(run) = rules.max_consecutive {
                let longest = password
                    .as_bytes()
                    .chunk_by(|a, b| a == b)
                    .map(<[u8]>::len)
                    .max();
                assert!(longest <= Some(run.max(1)), "{domain}");
            }
        }
        // Sites that cap passwords at a few digits, or at eight characters.
        assert!(weak < QUIRKS.len() / 10, "{weak} weak");
    }

    #[test]
    fn quirks_apply_to_the_site_and_its_subdomains() {
        // "minlength: 6; maxlength: 16;" for 163.com.
        assert_eq!(quirk("163.com"), Some("minlength: 6; maxlength: 16;"));
        assert_eq!(quirk("mail.163.com"), quirk("163.com"));
        assert_eq!(quirk("example.com"), None);
        let password = generate("https://mail.163.com", &FieldRules::default()).unwrap();
        assert_eq!(password.len(), 16);
    }

    #[test]
    fn a_quirk_wins_over_the_page_and_the_field_limits_both() {
        let field = FieldRules {
            rules: Some("minlength: 30"),
            ..FieldRules::default()
        };
        assert_eq!(generate("https://163.com", &field).unwrap().len(), 16);
        assert_eq!(generate("https://example.com", &field).unwrap().len(), 30);
        let digits = FieldRules {
            max_length: Some(24),
            allowed: Some("0123456789"),
            ..FieldRules::default()
        };
        let digits = generate("https://example.com", &digits).unwrap();
        assert!(digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()));
        assert!(generate("http://example.com", &FieldRules::default()).is_err());
    }

    #[test]
    fn confirm_rules_and_pattern_lookaheads_both_apply() {
        let required = vec!["0123456789".to_string()];
        let field = FieldRules {
            rules: Some("required: lower; allowed: lower, upper, digit; maxlength: 32"),
            confirm_rules: Some("required: upper; maxlength: 16"),
            min_length: Some(12),
            required: &required,
            ..FieldRules::default()
        };
        for _ in 0..200 {
            let password = generate("https://example.com", &field).unwrap();
            assert!((12..=16).contains(&password.len()), "{password}");
            assert!(password.bytes().any(|b| b.is_ascii_lowercase()), "{password}");
            assert!(password.bytes().any(|b| b.is_ascii_uppercase()), "{password}");
            assert!(password.bytes().any(|b| b.is_ascii_digit()), "{password}");
        }
        assert!(check("https://example.com", &field).is_ok());
    }

    #[test]
    fn pending_passwords_are_bound_to_their_origin_and_expire() {
        let mut pending = Pending::default();
        let t0 = Duration::ZERO;
        let id = pending
            .offer("https://example.com", Zeroizing::new("hunter22".into()), t0)
            .unwrap();
        let generated = id.clone();
        assert!(
            pending
                .resolve("https://example.com", &generated, t0)
                .is_err(),
            "a candidate isn't pending until it's in the page"
        );
        assert!(pending.keep("https://evil.example.com", &id, t0).is_err());
        pending.keep("https://example.com", &id, t0).unwrap();
        let got = pending
            .resolve("https://example.com", &generated, t0)
            .unwrap();
        assert_eq!(got.as_str(), "hunter22");
        assert!(
            pending
                .resolve("https://evil.example.com", &generated, t0)
                .is_err()
        );
        assert!(pending.resolve("https://example.com", "nope", t0).is_err());
        assert!(
            pending
                .resolve("https://example.com", &generated, t0 + PENDING_TTL)
                .is_err(),
            "expired"
        );

        let id = pending
            .offer("https://example.com", Zeroizing::new("again".into()), t0)
            .unwrap();
        pending.keep("https://example.com", &id, t0).unwrap();
        let generated = id;
        pending.saved(&generated);
        assert!(
            pending
                .resolve("https://example.com", &generated, t0)
                .is_err(),
            "saved"
        );
        for n in 0..MAX_PENDING + 3 {
            let id = pending
                .offer("https://example.com", Zeroizing::new(format!("{n}")), t0)
                .unwrap();
            pending.keep("https://example.com", &id, t0).unwrap();
        }
        assert_eq!(pending.pending.len(), MAX_PENDING);
    }

    #[test]
    fn candidates_never_push_out_pending_passwords() {
        let mut pending = Pending::default();
        let t0 = Duration::ZERO;
        let origin = "https://example.com";
        let kept: Vec<String> = (0..MAX_PENDING)
            .map(|n| {
                let id = pending
                    .offer(origin, Zeroizing::new(format!("kept {n}")), t0)
                    .unwrap();
                pending.keep(origin, &id, t0).unwrap();
                id
            })
            .collect();
        // A page turning down candidate after candidate, and menus closed
        // without a pick.
        let mut last = String::new();
        for n in 0..100 {
            last = pending
                .offer(origin, Zeroizing::new(format!("candidate {n}")), t0)
                .unwrap();
            if n % 2 == 0 {
                pending.drop_candidate(origin, &last);
            }
        }
        for id in &kept {
            let got = pending.resolve(origin, id, t0);
            assert!(got.is_ok(), "{id} was pushed out");
        }
        assert!(pending.candidates.len() <= MAX_CANDIDATES);
        // A dropped candidate can't be kept; nor one from another origin.
        let dropped = pending
            .offer(origin, Zeroizing::new("x".into()), t0)
            .unwrap();
        pending.drop_candidate(origin, &dropped);
        assert!(pending.keep(origin, &dropped, t0).is_err());
        assert!(pending.keep("https://other.example", &last, t0).is_err());
        // Candidates expire sooner than pending passwords.
        assert!(pending.keep(origin, &last, t0 + CANDIDATE_TTL).is_err());
    }

    #[test]
    fn trailing_dot_host_matches_quirk() {
        let Some((host, _)) = QUIRKS.iter().next() else {
            return;
        };
        assert_eq!(quirk(&format!("{host}.")), quirk(host));
    }
}
