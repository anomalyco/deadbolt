//! Password and passphrase generation for the mobile AutoFill extension.
//!
//! Reuses `deadbolt-core`'s CSPRNG generators (`site_password`, `password_rules`,
//! `password`, and `recovery`'s BIP-39 wordlist) directly inside `deadbolt-viewer`
//! without adding any KDF, network, or async dependencies.

use std::fmt;

use deadbolt_core::password;
use deadbolt_core::password_rules::{self, CharSet, Field, Refused, Rules, SITE_LENGTHS};
use deadbolt_core::recovery;
use deadbolt_core::site_password;
use deadbolt_core::v2::RecoverySecret;
use zeroize::Zeroizing;

use crate::error::{Result, ViewerError};

/// The longest `passwordrules` string accepted from an untrusted form/request.
const MAX_RULES_LEN: usize = 1024;
/// Default word count for passphrases: 6 words × 11 bits = 66 bits (>= 60 bits).
const PASSPHRASE_WORDS: usize = 6;
/// Maximum word count if a site's `minlength` asks for a longer password.
const MAX_PASSPHRASE_WORDS: usize = 12;

/// The category of a generated password candidate, matching iOS's
/// `ASGeneratedPassword.Kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum GeneratedPasswordKind {
    Strong,
    Alphanumeric,
    Passphrase,
}

/// One generated password option in priority order. `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct GeneratedPasswordCandidate {
    pub kind: GeneratedPasswordKind,
    pub value: String,
}

impl fmt::Debug for GeneratedPasswordCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedPasswordCandidate")
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Inputs from an iOS `ASGeneratePasswordsRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct PasswordGenerationRequest {
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub url: Option<String>,
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub password_field_rules: Option<String>,
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub confirm_password_field_rules: Option<String>,
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub password_rules_from_quirks: Option<String>,
}

/// Generates a random password of `length` (8..=256), optionally honoring
/// `url`'s bundled site rules. Matches `mobile_generate_password`.
pub fn generate_password(
    length: u32,
    symbols: bool,
    url: Option<&str>,
) -> Result<Zeroizing<String>> {
    let normalized = url.and_then(normalize_url);
    site_password::generate_for_url(normalized.as_deref(), length as usize, symbols)
        .map_err(|err| ViewerError::invalid(err.to_string()))
}

/// Generates ordered strong / alphanumeric / passphrase candidates honoring
/// `req`'s password rules (quirks and developer field rules).
pub fn generate_password_candidates(
    req: &PasswordGenerationRequest,
) -> Result<Vec<GeneratedPasswordCandidate>> {
    let (rules, from_quirk) = resolve_rules(req);
    let effective = match password_rules::strength(&rules, Field::default()) {
        Ok(_) => rules,
        // Developer-supplied rules can be contradictory (e.g. minlength > maxlength).
        // Fall back to default strong rules unless a curated quirk capped entropy as weak.
        Err(Refused::Impossible) if !from_quirk => Rules::default(),
        Err(Refused::Weak) => return Ok(Vec::new()),
        Err(Refused::Impossible) => return Ok(Vec::new()),
    };

    let mut out = Vec::with_capacity(3);

    // 1. Strong (alphanumeric + special characters).
    if let Ok(pw) = password_rules::generate(&effective, Field::default())
        && pw.bytes().any(|b| CharSet::SPECIAL.contains(b))
    {
        out.push(GeneratedPasswordCandidate {
            kind: GeneratedPasswordKind::Strong,
            value: pw.to_string(),
        });
    }

    // 2. Alphanumeric (letters + digits, no special characters).
    let alnum = CharSet::LOWER.union(CharSet::UPPER).union(CharSet::DIGIT);
    let alnum_field = Field {
        allowed: Some(alnum),
        ..Field::default()
    };
    if let Ok(pw) = password_rules::generate(&effective, alnum_field) {
        out.push(GeneratedPasswordCandidate {
            kind: GeneratedPasswordKind::Alphanumeric,
            value: pw.to_string(),
        });
    }

    // 3. Passphrase (multi-word BIP-39 English phrase honoring the site's rules).
    if let Some(phrase) = generate_passphrase(&effective)? {
        out.push(GeneratedPasswordCandidate {
            kind: GeneratedPasswordKind::Passphrase,
            value: phrase.to_string(),
        });
    }

    Ok(out)
}

fn normalize_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(deadbolt_core::listing::with_scheme(trimmed.to_owned()))
}

fn bounded_rule(raw: Option<&str>) -> Option<&str> {
    let text = raw?.trim();
    if text.is_empty() || text.len() > MAX_RULES_LEN {
        return None;
    }
    Some(text)
}

fn resolve_rules(req: &PasswordGenerationRequest) -> (Rules, bool) {
    if let Some(quirk) = bounded_rule(req.password_rules_from_quirks.as_deref()) {
        return (Rules::parse(quirk), true);
    }
    if let Some(url) = req.url.as_deref().and_then(normalize_url)
        && let Some(quirk) = site_password::quirk_for_url(&url)
    {
        return (Rules::parse(quirk), true);
    }
    let primary = bounded_rule(req.password_field_rules.as_deref()).map(Rules::parse);
    let confirm = bounded_rule(req.confirm_password_field_rules.as_deref()).map(Rules::parse);
    let merged = match (primary, confirm) {
        (Some(a), Some(b)) => merge_rules(&a, &b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => Rules::default(),
    };
    (merged, false)
}

fn merge_rules(a: &Rules, b: &Rules) -> Rules {
    let mut required = a.required.clone();
    for &set in &b.required {
        if !required.contains(&set) {
            required.push(set);
        }
    }
    let allowed = match (a.has_classes(), b.has_classes()) {
        (true, true) => {
            let alpha_a = a.required.iter().fold(a.allowed, |acc, &r| acc.union(r));
            let alpha_b = b.required.iter().fold(b.allowed, |acc, &r| acc.union(r));
            let both = alpha_a.intersect(alpha_b);
            for set in &mut required {
                *set = set.intersect(both);
            }
            both
        }
        (true, false) => a.allowed,
        (false, true) => b.allowed,
        (false, false) => CharSet::default(),
    };
    Rules {
        required,
        allowed,
        min_length: match (a.min_length, b.min_length) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        },
        max_length: match (a.max_length, b.max_length) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        },
        max_consecutive: match (a.max_consecutive, b.max_consecutive) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        },
    }
}

fn generate_passphrase(rules: &Rules) -> Result<Option<Zeroizing<String>>> {
    let alphabet = if rules.has_classes() {
        rules
            .required
            .iter()
            .fold(rules.allowed, |acc, &r| acc.union(r))
    } else {
        CharSet::LOWER
            .union(CharSet::UPPER)
            .union(CharSet::DIGIT)
            .union(CharSet::of(
                std::str::from_utf8(password::SYMBOLS).unwrap_or("-"),
            ))
    };

    // Passphrases rely on English words drawn from lowercase ASCII letters.
    if alphabet.intersect(CharSet::LOWER) != CharSet::LOWER {
        return Ok(None);
    }

    let min_len = rules
        .min_length
        .unwrap_or(*SITE_LENGTHS.start())
        .max(*SITE_LENGTHS.start());
    let max_len = rules
        .max_length
        .unwrap_or(*SITE_LENGTHS.end())
        .min(*SITE_LENGTHS.end());
    if min_len > max_len {
        return Ok(None);
    }

    let allow_upper = alphabet.intersect(CharSet::UPPER) == CharSet::UPPER;
    let separator = pick_separator(rules, alphabet);
    if separator.is_none() && !allow_upper {
        // Without a separator or TitleCase, concatenated words are hard to read.
        return Ok(None);
    }

    let capitalize = allow_upper
        && (separator.is_none()
            || rules
                .required
                .iter()
                .any(|set| !set.intersect(CharSet::UPPER).is_empty()));
    let max_run = rules.max_consecutive.unwrap_or(usize::MAX).max(1);

    for _ in 0..32 {
        let secret = RecoverySecret::generate().map_err(|err| ViewerError::Io {
            message: format!("random number generator: {err}"),
        })?;
        let phrase_24 = recovery::encode(&secret);
        // The first 23 BIP-39 words carry pure independent 11-bit CSPRNG entropy.
        let pool: Vec<&str> = phrase_24.split_whitespace().take(23).collect();
        let mut words: Vec<String> = Vec::with_capacity(PASSPHRASE_WORDS);
        let mut cursor = 0usize;

        while words.len() < PASSPHRASE_WORDS && cursor < pool.len() {
            let candidate = pool[cursor];
            cursor += 1;
            if longest_run(candidate.as_bytes()) <= max_run {
                words.push(format_word(candidate, capitalize));
            }
        }
        if words.len() < PASSPHRASE_WORDS {
            continue;
        }

        let mut candidate = join_words(&words, separator);
        while candidate.len() < min_len && words.len() < MAX_PASSPHRASE_WORDS && cursor < pool.len()
        {
            let next_word = pool[cursor];
            cursor += 1;
            if longest_run(next_word.as_bytes()) <= max_run {
                words.push(format_word(next_word, capitalize));
                candidate = join_words(&words, separator);
            }
        }

        // Satisfy any remaining required character classes (e.g. digit or custom symbol).
        let mut failed_required = false;
        for &req_set in &rules.required {
            if candidate.bytes().any(|b| req_set.contains(b)) {
                continue;
            }
            let usable = req_set.intersect(alphabet);
            let Some(ch) = random_char_from(usable)? else {
                failed_required = true;
                break;
            };
            candidate.push(ch);
        }
        if failed_required {
            continue;
        }

        let candidate = Zeroizing::new(candidate);
        if candidate.len() >= min_len
            && candidate.len() <= max_len
            && candidate.bytes().all(|b| alphabet.contains(b))
            && rules
                .required
                .iter()
                .all(|set| candidate.bytes().any(|b| set.contains(b)))
            && longest_run(candidate.as_bytes()) <= max_run
        {
            return Ok(Some(candidate));
        }
    }

    Ok(None)
}

fn pick_separator(rules: &Rules, alphabet: CharSet) -> Option<char> {
    // Prefer a separator that also satisfies a required special class when possible.
    let preferred = *b"-_. ";
    for &sep in &preferred {
        if alphabet.contains(sep)
            && rules
                .required
                .iter()
                .any(|set| set.contains(sep) && set.intersect(CharSet::LOWER).is_empty())
        {
            return Some(char::from(sep));
        }
    }
    for &sep in &preferred {
        if alphabet.contains(sep) {
            return Some(char::from(sep));
        }
    }
    None
}

fn format_word(word: &str, capitalize: bool) -> String {
    if !capitalize {
        return word.to_owned();
    }
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(word.len());
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

fn join_words(words: &[String], separator: Option<char>) -> String {
    match separator {
        Some(sep) => {
            let mut sep_buf = [0u8; 4];
            words.join(sep.encode_utf8(&mut sep_buf))
        }
        None => words.concat(),
    }
}

fn random_char_from(set: CharSet) -> Result<Option<char>> {
    let choices: Vec<u8> = (0u8..128).filter(|&b| set.contains(b)).collect();
    if choices.is_empty() {
        return Ok(None);
    }
    let idx = random_index(choices.len())?;
    Ok(Some(char::from(choices[idx])))
}

fn random_index(n: usize) -> Result<usize> {
    let limit = 256 - 256 % n;
    loop {
        let mut byte = [0u8; 1];
        getrandom::fill(&mut byte).map_err(|err| ViewerError::Io {
            message: format!("random number generator: {err}"),
        })?;
        if (byte[0] as usize) < limit {
            return Ok(byte[0] as usize % n);
        }
    }
}

fn longest_run(bytes: &[u8]) -> usize {
    let mut longest = 0;
    let mut run = 0;
    let mut last = None;
    for &b in bytes {
        run = if last == Some(b) { run + 1 } else { 1 };
        last = Some(b);
        longest = longest.max(run);
    }
    longest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_request_returns_strong_alphanumeric_and_passphrase() {
        let candidates =
            generate_password_candidates(&PasswordGenerationRequest::default()).unwrap();
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].kind, GeneratedPasswordKind::Strong);
        assert_eq!(candidates[1].kind, GeneratedPasswordKind::Alphanumeric);
        assert_eq!(candidates[2].kind, GeneratedPasswordKind::Passphrase);

        assert!(
            candidates[0]
                .value
                .bytes()
                .any(|b| CharSet::SPECIAL.contains(b))
        );
        assert!(
            candidates[1]
                .value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        );
        assert_eq!(candidates[2].value.split('-').count(), PASSPHRASE_WORDS);
    }

    #[test]
    fn required_symbol_omits_alphanumeric_and_honors_max_length() {
        let req = PasswordGenerationRequest {
            password_field_rules: Some(
                "minlength: 8; maxlength: 16; required: lower; required: upper; required: digit; required: [!@]; max-consecutive: 1;"
                    .into(),
            ),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].kind, GeneratedPasswordKind::Strong);
        let pw = &candidates[0].value;
        assert_eq!(pw.len(), 16);
        assert!(pw.bytes().any(|b| b == b'!' || b == b'@'));
        assert!(
            pw.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'!' || b == b'@')
        );
        assert_eq!(longest_run(pw.as_bytes()), 1);
    }

    #[test]
    fn alphanumeric_only_rules_omit_strong_and_keep_alphanumeric() {
        let req = PasswordGenerationRequest {
            password_field_rules: Some(
                "allowed: lower, upper, digit; minlength: 12; maxlength: 20;".into(),
            ),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].kind, GeneratedPasswordKind::Alphanumeric);
        let pw = &candidates[0].value;
        assert_eq!(pw.len(), 20);
        assert!(pw.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn passphrase_honors_required_upper_digit_and_special() {
        let req = PasswordGenerationRequest {
            password_field_rules: Some(
                "minlength: 12; maxlength: 64; required: lower; required: upper; required: digit; required: special;"
                    .into(),
            ),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        let phrase = candidates
            .iter()
            .find(|c| c.kind == GeneratedPasswordKind::Passphrase)
            .expect("passphrase should fit maxlength 64");
        assert!(phrase.value.len() >= 12 && phrase.value.len() <= 64);
        assert!(phrase.value.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(phrase.value.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(phrase.value.bytes().any(|b| b.is_ascii_digit()));
        assert!(phrase.value.bytes().any(|b| CharSet::SPECIAL.contains(b)));
    }

    #[test]
    fn confirm_field_rules_tighten_primary_rules() {
        let req = PasswordGenerationRequest {
            password_field_rules: Some("minlength: 8; maxlength: 32;".into()),
            confirm_password_field_rules: Some("maxlength: 14;".into()),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        assert!(!candidates.is_empty());
        for c in &candidates {
            assert!(c.value.len() <= 14);
        }
    }

    #[test]
    fn quirks_take_precedence_and_bundled_url_quirk_works() {
        // 163.com has bundled quirk `minlength: 6; maxlength: 16;`
        let req = PasswordGenerationRequest {
            url: Some("mail.163.com".into()),
            password_field_rules: Some("minlength: 30;".into()),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        assert!(!candidates.is_empty());
        for c in &candidates {
            assert!(c.value.len() <= 16);
        }
    }

    #[test]
    fn weak_rules_return_no_candidates() {
        let req = PasswordGenerationRequest {
            password_rules_from_quirks: Some("allowed: digit; maxlength: 6;".into()),
            ..Default::default()
        };
        let candidates = generate_password_candidates(&req).unwrap();
        assert!(candidates.is_empty());
    }

    #[test]
    fn viewer_generate_password_matches_core_generator() {
        let pw = generate_password(24, true, Some("github.com")).unwrap();
        assert_eq!(pw.len(), 24);
        let plain = generate_password(16, false, None).unwrap();
        assert_eq!(plain.len(), 16);
        assert!(plain.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(generate_password(4, true, None).is_err());
    }
}
