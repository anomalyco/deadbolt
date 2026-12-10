//! `otpauth://` URI parsing and pronounceable passphrase generation.

use std::fmt;

use deadbolt_core::totp::Totp;

use crate::types::MobileError;

const MAX_URI_BYTES: usize = 4096;
const CONSONANTS: &[u8] = b"bdfghjklmnprstvwz";
const VOWELS: &[u8] = b"aeiou";

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileParsedOtp {
    pub uri: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub digits: u32,
    pub period: u64,
}

// The URI carries the TOTP secret in its query, so it is never printed.
impl fmt::Debug for MobileParsedOtp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileParsedOtp")
            .field("uri", &"<redacted>")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

/// Validates and canonicalizes an `otpauth://totp/...` URI.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_parse_otp_uri(uri: String) -> Result<MobileParsedOtp, MobileError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(invalid("an otpauth:// URI is required"));
    }
    if trimmed.len() > MAX_URI_BYTES {
        return Err(invalid("the otpauth:// URI is longer than 4096 bytes"));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| invalid("not an otpauth://totp URI"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme == "otpauth-migration" {
        return Err(invalid(
            "Google Authenticator export links aren't supported yet",
        ));
    }
    if scheme != "otpauth" && scheme != "apple-otpauth" {
        return Err(invalid("not an otpauth://totp URI"));
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let (head, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (kind, raw_label) = head.split_once('/').unwrap_or((head, ""));
    let canonical = format!("otpauth://{}/{raw_label}", kind.to_ascii_lowercase());
    let canonical = if query.is_empty() {
        canonical
    } else {
        format!("{canonical}?{query}")
    };
    let totp = Totp::parse(&canonical).map_err(|e| invalid(&e.to_string()))?;
    let (mut query_issuer, mut digits) = (None, 6);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        match key.to_ascii_lowercase().as_str() {
            "issuer" if query_issuer.is_none() => query_issuer = Some(percent_decode(raw, true)),
            "digits" => digits = percent_decode(raw, true).trim().parse().unwrap_or(digits),
            _ => {}
        }
    }
    let label = percent_decode(raw_label, false);
    let (label_issuer, label_account) = label
        .split_once(':')
        .map_or((None, Some(label.as_str())), |(p, s)| (Some(p), Some(s)));
    Ok(MobileParsedOtp {
        uri: canonical,
        issuer: clean(query_issuer.as_deref()).or_else(|| clean(label_issuer)),
        account: clean(label_account),
        digits,
        period: totp.period(),
    })
}

/// Generates 2..=12 pronounceable CVCVC words with one random digit.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_generate_passphrase(words: u32) -> Result<String, MobileError> {
    if !(2..=12).contains(&words) {
        return Err(invalid("use 2 to 12 words"));
    }
    let mut list = Vec::with_capacity(words as usize);
    for _ in 0..words {
        let mut word = String::with_capacity(6);
        for set in [CONSONANTS, VOWELS, CONSONANTS, VOWELS, CONSONANTS] {
            word.push(char::from(set[below(set.len() as u32)? as usize]));
        }
        list.push(word);
    }
    let (digit, index) = (below(10)?, below(words)?);
    if let Some(word) = list.get_mut(index as usize) {
        word.push(char::from(b'0' + digit as u8));
    }
    Ok(list.join("-"))
}

fn below(bound: u32) -> Result<u32, MobileError> {
    let span = u32::MAX - (u32::MAX % bound);
    loop {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).map_err(|e| MobileError::Io {
            message: format!("drawing a random number: {e}"),
        })?;
        let value = u32::from_le_bytes(bytes);
        if value < span {
            return Ok(value % bound);
        }
    }
}

fn invalid(message: &str) -> MobileError {
    MobileError::InvalidInput {
        message: message.into(),
    }
}

fn clean(value: Option<&str>) -> Option<String> {
    let stripped: String = value?
        .chars()
        .filter(|c| !c.is_control() && !is_format(*c))
        .collect();
    let capped = stripped.trim().chars().take(80).collect::<String>();
    let capped = capped.trim();
    (!capped.is_empty()).then(|| capped.to_string())
}

/// Zero-width and bidi control characters, the same ranges import names drop.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn percent_decode(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(hi), Some(lo)) = (hex(hi), hex(lo))
        {
            out.push(hi << 4 | lo);
            i += 3;
            continue;
        }
        let plus = plus_as_space && bytes[i] == b'+';
        out.push(if plus { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    fn uri(label: &str) -> String {
        format!("otpauth://totp/{label}?secret={SECRET}")
    }

    fn error(uri: &str) -> String {
        match mobile_parse_otp_uri(uri.into()) {
            Err(MobileError::InvalidInput { message }) => message,
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn parses_supported_uris() {
        let plain = mobile_parse_otp_uri(format!("  {}  ", uri("x"))).unwrap();
        assert_eq!(plain.uri, uri("x"));
        assert_eq!((plain.issuer, plain.account.as_deref()), (None, Some("x")));
        assert_eq!((plain.digits, plain.period), (6, 30));
        let apple = mobile_parse_otp_uri(format!(
            "Apple-OTPAUTH://TOTP/Example:sam?secret={SECRET}&digits=8&period=60"
        ))
        .unwrap();
        assert!(apple.uri.starts_with("otpauth://totp/"));
        assert_eq!(apple.issuer.as_deref(), Some("Example"));
        assert_eq!(apple.account.as_deref(), Some("sam"));
        assert_eq!((apple.digits, apple.period), (8, 60));
        let label = "Old%20Name:sam%40example.com";
        let encoded = mobile_parse_otp_uri(format!("{}&issuer=GitHub+Inc", uri(label))).unwrap();
        assert_eq!(encoded.issuer.as_deref(), Some("GitHub Inc"));
        assert_eq!(encoded.account.as_deref(), Some("sam@example.com"));
        let fallback = mobile_parse_otp_uri(uri("My%0AIssuer:%20%20Account%20")).unwrap();
        assert_eq!(fallback.issuer.as_deref(), Some("MyIssuer"));
        assert_eq!(fallback.account.as_deref(), Some("Account"));
        let capped = mobile_parse_otp_uri(uri(&"a".repeat(200))).unwrap();
        assert_eq!(capped.account.as_deref().map(str::len), Some(80));
    }
    #[test]
    fn debug_output_never_shows_the_uri() {
        let parsed = mobile_parse_otp_uri(uri("Example:sam")).unwrap();
        let debug = format!("{parsed:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(!debug.contains("otpauth://"), "{debug}");
        assert_eq!(parsed.account.as_deref(), Some("sam"));
    }
    #[test]
    fn names_drop_zero_width_and_bidi_controls() {
        let label = "Ev%E2%80%8Bil%E2%80%AE:sa%E2%81%A6m%EF%BB%BF";
        let parsed = mobile_parse_otp_uri(uri(label)).unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("Evil"));
        assert_eq!(parsed.account.as_deref(), Some("sam"));
    }
    #[test]
    fn rejects_unsupported_and_malformed_uris() {
        assert_eq!(
            error("otpauth-migration://offline?data=abc"),
            "Google Authenticator export links aren't supported yet"
        );
        let huge = format!("{}&x={}", uri("x"), "a".repeat(4200));
        let cases = [
            (uri("x").replace("totp/", "hotp/"), "HOTP"),
            (String::new(), "required"),
            ("https://example.com".into(), "not an otpauth"),
            (uri("x").replace(SECRET, "A"), "base32"),
            (huge, "4096"),
            (format!("{}&digits=10", uri("x")), "digits"),
            (format!("{}&period=0", uri("x")), "period"),
            (format!("{}&algorithm=MD5", uri("x")), "algorithm"),
        ];
        for (bad, hint) in cases {
            assert!(error(&bad).contains(hint), "{bad}");
        }
    }
    #[test]
    fn passphrases_are_well_formed_varied_and_bounded() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let phrase = mobile_generate_passphrase(5).unwrap();
            seen.insert(phrase.clone());
            let words: Vec<&str> = phrase.split('-').collect();
            assert_eq!(words.len(), 5);
            assert_eq!(words.iter().filter(|w| w.len() == 6).count(), 1);
            for word in words {
                assert!(matches!(word.len(), 5 | 6), "{phrase}");
                let (body, digit) = word.split_at(5);
                let shape = body
                    .as_bytes()
                    .iter()
                    .enumerate()
                    .all(|(i, &b)| (if i % 2 == 0 { CONSONANTS } else { VOWELS }).contains(&b));
                assert!(shape && (digit.is_empty() || digit.as_bytes()[0].is_ascii_digit()));
            }
        }
        assert_eq!(seen.len(), 16);
        for words in [0, 1, 2, 12, 13, u32::MAX] {
            let result = mobile_generate_passphrase(words);
            if (2..=12).contains(&words) {
                assert_eq!(result.unwrap().split('-').count(), words as usize);
            } else {
                assert!(matches!(result, Err(MobileError::InvalidInput { .. })));
            }
        }
    }
}
