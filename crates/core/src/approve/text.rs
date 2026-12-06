use url::{Host, Url};

use super::{ApprovalError, MAX_SPECS};

/// Validated, canonical broker destination extracted from an HTTP(S) URL or
/// `RouteSpec` host/path summary (`api.openai.com/v1`, `127.0.0.1:8080/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalDestination {
    /// Lowercase bare host without port or IPv6 brackets (matches `site::url_host`).
    pub host: String,
    /// Authority for trusted UI display (`host` or `host:port`, IPv6 bracketed).
    pub authority: String,
    /// Canonical `authority[/path]` with scheme, trailing root slash, userinfo,
    /// query, and fragment stripped/rejected.
    pub canonical: String,
}

/// Parses one destination URL or `host[:port][/path]` summary strictly:
/// rejects userinfo (`@`), query/fragment (`?`, `#`), backslashes, whitespace,
/// control/format characters, non-HTTP(S) schemes, dot-traversal path segments,
/// and bare single-word prose strings.
pub fn parse_destination(raw: &str) -> Result<CanonicalDestination, ApprovalError> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(|c| {
            c.is_whitespace() || is_unsafe_display_char(c) || matches!(c, '@' | '?' | '#' | '\\')
        })
    {
        return Err(ApprovalError::Invalid);
    }
    let url_input = if let Some((scheme, rest)) = raw.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(ApprovalError::Invalid);
        }
        if rest.is_empty() || rest.starts_with('/') {
            return Err(ApprovalError::Invalid);
        }
        raw.to_string()
    } else {
        if raw.starts_with('/') || raw.starts_with(':') {
            return Err(ApprovalError::Invalid);
        }
        let authority_part = raw.split('/').next().unwrap_or(raw);
        let port_check = if let Some(after_bracket) = authority_part.strip_prefix('[') {
            let (_, rest) = after_bracket
                .split_once(']')
                .ok_or(ApprovalError::Invalid)?;
            rest.strip_prefix(':')
        } else {
            authority_part.split_once(':').map(|(_, port)| port)
        };
        if let Some(port) = port_check
            && (port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().map_or(true, |n| n == 0))
        {
            return Err(ApprovalError::Invalid);
        }
        format!("https://{raw}")
    };

    let raw_after_scheme = url_input
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&url_input);
    if let Some((_, raw_path)) = raw_after_scheme.split_once('/')
        && raw_path.split('/').any(is_unsafe_raw_path_segment)
    {
        return Err(ApprovalError::Invalid);
    }
    let parsed = Url::parse(&url_input).map_err(|_| ApprovalError::Invalid)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ApprovalError::Invalid);
    }

    let host_str = parsed
        .host_str()
        .ok_or(ApprovalError::Invalid)?
        .to_ascii_lowercase();
    match parsed.host().ok_or(ApprovalError::Invalid)? {
        Host::Domain(domain) => {
            let d = domain.to_ascii_lowercase();
            let bare = d.strip_suffix('.').unwrap_or(&d);
            if bare.is_empty()
                || bare.starts_with('.')
                || bare.contains("..")
                || (bare != "localhost" && !bare.contains('.'))
                || !bare
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            {
                return Err(ApprovalError::Invalid);
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => {}
    }

    if let Some(segments) = parsed.path_segments() {
        for seg in segments {
            if seg == "." || seg == ".." {
                return Err(ApprovalError::Invalid);
            }
        }
    }

    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host_str);
    let bare_host = unbracketed
        .strip_suffix('.')
        .unwrap_or(unbracketed)
        .to_string();
    let display_host = if host_str.starts_with('[') {
        host_str
    } else {
        bare_host.clone()
    };
    let authority = match parsed.port() {
        Some(port) => format!("{display_host}:{port}"),
        None => display_host,
    };
    let path = parsed.path().trim_end_matches('/');
    let canonical = if path.is_empty() {
        authority.clone()
    } else {
        format!("{authority}{path}")
    };

    Ok(CanonicalDestination {
        host: bare_host,
        authority,
        canonical,
    })
}

fn is_unsafe_raw_path_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return true;
            };
            let b = (hi << 4) | lo;
            if b < 0x20 || b == 0x7f || b == b'/' || b == b'\\' {
                return true;
            }
            decoded.push(b);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    decoded == b"." || decoded == b".."
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses one or more comma-separated broker destinations (`"a.com/v1, b.com/v2"`).
pub fn parse_destinations(raw: &str) -> Result<Vec<CanonicalDestination>, ApprovalError> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(ApprovalError::Invalid);
    }
    let mut out = Vec::new();
    for part in raw.split(", ") {
        if out.len() >= MAX_SPECS {
            return Err(ApprovalError::TooLarge);
        }
        out.push(parse_destination(part)?);
    }
    if out.is_empty() {
        return Err(ApprovalError::Invalid);
    }
    Ok(out)
}

/// Canonical trusted host label for UI subtitles (`api.openai.com`,
/// `127.0.0.1:8080`, or `api.openai.com (+1)` for multi-route asks).
pub fn display_destination_host(raw: &str) -> Option<String> {
    let dests = parse_destinations(raw).ok()?;
    let first = &dests[0].authority;
    Some(if dests.len() == 1 {
        first.clone()
    } else {
        format!("{first} (+{})", dests.len() - 1)
    })
}

/// Untrusted copy is display-only, never part of a trusted approval headline.
/// Strips every Unicode `Cc` control, `Cf` format, and `Zl`/`Zp` line/paragraph
/// separator code point and truncates safely on a scalar boundary.
pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|&c| !is_unsafe_display_char(c))
        .take(max_chars)
        .collect()
}

/// True for any Unicode `Cc` control, `Cf` format (including soft hyphen, Arabic
/// & Syriac format marks, Mongolian vowel separator, zero-width / bidi overrides &
/// isolates, BOM, interlinear annotations, Brahmi/Kaithi/Egyptian/Shorthand/Musical
/// format controls, and Plane-14 tag characters), or `Zl`/`Zp` separator.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}
