//! The reqwest transport both HTTP backends share: ring TLS, no redirects,
//! bounded timeouts, bounded bodies, and status handling.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response};

use crate::error::RemoteError;
use crate::store::ByteRange;

/// The most body bytes read from a reply the verb ignores (`PUT`,
/// `DELETE`, `MKCOL`, error statuses).
pub(crate) const SMALL_BODY: u64 = 64 * 1024;
/// The most body bytes read from one `LIST` page or `PROPFIND` reply.
pub(crate) const LIST_BODY: u64 = 16 * 1024 * 1024;
/// The most body bytes one whole-object `GET` reads.
pub(crate) const OBJECT_BODY: u64 = 256 * 1024 * 1024;
/// The longest one request may take, body included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// A status and body.
pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The client every backend uses. Redirects are never followed: the next
/// host would receive the `Authorization` header.
pub(crate) fn client(https_only: bool) -> Result<Client, RemoteError> {
    // reqwest takes the process's rustls provider; Deadbolt's is ring.
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    Client::builder()
        .user_agent("deadbolt")
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| RemoteError::Config(format!("HTTP client: {e}")))
}

/// Maximum characters retained in a formatted transport cause chain.
const MAX_TRANSPORT_DETAIL_CHARS: usize = 256;
/// Maximum `Error::source()` depth walked when formatting a transport failure.
const MAX_ERROR_CHAIN_DEPTH: usize = 8;

fn transport(verb: &'static str, name: &str) -> impl Fn(reqwest::Error) -> RemoteError {
    move |e| {
        let stripped = e.without_url();
        RemoteError::Transport {
            verb,
            name: name.to_owned(),
            detail: transport_detail(&stripped),
        }
    }
}

/// Walks `err` and its [`std::error::Error::source`] chain, joining distinct
/// sanitized causes with `": "` while stripping URLs, query parameters, and
/// authorization headers and capping total length.
fn transport_detail(err: &dyn std::error::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&dyn std::error::Error> = Some(err);
    for _ in 0..MAX_ERROR_CHAIN_DEPTH {
        let Some(cause) = cur else {
            break;
        };
        let cleaned = sanitize_error_segment(&cause.to_string());
        if !cleaned.is_empty()
            && !parts
                .iter()
                .any(|prev| prev == &cleaned || prev.ends_with(&cleaned))
        {
            parts.push(cleaned);
        }
        cur = cause.source();
    }
    let joined = if parts.is_empty() {
        "network error".to_owned()
    } else {
        parts.join(": ")
    };
    if joined.chars().count() <= MAX_TRANSPORT_DETAIL_CHARS {
        joined
    } else {
        let mut out: String = joined
            .chars()
            .take(MAX_TRANSPORT_DETAIL_CHARS.saturating_sub(1))
            .collect();
        out.push('…');
        out
    }
}

/// Strips control characters, `http(s)://…` URLs, query strings (`?a=b`), and
/// credential/header tokens from one error segment.
fn sanitize_error_segment(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut kept = Vec::new();
    let mut skip_next_secret = false;
    for tok in single_line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>'));
        let lower = clean.to_ascii_lowercase();
        if matches!(
            lower.trim_end_matches(':'),
            "authorization" | "proxy-authorization" | "bearer" | "basic"
        ) {
            if lower.ends_with(':') || matches!(lower.as_str(), "bearer" | "basic") {
                skip_next_secret = true;
            }
            continue;
        }
        if skip_next_secret {
            skip_next_secret = false;
            continue;
        }
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || (clean.contains("://") && clean.contains('/'))
            || (clean.contains('?') && clean.contains('='))
            || lower.contains("x-amz-signature")
            || lower.contains("x-amz-credential")
            || lower.contains("x-amz-security-token")
        {
            continue;
        }
        kept.push(tok);
    }
    kept.join(" ")
}

fn too_big(verb: &'static str, name: &str, cap: u64) -> RemoteError {
    RemoteError::Protocol(format!("{verb} {name}: reply body over {cap} bytes"))
}

/// Sends a request and returns the response before its body. A 3xx is
/// refused here, so no verb can be talked into following one. A 301's body
/// is read for what the store says instead (S3 names the bucket's region or
/// endpoint), so the error can tell a person how to fix the configuration.
pub(crate) async fn start(
    request: RequestBuilder,
    verb: &'static str,
    name: &str,
) -> Result<Response, RemoteError> {
    let response = request.send().await.map_err(transport(verb, name))?;
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        let detail = if status == 301 {
            redirect_hint(response).await
        } else {
            String::new()
        };
        return Err(RemoteError::Redirect {
            verb,
            name: name.to_owned(),
            status,
            detail,
        });
    }
    Ok(response)
}

/// The most bytes of a 301's body read for the store's own explanation.
const REDIRECT_BODY: u64 = 4 * 1024;

/// A 301's body as an ` (…)` note naming the region or endpoint the bucket
/// must be addressed at, or nothing: reading stops early and every failure
/// simply means no note.
async fn redirect_hint(mut response: Response) -> String {
    let mut seen = Vec::new();
    while (seen.len() as u64) < REDIRECT_BODY {
        let Ok(Some(chunk)) = response.chunk().await else {
            break;
        };
        let take = (REDIRECT_BODY as usize - seen.len()).min(chunk.len());
        seen.extend_from_slice(&chunk[..take]);
    }
    let text = String::from_utf8_lossy(&seen);
    let mut parts = Vec::new();
    for tag in ["Region", "Endpoint"] {
        if let Some(value) = xml_tag(&text, tag) {
            parts.push(format!("{tag}: {value}"));
        }
    }
    match parts.is_empty() {
        true => String::new(),
        false => format!(" ({})", parts.join(", ")),
    }
}

/// The text of the first `<Tag>…</Tag>` in `xml`: trimmed, free of control
/// characters, and at most 128 characters.
fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml.get(start..)?.find(&close)? + start;
    let value: String = xml[start..end]
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    (!value.is_empty()).then_some(value)
}

/// Reads a body of at most `cap` bytes, refusing a longer one before
/// buffering it.
pub(crate) async fn body(
    mut response: Response,
    verb: &'static str,
    name: &str,
    cap: u64,
) -> Result<Vec<u8>, RemoteError> {
    if response.content_length().is_some_and(|len| len > cap) {
        return Err(too_big(verb, name, cap));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport(verb, name))? {
        if (out.len() + chunk.len()) as u64 > cap {
            return Err(too_big(verb, name, cap));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Sends a request and reads a reply of at most `cap` bytes.
pub(crate) async fn send(
    request: RequestBuilder,
    verb: &'static str,
    name: &str,
    cap: u64,
) -> Result<Reply, RemoteError> {
    let response = start(request, verb, name).await?;
    let status = response.status().as_u16();
    let body = body(response, verb, name, cap).await?;
    Ok(Reply { status, body })
}

/// Sends a request whose reply body is ignored: only the status matters.
pub(crate) async fn status(
    request: RequestBuilder,
    verb: &'static str,
    name: &str,
) -> Result<u16, RemoteError> {
    Ok(send(request, verb, name, SMALL_BODY).await?.status)
}

/// A `GET` (with `Range` already set when `range` is given), read with
/// bounds: a whole object up to [`OBJECT_BODY`]; a `206` only if its
/// `Content-Range` is the range asked for, and no longer than it; a `200`
/// to a ranged request streamed, keeping only the range and hanging up
/// once it is read.
pub(crate) async fn get(
    request: RequestBuilder,
    name: &str,
    range: Option<ByteRange>,
) -> Result<Option<Vec<u8>>, RemoteError> {
    const VERB: &str = "GET";
    let response = start(request, VERB, name).await?;
    match (response.status().as_u16(), range) {
        (200, None) => Ok(Some(body(response, VERB, name, OBJECT_BODY).await?)),
        (200, Some(range)) => Ok(Some(slice_of_whole(response, name, range).await?)),
        (206, Some(range)) => {
            let cap = range_len(range);
            let header = response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let (first, last) =
                header
                    .as_deref()
                    .and_then(parse_content_range)
                    .ok_or_else(|| {
                        RemoteError::Protocol(format!(
                            "GET {name}: 206 without a valid Content-Range"
                        ))
                    })?;
            if first != range.start || range.end.is_some_and(|end| last > end) {
                return Err(RemoteError::Protocol(format!(
                    "GET {name}: 206 Content-Range {first}-{last} is not the range asked for"
                )));
            }
            let want = last - first + 1;
            if want > cap {
                return Err(too_big(VERB, name, cap));
            }
            let bytes = body(response, VERB, name, want).await?;
            if bytes.len() as u64 != want {
                return Err(RemoteError::Protocol(format!(
                    "GET {name}: 206 body shorter than its Content-Range"
                )));
            }
            Ok(Some(bytes))
        }
        (206, None) => Err(RemoteError::Protocol(format!(
            "GET {name}: 206 to a request without Range"
        ))),
        (404, _) => Ok(None),
        (416, _) => Ok(Some(Vec::new())),
        (status, _) => Err(unexpected(VERB, name, status)),
    }
}

/// The most bytes a range can select.
fn range_len(range: ByteRange) -> u64 {
    match range.end {
        Some(end) if end < range.start => 0,
        Some(end) => (end - range.start).saturating_add(1).min(OBJECT_BODY),
        None => OBJECT_BODY,
    }
}

/// `bytes first-last/total` (or `/*`) to `(first, last)`.
fn parse_content_range(header: &str) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes ")?;
    let (span, _total) = spec.split_once('/')?;
    let (first, last) = span.split_once('-')?;
    let (first, last) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
    (first <= last).then_some((first, last))
}

/// A store that ignored `Range` sent the whole object: stream it, skip to
/// `range.start`, keep at most the range, and stop reading at its end.
async fn slice_of_whole(
    mut response: Response,
    name: &str,
    range: ByteRange,
) -> Result<Vec<u8>, RemoteError> {
    let want = range_len(range);
    let mut out = Vec::new();
    let mut offset: u64 = 0;
    while (out.len() as u64) < want {
        let Some(chunk) = response.chunk().await.map_err(transport("GET", name))? else {
            break;
        };
        let chunk_start = offset;
        offset += chunk.len() as u64;
        if offset <= range.start {
            continue;
        }
        let skip = usize::try_from(range.start.saturating_sub(chunk_start)).unwrap_or(usize::MAX);
        let room = usize::try_from(want - out.len() as u64).unwrap_or(usize::MAX);
        let rest = chunk.get(skip..).unwrap_or_default();
        out.extend_from_slice(&rest[..rest.len().min(room)]);
    }
    // Dropping the response here closes the connection mid-body.
    Ok(out)
}

/// An unexpected status.
pub(crate) fn unexpected(verb: &'static str, name: &str, status: u16) -> RemoteError {
    RemoteError::Status {
        verb,
        name: name.to_owned(),
        status,
    }
}

/// The wall clock in Unix seconds, for signing dates.
#[expect(
    clippy::disallowed_methods,
    reason = "the HTTP backends' default clock; tests inject their own"
)]
pub(crate) fn system_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("{msg}")]
    struct ChainErr {
        msg: String,
        #[source]
        next: Option<Box<ChainErr>>,
    }

    #[test]
    fn transport_detail_walks_source_chain_deduplicates_and_strips_urls_and_secrets() {
        let leaf = ChainErr {
            msg: "No route to host (os error 65)".into(),
            next: None,
        };
        let dup_leaf = ChainErr {
            msg: "tcp connect error: No route to host (os error 65)".into(),
            next: Some(Box::new(leaf)),
        };
        let mid = ChainErr {
            msg: "client error (Connect) https://bucket.example.com/v/a/123.o?X-Amz-Signature=secret123".into(),
            next: Some(Box::new(dup_leaf)),
        };
        let top = ChainErr {
            msg: "error sending request Authorization: Bearer super-secret-token".into(),
            next: Some(Box::new(mid)),
        };

        let detail = transport_detail(&top);
        assert_eq!(
            detail,
            "error sending request: client error (Connect): tcp connect error: No route to host (os error 65)"
        );
        assert!(!detail.contains("example.com"));
        assert!(!detail.contains("secret123"));
        assert!(!detail.contains("super-secret-token"));
    }

    #[test]
    fn transport_detail_caps_excessive_length() {
        let huge = ChainErr {
            msg: "x".repeat(600),
            next: None,
        };
        let detail = transport_detail(&huge);
        assert_eq!(detail.chars().count(), MAX_TRANSPORT_DETAIL_CHARS);
        assert!(detail.ends_with('…'));
    }

    #[tokio::test]
    async fn reqwest_connect_failure_surfaces_underlying_os_cause_without_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let url =
            format!("http://{addr}/secret-vault/a/0123456789abcdef0123456789abcdef.o?tok=abc");
        let cli = client(false).unwrap();
        let err = start(cli.get(&url), "GET", "obj.o").await.unwrap_err();
        let RemoteError::Transport { detail, .. } = err else {
            panic!("expected Transport error, got {err:?}");
        };
        assert!(
            detail.contains(':'),
            "expected chained OS/connect cause beyond top-level reqwest message, got {detail:?}"
        );
        assert!(!detail.contains(&addr.port().to_string()));
        assert!(!detail.contains("secret-vault"));
        assert!(!detail.contains("tok=abc"));
    }
}
