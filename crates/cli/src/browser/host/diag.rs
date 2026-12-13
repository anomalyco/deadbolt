//! Unsolicited, id-less frames. No daemon calls, request slots or stdout.
//! The reader only admits bounded frames to a separate, lossy writer.
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use deadbolt_client::{log, telemetry};
use deadbolt_proto::browser::diag::{DiagEvent, Diagnostic, Notice};
use tokio::sync::mpsc;

use super::Bucket;

pub(super) struct Sink {
    bucket: Bucket,
    writer: Option<mpsc::Sender<Vec<u8>>>,
}

impl Sink {
    pub(super) fn new(path: PathBuf) -> Self {
        let writer = telemetry::on().then(|| {
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
            tokio::task::spawn_blocking(move || {
                while let Some(body) = rx.blocking_recv() {
                    if let Some(line) = record(&body)
                        && let Ok(mut file) = log::open_rotating_log(&path, log::MAX_BYTES)
                    {
                        drop(file.write_all(&line));
                    }
                }
            });
            tx
        });
        Self {
            bucket: Bucket::new((32, Duration::from_millis(250)), Instant::now()),
            writer,
        }
    }

    pub(super) fn submit(&mut self, body: &[u8]) {
        if let Some(writer) = &self.writer
            && body.len() <= 1024
            && self.bucket.take(Instant::now())
            && let Ok(slot) = writer.try_reserve()
        {
            slot.send(body.to_vec());
        }
    }
}

// A short username or a one-character code is just as private as a UUID.
// Only known routes survive. Never truncate an origin into a different one.
fn origin(raw: &str) -> Option<String> {
    if raw.len() > 512 || raw.chars().any(char::is_control) {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return None;
    }
    let site = url.origin().ascii_serialization();
    (site.len() <= 256).then_some(site)
}

fn path_hint(raw: &str) -> String {
    let path = raw.split(['?', '#']).next().unwrap_or_default();
    let mut hint = String::new();
    for part in path.split('/').filter(|s| !s.is_empty()).take(4) {
        hint.push('/');
        hint.push_str(match part {
            "login" | "signin" | "signup" | "reset" | "resetpassword.aspx" | "change-password" => {
                part
            }
            _ => ":id",
        });
    }
    hint
}

fn record(body: &[u8]) -> Option<Vec<u8>> {
    let Notice::Diag(mut data) = serde_json::from_slice(body).ok()?;
    data.origin = data.origin.as_deref().and_then(origin);
    data.path_hint = data
        .path_hint
        .as_deref()
        .map(path_hint)
        .filter(|s| !s.is_empty());
    data.roles.truncate(8);
    data.line = data.line.filter(|n| (1..=100_000).contains(n));
    trace(&data);
    let timestamp = crate::config::wall_clock().as_millis();
    let mut line =
        serde_json::to_vec(&serde_json::json!({"ts_ms": timestamp, "data": data})).ok()?;
    line.push(b'\n');
    Some(line)
}

fn trace(data: &Diagnostic) {
    use DiagEvent::*;
    let name = match data.event {
        FillRefused => "browser.ext.fill_refused",
        FillFailed => "browser.ext.fill_failed",
        FillOk => "browser.ext.fill_ok",
        SetPasswordRefused => "browser.ext.set_password_refused",
        SetPasswordOk => "browser.ext.set_password_ok",
        PickRefused => "browser.ext.pick_refused",
        GenerateFailed => "browser.ext.generate_failed",
        GenerateKeepFailed => "browser.ext.generate_keep_failed",
        GenerateKept => "browser.ext.generate_kept",
        SaveCaptured => "browser.ext.save_captured",
        SavePage => "browser.ext.save_page",
        SaveSettled => "browser.ext.save_settled",
        SaveJudged => "browser.ext.save_judged",
        SaveOffered => "browser.ext.save_offered",
        SaveDropped => "browser.ext.save_dropped",
        SaveOk => "browser.ext.save_ok",
        SaveFailed => "browser.ext.save_failed",
        MenuFailed => "browser.ext.menu_failed",
        HostDisconnected => "browser.ext.host_disconnected",
        ContentError => "browser.ext.content_error",
        BgError => "browser.ext.bg_error",
    };
    let event = data.event.label();
    let reason = data.reason.label();
    let mut span = telemetry::Span::root(name)
        .attr("surface", data.surface.label())
        .attr("reason", reason)
        .attr("fields", data.roles.len());
    if let Some(kind) = data.kind {
        span.set("kind", kind.label());
    }
    if let Some(line) = data.line {
        span.set("line", line);
    }
    if event.ends_with("_refused")
        || event.ends_with("_failed")
        || event.ends_with("_error")
        || matches!(data.event, SaveDropped | HostDisconnected)
    {
        span.fail(Some(reason));
    } else {
        span.ok();
    }
    span.end();
    tracing::info!(
        event,
        reason,
        surface = data.surface.label(),
        "browser extension"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn only_structural_data_reaches_the_log_and_trace() {
        let body = json!({"type":"diag","data":{
            "event":"fill_refused", "surface":"agent", "reason":"no_form",
            "origin":"https://user:private@example.test:8443/private?session=private#private",
            "path_hint":"/resetpassword.aspx/private/42/private@example.test/extra?private#private",
            "roles":vec!["new-password"; 12], "kind":"reset", "line":100001
        }});
        let (line, spans) = telemetry::capture(|| record(body.to_string().as_bytes()).unwrap());
        let text = String::from_utf8(line).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("private"));
        let row: Value = serde_json::from_str(&text).unwrap();
        assert!(row["ts_ms"].is_number());
        let data = &row["data"];
        assert_eq!(data["origin"], "https://example.test:8443");
        assert_eq!(data["path_hint"], "/resetpassword.aspx/:id/:id/:id");
        assert_eq!(data["roles"].as_array().unwrap().len(), 8);
        assert!(data.get("line").is_none());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0]["name"], "browser.ext.fill_refused");
        assert_eq!(spans[0]["status"]["code"], 2);
        assert!(
            spans[0]["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["key"] == "error.code" && a["value"]["stringValue"] == "no_form")
        );
        assert!(!spans[0].to_string().contains("example.test"));
        assert!(!spans[0].to_string().contains("private"));
    }

    #[test]
    fn rejects_free_text_and_marks_only_failures() {
        let mut body = json!({"type":"diag","data":{
            "event":"save_offered", "surface":"save", "reason":"ok"
        }});
        let (_, spans) = telemetry::capture(|| record(body.to_string().as_bytes()));
        assert_eq!(spans[0]["status"]["code"], 0);
        for key in ["reason", "event", "kind", "roles", "surface", "detail"] {
            let mut bad = body.clone();
            bad["data"][key] = json!("private\nline");
            assert!(record(bad.to_string().as_bytes()).is_none());
        }
        body["data"]["event"] = json!("save_dropped");
        body["data"]["reason"] = json!("postback");
        let (_, spans) = telemetry::capture(|| record(body.to_string().as_bytes()));
        assert_eq!(spans[0]["status"]["code"], 2);
        assert_eq!(origin("https://site.test\nprivate"), None);
        assert_eq!(origin("file:///private"), None);
        assert_eq!(origin(&format!("https://{}.test", "a".repeat(260))), None);
    }

    #[test]
    fn writer_never_waits_for_space_or_takes_oversized_frames() {
        let (writer, mut rx) = mpsc::channel(1);
        let mut sink = Sink {
            bucket: Bucket::new((2, Duration::from_secs(60)), Instant::now()),
            writer: Some(writer),
        };
        sink.submit(&[0; 1025]);
        sink.submit(b"one");
        sink.submit(b"full");
        assert_eq!(rx.try_recv().unwrap(), b"one");
        sink.submit(b"throttled");
        assert!(rx.try_recv().is_err());
    }
}
