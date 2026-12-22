//! Native messaging host framing, rate limiting, and validation. The
//! messages themselves are [`deadbolt_proto::browser`]'s.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

use crate::client;
use crate::protocol::{
    CARD_FORM_FIELDS, ErrorCode, FormKind, IDENTITY_FORM_FIELDS, InvalidLoginRef, LoginRef,
    PagePassword, Secret, SiteField,
};
use crate::site::Site;

pub(in super::super) use deadbolt_proto::browser::{
    Body, Envelope, ErrorCode as Code, FieldRules, MAX_REPLY, MAX_REQUEST, Request,
};

/// The longest item name the vault takes.
pub(super) const MAX_TITLE: usize = 128;
pub(super) const MAX_USERNAME: usize = 500;
pub(super) const MAX_PASSWORD: usize = 4096;
pub(super) const MAX_URL: usize = 2048;
/// The longest `passwordrules` or `pattern` character set a page sends.
pub(super) const MAX_RULES: usize = 1024;

/// A token bucket: `capacity` at once, refilled one per `every`.
pub(crate) struct Bucket {
    capacity: u32,
    every: Duration,
    tokens: u32,
    since: Instant,
}

impl Bucket {
    pub(crate) fn new((capacity, every): (u32, Duration), now: Instant) -> Self {
        Self {
            capacity,
            every,
            tokens: capacity,
            since: now,
        }
    }

    pub(crate) fn take(&mut self, now: Instant) -> bool {
        let earned = now.saturating_duration_since(self.since).as_nanos() / self.every.as_nanos();
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(self.capacity);
            self.since = if self.tokens == self.capacity {
                now
            } else {
                self.since + self.every * earned
            };
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// The requests and passkey ceremonies a connection has under way, counted
/// so the host never exits from under one, and whether the host is leaving
/// (see `watch`): once it is, nothing more is read from the browser.
#[derive(Clone)]
pub(crate) struct InFlight(Arc<watch::Sender<Work>>);

#[derive(Clone, Copy, Default)]
struct Work {
    under_way: usize,
    leaving: bool,
}

impl Default for InFlight {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Work::default())))
    }
}

impl InFlight {
    /// One more under way, until the guard drops (an aborted task's too). A
    /// request is under way from when it is read to when its answer has been
    /// handed to the writer.
    pub(crate) fn enter(&self) -> Entered {
        self.0.send_modify(|work| work.under_way += 1);
        Entered(self.0.clone())
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn idle(&self) -> bool {
        self.0.borrow().under_way == 0
    }

    /// Whether the host is leaving: it reads no more requests.
    pub(crate) fn leaving(&self) -> bool {
        self.0.borrow().leaving
    }

    /// Says the host is leaving, at a moment nothing is under way: both in
    /// one step, so a request read just then is either counted first (and
    /// waited for) or never read.
    pub(crate) async fn leave_when_idle(&self) {
        let mut work = self.0.subscribe();
        loop {
            let left = self.0.send_if_modified(|work| {
                work.leaving |= work.under_way == 0;
                work.leaving
            });
            // The sender is ours: it can't have gone.
            if left || work.changed().await.is_err() {
                return;
            }
        }
    }

    /// Resolves once the host is leaving.
    pub(crate) async fn left(&self) {
        drop(self.0.subscribe().wait_for(|work| work.leaving).await);
    }

    /// Resolves once nothing is under way.
    pub(crate) async fn drained(&self) {
        drop(
            self.0
                .subscribe()
                .wait_for(|work| work.under_way == 0)
                .await,
        );
    }
}

pub(crate) struct Entered(Arc<watch::Sender<Work>>);

impl Drop for Entered {
    fn drop(&mut self) {
        self.0.send_modify(|work| work.under_way -= 1);
    }
}

#[derive(Deserialize)]
pub(super) struct Head {
    #[serde(default, rename = "type")]
    pub(super) kind: String,
    #[serde(default)]
    pub(super) id: Value,
}

/// A new-password field's rules, checked.
pub(super) fn field_rules(field: FieldRules) -> Result<SiteField, Refusal> {
    if field.rules.as_ref().is_some_and(|r| r.len() > MAX_RULES)
        || field
            .confirm_rules
            .as_ref()
            .is_some_and(|r| r.len() > MAX_RULES)
        || field.allowed.as_ref().is_some_and(|a| a.len() > MAX_RULES)
        || field.required.len() > 12
        || field.required.iter().any(|set| set.len() > MAX_RULES)
    {
        return Err(Refusal::bad(format!(
            "rules and allowed are at most {MAX_RULES} bytes"
        )));
    }
    Ok(field.into())
}

/// A browser profile's install secret, as hello carries it: 64 lowercase
/// hex digits.
pub(super) fn profile_secret(profile: &Secret) -> Result<Secret, Refusal> {
    let text = profile.expose();
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::bad("profile is 64 lowercase hex digits"));
    }
    Ok(profile.clone())
}

/// A generated password's id, as `generate` gave it.
pub(super) fn generated_id(id: &str) -> Result<String, Refusal> {
    if id.is_empty() || id.len() > 64 {
        return Err(Refusal::bad("generated is 1 to 64 bytes"));
    }
    Ok(id.to_string())
}

/// The kinds a `forms` request asks for: one or both, once each.
pub(super) fn form_kinds(mut kinds: Vec<FormKind>) -> Result<Vec<FormKind>, Refusal> {
    kinds.sort_unstable();
    kinds.dedup();
    if kinds.is_empty() {
        return Err(Refusal::bad("kinds names identity and/or card"));
    }
    Ok(kinds)
}

/// The fields a `fill-form` request asks for: known form fields, once each.
pub(super) fn form_fields(mut fields: Vec<String>) -> Result<Vec<String>, Refusal> {
    fields.sort_unstable();
    fields.dedup();
    let known = |f: &String| {
        IDENTITY_FORM_FIELDS.contains(&f.as_str()) || CARD_FORM_FIELDS.contains(&f.as_str())
    };
    if fields.is_empty() || !fields.iter().all(known) {
        return Err(Refusal::bad(
            "fields names an identity's or a card's form fields",
        ));
    }
    Ok(fields)
}

/// A page's password for `check` and `save`: the one typed, or a generated
/// one's id, never both, with a username of at most [`MAX_USERNAME`].
pub(super) fn check_login(
    username: &str,
    password: Option<Secret>,
    generated: Option<String>,
) -> Result<PagePassword, Refusal> {
    if username.chars().count() > MAX_USERNAME {
        return Err(Refusal::bad(format!(
            "a username is at most {MAX_USERNAME} characters"
        )));
    }
    match (password, generated) {
        (Some(password), None) => {
            let len = password.expose().chars().count();
            if len == 0 || len > MAX_PASSWORD {
                return Err(Refusal::bad(format!(
                    "a password is 1 to {MAX_PASSWORD} characters"
                )));
            }
            Ok(PagePassword::Typed(password))
        }
        (None, Some(id)) if !id.is_empty() && id.len() <= 64 => Ok(PagePassword::Generated(id)),
        _ => Err(Refusal::bad("a password or a generated one's id, not both")),
    }
}

pub(in super::super) struct Refusal {
    pub(super) code: Code,
    pub(super) message: String,
}

impl Refusal {
    pub(in super::super) fn is_not_found(&self) -> bool {
        matches!(self.code, Code::NotFound)
    }

    pub(in super::super) fn body(self) -> Body {
        Body::Error {
            code: self.code,
            message: self.message,
        }
    }

    pub(in super::super) fn bad(message: impl Into<String>) -> Self {
        Self {
            code: Code::BadRequest,
            message: message.into(),
        }
    }

    pub(in super::super) fn slow_down() -> Self {
        Self {
            code: Code::RateLimited,
            message: "too many requests; try again in a moment".into(),
        }
    }
}

/// What a request answers when no daemon is at the socket. The extension
/// goes by these words (extension/src/bg/host.ts `NOT_RUNNING`).
pub(in super::super) const NOT_RUNNING: &str = "Deadbolt isn't running";

impl From<anyhow::Error> for Refusal {
    fn from(error: anyhow::Error) -> Self {
        let code = match client::code(&error) {
            Some(ErrorCode::Locked | ErrorCode::NotInitialized) => Code::Locked,
            Some(ErrorCode::NotFound) => Code::NotFound,
            Some(ErrorCode::DomainMismatch) => Code::DomainMismatch,
            Some(ErrorCode::Forbidden) => Code::Forbidden,
            Some(ErrorCode::Exists) => Code::Exists,
            Some(ErrorCode::Weak) => Code::Weak,
            // A passkey ceremony's passphrase, which the prompt asks again.
            Some(ErrorCode::WrongPassphrase) => Code::WrongPassphrase,
            Some(ErrorCode::RateLimited) => Code::RateLimited,
            // This profile isn't enrolled: the extension says hello again.
            Some(ErrorCode::NotEnrolled) => Code::NotEnrolled,
            // macOS AutoFill only; the browser host never asks for them.
            Some(
                ErrorCode::Version
                | ErrorCode::InteractionRequired
                | ErrorCode::Cancelled
                | ErrorCode::Denied
                | ErrorCode::Busy
                | ErrorCode::Withdrawn
                | ErrorCode::Failed,
            ) => Code::Failed,
            // Leaving a vault, which the browser host never asks for.
            Some(ErrorCode::Unreachable) => Code::Failed,
            None if matches!(
                error.downcast_ref::<deadbolt_client::Error>(),
                Some(deadbolt_client::Error::Connect(..))
            ) =>
            {
                // No daemon at the socket. `locked` is the nearest code the
                // browser knows; the words are what tell it nothing is there
                // to unlock, so it doesn't ask hello to start one that was
                // stopped on purpose (extension/src/bg/host.ts).
                return Self {
                    code: Code::Locked,
                    message: NOT_RUNNING.into(),
                };
            }
            None => Code::Failed,
        };
        let mut message = format!("{error:#}");
        if let Some((end, _)) = message.char_indices().nth(200) {
            message.truncate(end);
        }
        Self { code, message }
    }
}

pub(super) fn refuse(id: Value, refusal: Refusal) -> Envelope {
    Envelope {
        id: Some(id),
        body: refusal.body(),
    }
}

/// Why a request isn't valid, by position only: serde's messages can
/// quote the values in it.
pub(super) fn invalid(error: &serde_json::Error) -> String {
    let what = match error.classify() {
        serde_json::error::Category::Data => "not a request this host knows",
        _ => "not valid JSON",
    };
    format!("invalid request: {what} (column {})", error.column())
}

pub(super) fn site(origin: &str) -> Result<(), Refusal> {
    Site::from_origin(origin)
        .map(drop)
        .map_err(|reason| Refusal::bad(format!("origin {origin:?}: {reason}")))
}

pub(in super::super) fn parse_ref(text: &str) -> Result<LoginRef, Refusal> {
    text.parse()
        .map_err(|error: InvalidLoginRef| Refusal::bad(error.to_string()))
}

/// One frame: the length prefix and the JSON. A reply over the browser's
/// limit becomes an error.
pub(in super::super) fn encode(envelope: &Envelope) -> Result<Zeroizing<Vec<u8>>> {
    let mut frame = deadbolt_client::encode_json(&[0; 4], envelope, b"")?;
    if frame.len() - 4 > MAX_REPLY {
        let error = refuse(
            envelope.id.clone().unwrap_or_default(),
            Refusal {
                code: Code::Failed,
                message: "the reply is too large".into(),
            },
        );
        return encode(&error);
    }
    let len = u32::try_from(frame.len() - 4)?;
    frame[..4].copy_from_slice(&len.to_ne_bytes());
    Ok(frame)
}

pub(super) async fn write_frames(
    mut output: impl AsyncWrite + Unpin,
    mut frames: mpsc::Receiver<Zeroizing<Vec<u8>>>,
) -> Result<()> {
    while let Some(frame) = frames.recv().await {
        let written = match output.write_all(&frame).await {
            Ok(()) => output.flush().await,
            Err(e) => Err(e),
        };
        match written {
            Ok(()) => {}
            // The browser hung up.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
