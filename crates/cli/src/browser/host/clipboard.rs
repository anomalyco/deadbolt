//! `copy-card`: one field of a card, for the user to paste where a page's
//! fields can't be filled. The host puts it on the system clipboard itself,
//! so the value never crosses into the browser, and so the copy lands even
//! when Touch ID's sheet has closed the popup that asked for it. It is
//! written as a secret (`deadbolt_os::clipboard`) and cleared after
//! `clipboard_clear_secs`, or when the browser hangs up if that's sooner,
//! unless something else has been copied since.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use deadbolt_proto::browser::{CardCopyField, CopyCard};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::protocol::{Body, Code, Refusal, parse_ref, site};
use super::{Serial, call, unexpected};
use crate::config::Config;
use crate::protocol::{Command, FormKind, Reply};

/// Clears what one copy wrote, if the clipboard still holds it: whether it did.
pub(super) type Clear = Box<dyn FnOnce() -> bool + Send>;

/// The clipboard a copy is written to: the system's, or a test's own.
pub(super) trait Clipboard: Send + Sync {
    /// Puts `text` there as a secret.
    fn copy(&self, text: &str) -> std::io::Result<Clear>;
}

struct System;

impl Clipboard for System {
    fn copy(&self, text: &str) -> std::io::Result<Clear> {
        let lease = deadbolt_os::clipboard::copy_concealed(text)?;
        Ok(Box::new(move || {
            deadbolt_os::clipboard::clear_if_unchanged(&lease)
        }))
    }
}

/// This connection's copies: at most one is waiting to be cleared.
pub(super) struct Copies {
    clipboard: Arc<dyn Clipboard>,
    /// The last copy's clear, until its timer or the connection's end runs it.
    pending: Arc<Mutex<Option<Clear>>>,
    timer: Option<JoinHandle<()>>,
}

impl Copies {
    pub(super) fn system() -> Self {
        Self::on(Arc::new(System))
    }

    pub(super) fn on(clipboard: Arc<dyn Clipboard>) -> Self {
        Self {
            clipboard,
            pending: Arc::default(),
            timer: None,
        }
    }

    /// Copies `text`, to be cleared `after`. The copy before it is replaced on
    /// the clipboard, so its clear is dropped unrun.
    async fn copy(&mut self, text: Zeroizing<String>, after: Duration) -> std::io::Result<()> {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        drop(take(&self.pending));
        let clipboard = self.clipboard.clone();
        // The system's clipboard may run a program and wait for it.
        let clear = tokio::task::spawn_blocking(move || clipboard.copy(&text))
            .await
            .map_err(std::io::Error::other)??;
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(clear);
        let pending = self.pending.clone();
        self.timer = Some(tokio::spawn(async move {
            tokio::time::sleep(after).await;
            if let Some(clear) = take(&pending) {
                drop(tokio::task::spawn_blocking(clear).await);
            }
        }));
        Ok(())
    }
}

fn take(pending: &Mutex<Option<Clear>>) -> Option<Clear> {
    pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// The browser hung up, and no timer outlives this process: clear now.
impl Drop for Copies {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        if let Some(clear) = take(&self.pending) {
            clear();
        }
    }
}

impl Serial {
    /// Asks the daemon for the one field as a fill of it (so a number or a
    /// security code raises Touch ID first, and only a card listed for the
    /// page's forms answers), and copies it.
    pub(super) async fn copy_card(&mut self, request: CopyCard) -> Result<Body, Refusal> {
        let CopyCard {
            origin,
            item,
            field,
        } = request;
        site(&origin)?;
        let item = parse_ref(&item)?;
        if !self.fills.take(Instant::now()) {
            return Err(Refusal::slow_down());
        }
        let name = field.form_field();
        let Reply::FormFill {
            kind,
            mut values,
            verified,
            ..
        } = call(
            &self.paths,
            Command::FormFill {
                origin,
                item,
                fields: vec![name.into()],
            },
        )
        .await?
        else {
            return Err(unexpected("copy-card"));
        };
        let value = values.remove(name).filter(|_| kind == FormKind::Card);
        let Some(value) = value else {
            return Err(Refusal {
                code: Code::NotFound,
                message: format!("that card has no {name}"),
            });
        };
        let text = Zeroizing::new(match field {
            CardCopyField::Expiry => expiry(value.expose()),
            CardCopyField::Number | CardCopyField::Cvv => value.expose().to_owned(),
        });
        // A config file that doesn't read is no reason to keep a secret longer.
        let clear_secs = Config::load(&self.paths.config)
            .unwrap_or_default()
            .clipboard_clear_secs();
        self.copies
            .copy(text, Duration::from_secs(clear_secs))
            .await
            .map_err(|error| Refusal {
                code: Code::Failed,
                message: format!("couldn't copy: {error}"),
            })?;
        Ok(Body::CopiedCard {
            verified,
            clear_secs,
        })
    }
}

/// A card's `YYYY-MM` as the card shows it and a form takes it: `MM/YY`.
/// Anything else is copied as it is.
fn expiry(stored: &str) -> String {
    match stored.split_once('-') {
        Some((year, month))
            if year.len() == 4
                && month.len() == 2
                && stored.bytes().all(|b| b.is_ascii_digit() || b == b'-') =>
        {
            format!("{month}/{}", &year[2..])
        }
        _ => stored.to_owned(),
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};
    use tokio::sync::mpsc;

    use super::super::tests::{fake_daemon, json as wire, test_paths};
    use super::super::{Bucket, Host};
    use super::*;
    use crate::protocol::{ErrorCode, Message, Secret};

    /// A clipboard of the test's own: `cargo test` never touches the user's.
    #[derive(Default)]
    struct Board {
        text: Mutex<Option<String>>,
        /// Counts every write, as a pasteboard's change count does.
        writes: AtomicUsize,
    }

    impl Board {
        fn text(&self) -> Option<String> {
            self.text.lock().unwrap().clone()
        }

        /// Something else is copied, by the user or another app.
        fn other(&self, text: &str) {
            self.writes.fetch_add(1, Ordering::SeqCst);
            *self.text.lock().unwrap() = Some(text.into());
        }
    }

    struct Shared(Arc<Board>);

    impl Clipboard for Shared {
        fn copy(&self, text: &str) -> std::io::Result<Clear> {
            let board = self.0.clone();
            let write = board.writes.fetch_add(1, Ordering::SeqCst) + 1;
            *board.text.lock().unwrap() = Some(text.into());
            Ok(Box::new(move || {
                if board.writes.load(Ordering::SeqCst) != write {
                    return false;
                }
                *board.text.lock().unwrap() = None;
                true
            }))
        }
    }

    fn copies() -> (Arc<Board>, Copies) {
        let board = Arc::new(Board::default());
        (board.clone(), Copies::on(Arc::new(Shared(board))))
    }

    const ORIGIN: &str = "https://shop.example.com";

    fn visa() -> String {
        format!("{}:{}", "ab".repeat(32), "ef".repeat(16))
    }

    fn filled(kind: FormKind, values: &[(&str, &str)], verified: bool) -> Message {
        Message::Ok {
            reply: Reply::FormFill {
                kind,
                title: "Personal Visa".into(),
                values: values
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), Secret::new(*value)))
                    .collect(),
                verified,
            },
        }
    }

    /// A host over `script`'s daemon, copying to a board of its own.
    fn host(dir: &std::path::Path, script: Vec<Vec<Message>>) -> (Arc<Board>, Host) {
        let paths = test_paths(dir);
        fake_daemon(&paths, script, false);
        let mut host = Host::new(paths);
        let (board, copies) = copies();
        host.serial.copies = copies;
        (board, host)
    }

    async fn ask(host: &mut Host, request: Value) -> Value {
        let (frames, _outbox) = mpsc::channel(16);
        let body = serde_json::to_vec(&request).unwrap();
        wire(&host.answer(&body, &frames).await.unwrap())
    }

    fn copy(field: &str) -> Value {
        json!({"id": 1, "type": "copy-card", "origin": ORIGIN, "ref": visa(), "field": field})
    }

    #[tokio::test]
    async fn a_number_goes_to_the_clipboard_and_never_to_the_browser() {
        let dir = tempfile::tempdir().unwrap();
        let number = filled(FormKind::Card, &[("number", "4242424242424242")], true);
        let (board, mut host) = host(dir.path(), vec![vec![number]]);
        let reply = ask(&mut host, copy("number")).await;
        assert_eq!(
            reply,
            json!({"id": 1, "type": "copied-card", "verified": true, "clearSecs": 30})
        );
        assert!(!reply.to_string().contains("4242"));
        assert_eq!(board.text().as_deref(), Some("4242424242424242"));
    }

    #[tokio::test]
    async fn an_expiry_is_copied_as_the_card_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config"), "clipboard_clear_secs = 45\n").unwrap();
        let stored = filled(FormKind::Card, &[("expiry", "2028-08")], false);
        let (board, mut host) = host(dir.path(), vec![vec![stored]]);
        assert_eq!(
            ask(&mut host, copy("expiry")).await,
            json!({"id": 1, "type": "copied-card", "verified": false, "clearSecs": 45})
        );
        assert_eq!(board.text().as_deref(), Some("08/28"));
        assert_eq!(expiry("2031-12"), "12/31");
        assert_eq!(expiry("08/28"), "08/28");
        assert_eq!(expiry("next-yr"), "next-yr");
    }

    /// Touch ID turned down, a card deleted meanwhile, an identity's ref, a
    /// card without the field: nothing is copied, and what was on the
    /// clipboard stays.
    #[tokio::test]
    async fn a_refused_copy_leaves_the_clipboard_alone() {
        let refused = |code: ErrorCode| Message::Error {
            code,
            message: "no".into(),
        };
        let cases = [
            (refused(ErrorCode::Failed), "failed"),
            // Cancelled at the sheet: the host says `failed`, as for a fill.
            (refused(ErrorCode::Cancelled), "failed"),
            (refused(ErrorCode::NotFound), "not_found"),
            (refused(ErrorCode::Locked), "locked"),
            (
                filled(FormKind::Identity, &[("number", "1")], false),
                "not_found",
            ),
            (filled(FormKind::Card, &[], false), "not_found"),
        ];
        for (answer, code) in cases {
            let dir = tempfile::tempdir().unwrap();
            let (board, mut host) = host(dir.path(), vec![vec![answer]]);
            board.other("the user's own");
            assert_eq!(ask(&mut host, copy("cvv")).await["code"], code);
            assert_eq!(board.text().as_deref(), Some("the user's own"));
        }
    }

    #[tokio::test]
    async fn malformed_and_hurried_copies_never_reach_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        // No daemon listens: anything that asked one would fail as `locked`.
        let mut host = Host::new(test_paths(dir.path()));
        let (board, copies) = copies();
        host.serial.copies = copies;
        for bad in [
            json!({"id": 1, "type": "copy-card", "origin": ORIGIN, "ref": visa(), "field": "pin"}),
            json!({"id": 1, "type": "copy-card", "origin": ORIGIN, "ref": visa(), "field": "cardholder"}),
            json!({"id": 1, "type": "copy-card", "origin": ORIGIN, "ref": "x", "field": "number"}),
            json!({"id": 1, "type": "copy-card", "origin": "null", "ref": visa(), "field": "number"}),
            json!({"id": 1, "type": "copy-card", "origin": "http://shop.example.com", "ref": visa(), "field": "number"}),
            json!({"id": 1, "type": "copy-card", "origin": ORIGIN, "ref": visa()}),
        ] {
            assert_eq!(
                ask(&mut host, bad.clone()).await["code"],
                "bad_request",
                "{bad}"
            );
        }
        host.serial.fills = Bucket::new((0, Duration::from_secs(60)), Instant::now());
        assert_eq!(ask(&mut host, copy("number")).await["code"], "rate_limited");
        assert_eq!(board.text(), None);
    }

    #[tokio::test]
    async fn a_copy_clears_itself_unless_something_else_was_copied() {
        let soon = Duration::from_millis(20);
        let (board, mut copies) = copies();
        copies
            .copy(Zeroizing::new("123".into()), soon)
            .await
            .unwrap();
        assert_eq!(board.text().as_deref(), Some("123"));
        tokio::time::sleep(soon * 5).await;
        assert_eq!(board.text(), None);

        copies
            .copy(Zeroizing::new("123".into()), soon)
            .await
            .unwrap();
        board.other("a note");
        tokio::time::sleep(soon * 5).await;
        assert_eq!(board.text().as_deref(), Some("a note"));
    }

    #[tokio::test]
    async fn a_newer_copy_keeps_its_own_time() {
        let (board, mut copies) = copies();
        let soon = Duration::from_millis(20);
        copies
            .copy(Zeroizing::new("number".into()), soon)
            .await
            .unwrap();
        copies
            .copy(Zeroizing::new("cvv".into()), Duration::from_secs(60))
            .await
            .unwrap();
        tokio::time::sleep(soon * 5).await;
        assert_eq!(board.text().as_deref(), Some("cvv"));
    }

    #[tokio::test]
    async fn the_browser_hanging_up_clears_the_copy_at_once() {
        let (board, mut copies) = copies();
        copies
            .copy(Zeroizing::new("123".into()), Duration::from_secs(60))
            .await
            .unwrap();
        drop(copies);
        assert_eq!(board.text(), None);

        // Never what was copied since.
        let (board, mut copies) = self::copies();
        copies
            .copy(Zeroizing::new("123".into()), Duration::from_secs(60))
            .await
            .unwrap();
        board.other("a note");
        drop(copies);
        assert_eq!(board.text().as_deref(), Some("a note"));
    }
}
