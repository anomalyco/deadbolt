//! Agents' sign-ins (`docs/browser-fill.md`): once the extension names its
//! profile, the host watches the daemon as that browser (`browser-watch`),
//! pushes each step to the extension as `login`, and passes its
//! `login-report`s back. The host fills nothing itself: the extension signs
//! in with ordinary `fill`s, as a pick in its own menu would.

use std::time::Duration;

use deadbolt_proto::daemon::{Change, LoginReport};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{Body, Envelope, Refusal, call, done, encode};
use crate::paths::Paths;
use crate::protocol::Command;

/// Initial and maximum delay between `browser-watch` reconnect tries.
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(16);

/// Pushes the daemon's sign-in steps for as long as the browser listens.
/// Backs off while the daemon is locked, stopped, or hasn't enrolled this
/// profile yet.
pub(super) async fn forward(paths: Paths, frames: mpsc::WeakSender<Zeroizing<Vec<u8>>>) {
    let mut delay = RECONNECT_MIN;
    while frames.strong_count() > 0 {
        if let Ok(mut changes) = deadbolt_client::watch_browser(&paths).await {
            delay = RECONNECT_MIN;
            loop {
                let login = match changes.next().await {
                    Ok(Some(Change::BrowserLogin { login })) => login,
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                };
                let Some(tx) = frames.upgrade() else {
                    return;
                };
                let envelope = Envelope {
                    id: None,
                    body: Body::Login { login },
                };
                let Ok(frame) = encode(&envelope) else {
                    continue;
                };
                if tx.send(frame).await.is_err() {
                    return;
                }
            }
        }
        if frames.strong_count() == 0 {
            return;
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(RECONNECT_MAX);
    }
}

/// `login-report`: to the daemon, which takes it only from the browser it
/// asked.
pub(super) async fn report(
    paths: &Paths,
    request: String,
    report: LoginReport,
) -> Result<(), Refusal> {
    if request.len() != 32 || !request.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refusal::bad("a sign-in's id is 32 hex digits"));
    }
    if let LoginReport::Candidates { candidates, .. } = &report
        && candidates.len() > 16
    {
        return Err(Refusal::bad("at most 16 tabs"));
    }
    done(
        call(paths, Command::BrowserLoginReport { request, report }).await?,
        "browser-login-report",
    )
}
