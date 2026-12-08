//! `unlock-prompt`: the user clicked "Unlock Deadbolt" in the extension's
//! locked menu. Touch ID unlocks it when it's ready; otherwise Deadbolt's
//! own window comes forward, and the passphrase is typed there, never in
//! the browser. The extension's menu follows the `unlocked` push.
//!
//! Unlocked, a profile that isn't enrolled ("Connect this browser") asks the
//! daemon to enroll it: Touch ID or Deadbolt's approval card, never the
//! browser's own say-so.

use super::protocol::{Body, Code, Refusal};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{Command, ErrorCode, Reply};

/// Test seam for bringing Deadbolt's window forward; `None` calls
/// [`crate::app::open`] directly.
pub(super) type OpenApp = Option<fn(&Paths) -> std::io::Result<()>>;

/// What `unlock-prompt` does: Touch ID when it's ready, else the app (a
/// Touch ID that failed for any reason but the user cancelling it falls
/// back to the app too). Cancelled is `cancelled`, and nothing opens.
pub(super) async fn prompt(
    paths: &Paths,
    open_app: OpenApp,
    profile: bool,
) -> Result<Body, Refusal> {
    let status = client::ensure_running(paths).await.map_err(Refusal::from)?;
    if !status.initialized {
        return Err(Refusal {
            code: Code::Locked,
            message: "Set up Deadbolt first: run `deadbolt init`".into(),
        });
    }
    if status.unlocked {
        enroll(paths, profile).await?;
        return Ok(Body::UnlockPrompt { app: false });
    }
    if status.quick_unlock_ready || status.touch_id_ready {
        match client::simple(paths, Command::UnlockBiometric { timeout_secs: None })
            .await
            .map_err(anyhow::Error::from)
        {
            // One click connects a new profile too: the next prompt asks.
            Ok(_) => {
                enroll(paths, profile).await?;
                return Ok(Body::UnlockPrompt { app: false });
            }
            Err(error) if client::code(&error) == Some(ErrorCode::Cancelled) => {
                return Err(Refusal {
                    code: Code::Cancelled,
                    message: "Touch ID was cancelled".into(),
                });
            }
            // Reset, locked out or no finger read: the passphrase, in the app.
            Err(_) => {}
        }
    }
    open(paths, open_app).await?;
    Ok(Body::UnlockPrompt { app: true })
}

/// Enrolls this connection's profile unless it is already: the daemon asks
/// the person. Without a profile (an extension too old to name one) there
/// is nothing to enroll.
async fn enroll(paths: &Paths, profile: bool) -> Result<(), Refusal> {
    if !profile {
        return Ok(());
    }
    match client::simple(paths, Command::BrowserProfile).await {
        Ok(Reply::BrowserProfile { enrolled: true }) => return Ok(()),
        Ok(Reply::BrowserProfile { enrolled: false }) => {}
        Ok(_) => return Err(super::unexpected("browser-profile")),
        Err(error) => return Err(anyhow::Error::from(error).into()),
    }
    match client::simple(paths, Command::BrowserEnroll)
        .await
        .map_err(anyhow::Error::from)
    {
        Ok(Reply::BrowserProfile { enrolled: true }) => Ok(()),
        Ok(_) => Err(super::unexpected("browser-enroll")),
        Err(error) => Err(match client::code(&error) {
            Some(ErrorCode::Cancelled) => Refusal {
                code: Code::Cancelled,
                message: "Connecting this browser was cancelled".into(),
            },
            // Denied on the card, or a refusal still cooling down.
            Some(ErrorCode::Denied) => Refusal {
                code: Code::Cancelled,
                message: "Connecting this browser was turned down: try again in a minute".into(),
            },
            _ => error.into(),
        }),
    }
}

/// Brings Deadbolt's window forward (`deadbolt app`), for "Open Deadbolt".
/// `open-app` and `unlock-prompt` share one thing to do, so they share the
/// wait and the seam.
pub(super) async fn open(paths: &Paths, open_app: OpenApp) -> Result<(), Refusal> {
    let opened = match open_app {
        Some(fake) => fake(paths).map_err(|error| error.to_string()),
        None => crate::app::open(paths)
            .await
            .map_err(|error| error.to_string()),
    };
    opened.map_err(|error| Refusal {
        code: Code::Failed,
        message: format!("couldn't open Deadbolt: {error}"),
    })
}
