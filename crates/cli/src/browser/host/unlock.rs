//! `unlock-prompt`: the user clicked "Unlock Deadbolt" in the extension's
//! locked menu. Touch ID unlocks it when it's ready; otherwise Deadbolt's
//! own window comes forward, and the passphrase is typed there, never in
//! the browser. The extension's menu follows the `unlocked` push.

use super::protocol::{Body, Code, Refusal};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{Command, ErrorCode};

/// Test seam for bringing Deadbolt's window forward; `None` calls
/// [`crate::app::open`] directly.
pub(super) type OpenApp = Option<fn(&Paths) -> std::io::Result<()>>;

/// What `unlock-prompt` does: Touch ID when it's ready, else the app (a
/// Touch ID that failed for any reason but the user cancelling it falls
/// back to the app too). Cancelled is `cancelled`, and nothing opens.
pub(super) async fn prompt(paths: &Paths, open_app: OpenApp) -> Result<Body, Refusal> {
    let status = client::ensure_running(paths).await.map_err(Refusal::from)?;
    if !status.initialized {
        return Err(Refusal {
            code: Code::Locked,
            message: "Set up Deadbolt first: run `deadbolt init`".into(),
        });
    }
    if status.unlocked {
        return Ok(Body::UnlockPrompt { app: false });
    }
    if status.quick_unlock_ready || status.touch_id_ready {
        match client::simple(paths, Command::UnlockBiometric { timeout_secs: None })
            .await
            .map_err(anyhow::Error::from)
        {
            Ok(_) => return Ok(Body::UnlockPrompt { app: false }),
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
