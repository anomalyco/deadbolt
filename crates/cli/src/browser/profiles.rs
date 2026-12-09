//! `deadbolt browser profiles` and `deadbolt browser forget`: the browser
//! profiles connected to Deadbolt on this computer (`docs/autofill.md`,
//! "Enrolled profiles"), and taking one back.

use anyhow::{Result, bail};

use crate::client;
use crate::paths::Paths;
use crate::protocol::{Command, Reply};

/// Lists them, newest first: id, when, and the browser and profile.
pub async fn list(paths: &Paths, json: bool) -> Result<()> {
    client::ensure_running(paths).await?;
    let Reply::BrowserProfiles { profiles } =
        client::simple(paths, Command::BrowserProfiles).await?
    else {
        bail!("unexpected reply from the daemon to browser-profiles");
    };
    if json {
        for p in &profiles {
            println!(
                "{}",
                serde_json::json!({ "id": p.id, "label": p.label, "enrolled_unix": p.enrolled_unix })
            );
        }
        return Ok(());
    }
    if profiles.is_empty() {
        println!(
            "no browser is connected yet: pick \"Connect this browser\" in Deadbolt's menu in it"
        );
        return Ok(());
    }
    for p in &profiles {
        println!(
            "{}\t{}\t{}",
            &p.id[..12.min(p.id.len())],
            crate::duration_words(
                crate::config::wall_clock()
                    .as_secs()
                    .saturating_sub(p.enrolled_unix)
            ) + " ago",
            p.label
        );
    }
    Ok(())
}

/// Forgets one, by its id or the first characters of it.
pub async fn forget(paths: &Paths, id: &str) -> Result<()> {
    client::ensure_running(paths).await?;
    client::simple(paths, Command::BrowserForget { id: id.into() }).await?;
    println!("forgot it: that browser asks to connect again before it fills anything");
    Ok(())
}
