//! `deadbolt browser-fill` and `deadbolt browser-fill-status`
//! (`docs/browser-fill.md`): asks Deadbolt to sign in to a site in the
//! person's visible browser tab, printing only where the sign-in stands
//! (never a value, a title or a username).

use std::process::ExitCode;

use anyhow::Result;
use clap::Args;

use crate::client;
use crate::paths::Paths;
use crate::protocol::{Command, FillReason, FillState, FillStatus};
use crate::reply::ReplyExt;

#[derive(Args)]
pub struct BrowserFillArgs {
    /// Page origin (`https://host[:port]`, with no path) shown in the visible browser tab.
    #[arg(long, value_name = "ORIGIN")]
    origin: String,
    /// Optional exact saved login title or id to narrow among logins for the site.
    #[arg(long, value_name = "ITEM", conflicts_with = "match_query")]
    item: Option<String>,
    /// Optional fuzzy query to narrow among logins saved for the site.
    #[arg(long = "match", value_name = "QUERY", conflicts_with = "item")]
    match_query: Option<String>,
    /// Short explanation shown quoted on Deadbolt's confirmation card.
    #[arg(long, visible_alias = "for", value_name = "TEXT")]
    purpose: String,
    /// Wait until the sign-in reaches a final state instead of returning once submitted.
    #[arg(long)]
    wait: bool,
    /// Print `{request, state, reason?}` as one JSON line.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct SetPasswordArgs {
    /// HTTPS origin only, with no path or reset token.
    #[arg(long)]
    origin: String,
    /// Update this exact saved login title or id instead of creating one.
    #[arg(long, required_unless_present = "title", conflicts_with_all = ["title", "username"])]
    item: Option<String>,
    /// Title for a new login.
    #[arg(long, requires = "username")]
    title: Option<String>,
    /// Username or email for a new login. Fills only an empty signup identifier.
    #[arg(long, requires = "title")]
    username: Option<String>,
    /// Reason shown on the approval card.
    #[arg(long, visible_alias = "for")]
    purpose: String,
    #[arg(long)]
    json: bool,
}

pub async fn set_password(
    paths: &Paths,
    args: SetPasswordArgs,
    vault: Option<String>,
) -> Result<ExitCode> {
    client::ensure_running(paths).await?;
    let status = client::simple(
        paths,
        Command::BrowserSetPassword {
            origin: args.origin,
            vault,
            item: args.item,
            title: args.title,
            username: args.username,
            purpose: args.purpose,
        },
    )
    .await?
    .browser_fill()?;
    print_status(&status, args.json)
}

#[derive(Args)]
pub struct BrowserFillStatusArgs {
    /// Sign-in request id returned by `deadbolt browser-fill`.
    #[arg(value_name = "REQUEST")]
    request: String,
    /// Wait until the sign-in reaches a final state.
    #[arg(long)]
    wait: bool,
    /// Print `{request, state, reason?}` as one JSON line.
    #[arg(long)]
    json: bool,
}

pub async fn run(paths: &Paths, args: BrowserFillArgs, vault: Option<String>) -> Result<ExitCode> {
    if args.purpose.trim().is_empty() {
        anyhow::bail!("--purpose cannot be empty");
    }
    client::ensure_running(paths).await?;
    let status = client::simple(
        paths,
        Command::BrowserFill {
            origin: args.origin,
            vault,
            item: args.item,
            match_query: args.match_query,
            purpose: args.purpose,
            wait: args.wait,
            no_ui: crate::app::no_ui(),
        },
    )
    .await?
    .browser_fill()?;
    print_status(&status, args.json)
}

pub async fn status(paths: &Paths, args: BrowserFillStatusArgs) -> Result<ExitCode> {
    client::ensure_running(paths).await?;
    let status = client::simple(
        paths,
        Command::BrowserFillStatus {
            request: args.request,
            wait: args.wait,
        },
    )
    .await?
    .browser_fill()?;
    print_status(&status, args.json)
}

fn print_status(status: &FillStatus, json: bool) -> Result<ExitCode> {
    if json {
        println!("{}", serde_json::to_string(status)?);
    } else {
        let state = serde_json::to_value(status.state)?;
        let state = state.as_str().unwrap_or("unknown");
        match status.reason {
            Some(reason) => {
                let reason = serde_json::to_value(reason)?;
                let reason = reason.as_str().unwrap_or("unknown");
                println!("{state}: {reason} ({})", status.request);
            }
            None => println!("{state} ({})", status.request),
        }
    }
    Ok(match (status.state, status.reason) {
        (FillState::Refused, Some(FillReason::Locked)) => ExitCode::from(crate::EXIT_LOCKED),
        (FillState::Refused, Some(FillReason::Denied)) => ExitCode::from(crate::EXIT_DENIED),
        (FillState::Refused | FillState::Saved, _) => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    })
}
