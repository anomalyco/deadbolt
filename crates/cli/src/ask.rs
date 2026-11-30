//! `deadbolt ask`: asks the person (or an `auto_approve_vaults` profile /
//! 15-minute RAM lease) for one scoped brokered credential use, then runs a
//! command with placeholders only.

use std::ffi::OsString;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Args;
use indexmap::IndexMap;

use crate::broker::launch::{self, RouteSpec};
use crate::paths::Paths;
use crate::protocol::{AskBroker, Command, ErrorCode, Reference};
use crate::reply::ReplyExt;
use crate::secrets::{self, EnvValue};
use crate::{client, request};

#[derive(Args)]
pub struct AskArgs {
    /// Route spec: ALIAS=URL[,KEY=VALUE…], repeatable (same syntax as
    /// `deadbolt run --broker --route`).
    #[arg(long, value_name = "ALIAS=URL[,…]")]
    route: Vec<String>,
    /// Shorthand for a known HTTP API: `openai` or `anthropic`. Requires
    /// `--item`.
    #[arg(long, value_name = "NAME", requires = "item")]
    service: Option<String>,
    /// Item title or short id for `--service` or `--upstream`.
    #[arg(long, value_name = "ITEM")]
    item: Option<String>,
    /// Field name for `--service` or `--upstream` (default: `credential`).
    #[arg(long, value_name = "FIELD")]
    field: Option<String>,
    /// Upstream HTTPS base URL when not using a named `--service`. Requires
    /// `--item`.
    #[arg(long, value_name = "URL", requires = "item")]
    upstream: Option<String>,
    /// Placeholder environment variable name when using `--service` / `--upstream`.
    #[arg(long, value_name = "VAR")]
    env: Option<String>,
    /// Base URL environment variable name when using `--service` / `--upstream`.
    #[arg(long = "base-env", value_name = "VAR")]
    base_env: Option<String>,
    /// Carry the token bare in this header instead of `Authorization: Bearer`.
    #[arg(long, value_name = "NAME")]
    header: Option<String>,
    /// Short explanation shown quoted on the confirmation card.
    #[arg(long = "for", value_name = "PURPOSE")]
    purpose: Option<String>,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

pub async fn run(
    paths: &Paths,
    args: AskArgs,
    vault: Option<String>,
    from_stdin: bool,
) -> Result<ExitCode> {
    secrets::harden("deadbolt ask");
    let mut route_strings = args.route;
    let used_shorthand = args.service.is_some() || args.upstream.is_some();
    if used_shorthand {
        let item = args
            .item
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("pass --item <TITLE_OR_ID> with --service or --upstream")?
            .to_string();
        let service = match args.service.as_deref() {
            Some(name) => Some(launch::find_service(name).with_context(|| {
                format!("unknown service {name:?}: use openai or anthropic, or pass --upstream")
            })?),
            None => None,
        };
        let upstream = args
            .upstream
            .clone()
            .or_else(|| service.map(|s| s.upstream.to_string()))
            .context("pass --service (openai, anthropic) or --upstream https://...")?;
        let alias = service
            .map(|s| s.name.to_string())
            .unwrap_or_else(|| launch::upstream_alias(&upstream));
        let upper = alias.to_ascii_uppercase().replace('-', "_");
        let env_var = args
            .env
            .clone()
            .or_else(|| service.map(|s| s.env.to_string()))
            .unwrap_or_else(|| format!("{upper}_API_KEY"));
        let base_env = args
            .base_env
            .clone()
            .or_else(|| service.map(|s| s.base_env.to_string()))
            .unwrap_or_else(|| format!("{upper}_BASE_URL"));
        let header = args
            .header
            .clone()
            .or_else(|| service.and_then(|s| s.header.map(String::from)));
        let field = args.field.as_deref().unwrap_or("credential").to_string();
        let vault_clean = vault
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        // Percent-encode path characters and commas so `RouteSpec::parse`
        // never splits an item or vault title containing `/`, `%`, or `,`.
        let reference = Reference {
            vault: vault_clean,
            item,
            field,
        }
        .to_string()
        .replace(',', "%2C");
        route_strings.push(launch::bearer_route(
            &alias,
            &upstream,
            &reference,
            &env_var,
            &base_env,
            header.as_deref(),
        ));
    } else if args.item.is_some() {
        bail!("--item goes with --service or --upstream");
    }
    if route_strings.is_empty() {
        bail!("name at least one route with --route or --service/--upstream");
    }
    let routes = route_strings
        .iter()
        .map(|route| RouteSpec::parse(route))
        .collect::<Result<Vec<_>>>()?;
    let (program, rest) = args
        .command
        .split_first()
        .context("name a command to run after --")?;

    let mut vars: IndexMap<String, EnvValue> = IndexMap::new();
    let refs = secrets::route_env_vars(&routes, &mut vars);
    let summaries: Vec<(String, String)> = routes.iter().map(RouteSpec::ask_summary).collect();
    let destination = summaries
        .iter()
        .map(|(d, _)| d.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let carried = summaries
        .iter()
        .map(|(_, c)| c.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let command_summary = std::iter::once(program)
        .chain(rest.iter())
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let purpose = args.purpose.unwrap_or_default();

    client::ensure_running(paths).await?;
    let reply = request(
        paths,
        Command::Ask {
            broker: AskBroker {
                refs: refs.clone(),
                destination,
                carried,
                command: command_summary,
            },
            purpose,
        },
        from_stdin,
    )
    .await;
    let (secrets, _auto_approved) = match reply {
        Ok(reply) => reply.asked()?,
        Err(error) if used_shorthand && client::code(&error) == Some(ErrorCode::NotFound) => {
            return Err(error.context(
                "hint: pass --vault <name> if the item is in another vault, or --field <name> for a non-credential field",
            ));
        }
        Err(error) => return Err(error),
    };
    let values = secrets::by_reference(refs, secrets)?;
    secrets::broker_and_supervise(
        paths, &routes, program, rest, &mut vars, values, false, from_stdin,
    )
    .await
}
