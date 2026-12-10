//! `deadbolt ask`: asks the person (or an `auto_approve_vaults` profile /
//! 15-minute RAM lease / another unlocked member device) for one scoped
//! brokered credential use, then runs a command with placeholders only.

use std::ffi::OsString;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Args;
use indexmap::IndexMap;

use crate::broker::launch::{self, RouteSpec};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{AskBroker, AskTargetSpec, Command, ErrorCode, Reference};
use crate::reply::ReplyExt;
use crate::secrets::{self, EnvValue};

#[derive(Args)]
pub struct AskArgs {
    /// Route spec: ALIAS=URL[,KEY=VALUE…], repeatable (same syntax as
    /// `deadbolt run --broker --route`). With `--match`, `bearer=` may be omitted.
    #[arg(long, value_name = "ALIAS=URL[,…]")]
    route: Vec<String>,
    /// Fuzzy query when the exact vault item title is unknown: ranked inside
    /// Deadbolt's approval prompt without exposing vault item titles.
    #[arg(long = "match", value_name = "QUERY", conflicts_with = "item")]
    match_query: Option<String>,
    /// Shorthand for a known HTTP API: `openai` or `anthropic`.
    #[arg(long, value_name = "NAME")]
    service: Option<String>,
    /// Item title or short id for `--service` or `--upstream`.
    #[arg(long, value_name = "ITEM")]
    item: Option<String>,
    /// Field name for `--service`, `--upstream`, or `--match` (default: `credential`
    /// for exact shorthand, or primary secret field for `--match`).
    #[arg(long, value_name = "FIELD")]
    field: Option<String>,
    /// Upstream HTTPS base URL when not using a named `--service`.
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,
    /// Placeholder environment variable name when using `--service`, `--upstream`,
    /// or `--match`.
    #[arg(long, value_name = "VAR")]
    env: Option<String>,
    /// Base URL environment variable name when using `--service`, `--upstream`,
    /// or `--match`.
    #[arg(long = "base-env", value_name = "VAR")]
    base_env: Option<String>,
    /// Carry the token bare in this header instead of `Authorization: Bearer`.
    #[arg(long, value_name = "NAME")]
    header: Option<String>,
    /// Short explanation shown quoted on the confirmation card.
    #[arg(long = "for", alias = "purpose", value_name = "PURPOSE")]
    purpose: Option<String>,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

/// Expands a `--match` route string that omits `bearer=` into a full validated
/// `RouteSpec` input string using an internal placeholder reference.
pub(crate) fn expand_fuzzy_route(
    raw: &str,
    field: Option<&str>,
    env: Option<&str>,
    base_env: Option<&str>,
    header: Option<&str>,
) -> Result<String> {
    if raw
        .split(',')
        .skip(1)
        .any(|part| part.starts_with("bearer=") || part.starts_with("sigv4="))
    {
        bail!("--match chooses the credential; omit bearer= and sigv4=");
    }
    let (alias, _) = raw
        .split(',')
        .next()
        .and_then(|s| s.split_once('='))
        .context("--route takes ALIAS=URL")?;
    let upper = alias.to_ascii_uppercase().replace('-', "_");
    let reference = Reference {
        vault: None,
        item: "approval".into(),
        field: field.unwrap_or("credential").into(),
    }
    .to_string();
    let mut out = format!("{raw},bearer={reference}");
    if !out.contains(",env=") {
        let env_name = env
            .map(String::from)
            .unwrap_or_else(|| format!("{upper}_API_KEY"));
        out.push_str(&format!(",env={env_name}"));
    }
    if !out.contains(",base-env=") {
        let base_name = base_env
            .map(String::from)
            .unwrap_or_else(|| format!("{upper}_BASE_URL"));
        out.push_str(&format!(",base-env={base_name}"));
    }
    if let Some(h) = header
        && !out.contains(",header=")
    {
        out.push_str(&format!(",header={h}"));
    }
    Ok(out)
}

pub async fn run(
    paths: &Paths,
    args: AskArgs,
    vault: Option<String>,
    from_stdin: bool,
) -> Result<ExitCode> {
    secrets::harden("deadbolt ask");
    let vault_clean = vault
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut route_strings = args.route;
    let used_shorthand = args.service.is_some() || args.upstream.is_some();
    if used_shorthand {
        let item = args
            .item
            .as_deref()
            .or(args.match_query.as_ref().map(|_| "approval"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("pass --item <TITLE_OR_ID> or --match <QUERY> with --service or --upstream")?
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
        let ref_vault = if args.match_query.is_some() {
            None
        } else {
            vault_clean.clone()
        };
        let reference = Reference {
            vault: ref_vault,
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
    if args.match_query.is_some() && !used_shorthand {
        if route_strings.len() != 1 {
            bail!("--match takes one broker route");
        }
        route_strings[0] = expand_fuzzy_route(
            &route_strings[0],
            args.field.as_deref(),
            args.env.as_deref(),
            args.base_env.as_deref(),
            args.header.as_deref(),
        )?;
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
    let matches = match args.match_query {
        Some(query) => {
            let trimmed = query.trim().to_string();
            if trimmed.is_empty() {
                bail!("--match query cannot be empty");
            }
            if routes.len() != 1 || refs.len() != 1 {
                bail!("--match takes one credential route");
            }
            let destination_host = deadbolt_core::approve::parse_destination(&destination)
                .context("invalid destination")?
                .host;
            vec![AskTargetSpec::Fuzzy {
                query: trimmed,
                destination_host,
                kind_hint: None,
                field_hint: args.field,
            }]
        }
        None => vec![],
    };
    let (exact_refs, broker_vault) = if matches.is_empty() {
        (refs.clone(), None)
    } else {
        (vec![], vault_clean)
    };

    client::ensure_running(paths).await?;
    let reply = client::simple(
        paths,
        Command::Ask {
            broker: AskBroker {
                refs: exact_refs,
                matches,
                vault: broker_vault,
                destination,
                carried,
                command: command_summary,
            },
            purpose,
            no_ui: crate::app::no_ui(),
        },
    )
    .await
    .map_err(anyhow::Error::from);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_fuzzy_route_adds_placeholder_and_rejects_explicit_bearer() {
        let expanded = expand_fuzzy_route(
            "openai=https://api.openai.com/v1",
            None,
            None,
            None,
            Some("x-api-key"),
        )
        .unwrap();
        assert_eq!(
            expanded,
            "openai=https://api.openai.com/v1,bearer=deadbolt://approval/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,header=x-api-key"
        );
        RouteSpec::parse(&expanded).unwrap();

        assert!(
            expand_fuzzy_route(
                "openai=https://api.openai.com/v1,bearer=deadbolt://ai/OpenAI/credential",
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
    }
}
