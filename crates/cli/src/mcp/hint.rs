//! `deadbolt_ask`: builds the `deadbolt ask` command that gives a program an
//! API credential it never holds (docs/broker.md). Supports both exact `item`
//! references and blind fuzzy `match` queries (which never list vault items).

use serde_json::{Value, json};

use super::tools::{Args, Failure, item_list, reference};
use crate::ask::expand_fuzzy_route;
use crate::broker::launch::{RouteSpec, bearer_route, find_service, upstream_alias};
use crate::paths::Paths;
use crate::protocol::ItemInfo;
use deadbolt_core::listing::primary_field;

pub(super) async fn broker_hint(paths: &Paths, args: &Args<'_>) -> Result<Value, Failure> {
    let asked = args.string("item");
    let fuzzy_match = args.string("match");
    match (&asked, &fuzzy_match) {
        (None, None) => {
            return Err(Failure::Params(
                "give item (exact title or short id) or match (fuzzy query)".into(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(Failure::Params(
                "give either item or match, not both".into(),
            ));
        }
        _ => {}
    }

    let vault = match args.string("vault") {
        Some(v) if v.contains(',') || v.contains('/') || v.chars().any(char::is_control) => {
            return Err(Failure::Params(
                "vault must not contain '/', ',' or control characters".into(),
            ));
        }
        other => other,
    };
    let service = match args.string("service") {
        Some(name) => Some(find_service(&name).ok_or_else(|| {
            Failure::Params(format!(
                "no service {name:?}: give openai or anthropic, or upstream with the API's https URL"
            ))
        })?),
        None => None,
    };
    let upstream = match (args.string("upstream"), service) {
        (Some(upstream), _) => upstream,
        (None, Some(service)) => service.upstream.to_string(),
        (None, None) => {
            return Err(Failure::Params(
                "give service (openai or anthropic) or upstream (the API's https URL)".into(),
            ));
        }
    };
    let alias = match service {
        Some(service) => service.name.to_string(),
        None => upstream_alias(&upstream),
    };
    let upper = alias.to_ascii_uppercase().replace('-', "_");
    let env = args
        .string("env")
        .or_else(|| service.map(|s| s.env.to_string()))
        .unwrap_or_else(|| format!("{upper}_API_KEY"));
    let base_env = args
        .string("base_env")
        .or_else(|| service.map(|s| s.base_env.to_string()))
        .unwrap_or_else(|| format!("{upper}_BASE_URL"));
    let header = args
        .string("header")
        .or_else(|| service.and_then(|s| s.header.map(String::from)));
    for (key, name) in [("env", &env), ("base_env", &base_env)] {
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Failure::Params(format!("{key} must be a variable name")));
        }
    }
    if header
        .as_ref()
        .is_some_and(|h| !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err(Failure::Params("header must be a header name".into()));
    }

    let program = match args.string("command") {
        Some(program) => {
            if let Some(bad) = shell_metacharacter(&program) {
                return Err(Failure::Params(format!(
                    "command {program:?} contains {bad:?}: give the program's name alone, without shell syntax"
                )));
            }
            program
        }
        None => "<command>".into(),
    };
    let purpose = args.string("purpose");
    let for_flag = match &purpose {
        Some(p) => format!(" --for {}", quote(p)),
        None => String::new(),
    };

    // Fuzzy path: NEVER call item_list or touch vault item titles!
    if let Some(query) = fuzzy_match {
        let mut route = format!("{alias}={upstream},env={env},base-env={base_env}");
        if let Some(h) = &header {
            route.push_str(&format!(",header={h}"));
        }
        let field = args.string("field");
        let expanded = expand_fuzzy_route(
            &route,
            field.as_deref(),
            Some(&env),
            Some(&base_env),
            header.as_deref(),
        )
        .map_err(|e| Failure::Params(format!("{e:#}")))?;
        RouteSpec::parse(&expanded).map_err(|e| Failure::Params(format!("{e:#}")))?;

        let vault_flag = match &vault {
            Some(v) => format!(" --vault {}", quote(v)),
            None => String::new(),
        };
        let field_flag = match &field {
            Some(f) => format!(" --field {}", quote(f)),
            None => String::new(),
        };
        let command = format!(
            "deadbolt{vault_flag} ask --route {} --match {}{field_flag}{for_flag} -- {program}",
            quote(&route),
            quote(&query)
        );
        return Ok(json!({
            "command": command,
            "route": route,
            "match": query,
            "reference": Value::Null,
            "env": env,
            "base_env": base_env,
            "item": Value::Null,
            "candidates": [],
            "warnings": [],
            "how": format!(
                "Run this command directly. Deadbolt ranks matching credentials inside the person's \
        approval card across their unlocked devices without exposing vault item titles. The program gets a \
        placeholder in ${env} and the broker's local URL in ${base_env}; the real credential never enters \
        the program's environment or this conversation."
            ),
        }));
    }

    let asked = asked.unwrap_or_default();
    let mut warnings: Vec<String> = Vec::new();
    let candidates: Vec<Value> = Vec::new();
    let found = match item_list(paths, vault.clone(), &asked, None, None).await {
        Ok(items) => {
            let picked = pick(&asked, &items);
            if picked.is_none() {
                warnings.push(
                    "give an exact item title or short id, or use match for a blind fuzzy query"
                        .into(),
                );
            }
            picked.map(|item| {
                let caller_knew_title = item.label.eq_ignore_ascii_case(&asked);
                let ref_item = if caller_knew_title {
                    item.label.clone()
                } else {
                    asked.clone()
                };
                (summary(item, &asked), ref_item, item.kind.clone())
            })
        }
        Err(Failure::Daemon { code, .. }) => {
            warnings.push(scrub_hint_warning(code).into());
            None
        }
        Err(params) => return Err(params),
    };
    let (item, name, kind) = match found {
        Some((item, name, kind)) => (Some(item), name, Some(kind)),
        None => (None, asked.clone(), None),
    };
    let field = args
        .string("field")
        .or_else(|| kind.as_deref().and_then(primary_field).map(String::from))
        .unwrap_or_else(|| "credential".into());
    let reference = reference(vault.as_deref(), &name, &field);

    let route = bearer_route(
        &alias,
        &upstream,
        &reference,
        &env,
        &base_env,
        header.as_deref(),
    );
    RouteSpec::parse(&route).map_err(|e| Failure::Params(format!("{e:#}")))?;
    let command = format!(
        "deadbolt ask --route {}{for_flag} -- {program}",
        quote(&route)
    );
    Ok(json!({
        "command": command,
        "route": route,
        "reference": reference,
        "env": env,
        "base_env": base_env,
        "item": item,
        "candidates": candidates,
        "warnings": warnings,
        "how": format!(
            "Run this command directly. Deadbolt asks the person to approve in its Quick Panel \
    (or auto-approves items in an auto-approve vault). The program gets a placeholder in ${env} \
    and the broker's local URL in ${base_env}, and must send its requests there; the broker adds \
    the real credential, which never enters the program's environment or this conversation."
        ),
    }))
}

fn pick<'a>(asked: &str, items: &'a [ItemInfo]) -> Option<&'a ItemInfo> {
    let exact: Vec<&ItemInfo> = items
        .iter()
        .filter(|i| i.id == asked || i.short == asked || i.label.eq_ignore_ascii_case(asked))
        .collect();
    match exact.as_slice() {
        [one] => Some(one),
        _ => None,
    }
}

fn scrub_hint_warning(code: &str) -> &'static str {
    match code {
        "locked" => "vault is locked; Deadbolt will prompt to unlock when you run deadbolt ask",
        "not-running" => "Deadbolt daemon is not running; it will start when you run deadbolt ask",
        _ => "couldn't verify item metadata before approval; run deadbolt ask to prompt",
    }
}

fn summary(item: &ItemInfo, asked: &str) -> Value {
    let knew_id = item.id == asked;
    let knew_short = knew_id || item.short == asked;
    let knew_title = item.label.eq_ignore_ascii_case(asked);
    json!({
        "id": if knew_id { Value::String(item.id.clone()) } else { Value::Null },
        "short": if knew_short { Value::String(item.short.clone()) } else { Value::Null },
        "title": if knew_title { Value::String(item.label.clone()) } else { Value::Null },
        "kind": item.kind,
    })
}

pub(super) fn shell_metacharacter(command: &str) -> Option<char> {
    command.chars().find(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '>'
                    | '<'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '\\'
                    | '\''
                    | '"'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '~'
                    | '#'
                    | '%'
                    | '^'
                    | '!'
            )
            || matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
    })
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_name_the_host() {
        assert_eq!(upstream_alias("https://api.example.com/v1"), "example");
        assert_eq!(upstream_alias("https://api.example.co.uk"), "example");
        assert_eq!(upstream_alias("http://localhost:8080/x"), "localhost");
        assert_eq!(upstream_alias("https://"), "api");
    }

    #[test]
    fn windows_shell_metacharacters_are_blocked() {
        for bad in ["%PATH%", "foo^bar", "!secret!"] {
            assert!(
                shell_metacharacter(bad).is_some(),
                "expected metacharacter refusal for {bad:?}"
            );
        }
    }

    #[test]
    fn quotes_for_a_shell() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }
}
