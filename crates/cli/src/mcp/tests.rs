//! `deadbolt mcp`'s protocol and its read-free tool surface. A live daemon
//! with real values is `tests/cli/mcp.rs`.

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::tools::{self, value_free};
use super::*;
use crate::protocol::Command;

/// Words no tool may offer: a tool that reads, reveals or exports values.
const FORBIDDEN: [&str; 9] = [
    "get_secret",
    "read",
    "reveal",
    "decrypt",
    "totp",
    "export",
    "password",
    "otp",
    "copy",
];

/// Paths whose daemon isn't running.
fn nowhere(dir: &std::path::Path) -> Paths {
    Paths {
        data: dir.join("data"),
        config: dir.join("config"),
        socket: dir.join("socket"),
        lock: dir.join("lock"),
        log: dir.join("log"),
    }
}

/// Sends `lines` to a server and returns its replies.
async fn exchange(paths: &Paths, lines: &[Value]) -> Vec<Value> {
    let (client, server) = tokio::io::duplex(1 << 20);
    let (server_read, server_write) = tokio::io::split(server);
    let (client_read, mut client_write) = tokio::io::split(client);
    let serving = tokio::spawn({
        let paths = paths.clone();
        async move { serve(&paths, BufReader::new(server_read), server_write).await }
    });
    for line in lines {
        let mut bytes = serde_json::to_vec(line).unwrap();
        bytes.push(b'\n');
        client_write.write_all(&bytes).await.unwrap();
    }
    client_write.write_all(b"not json\n").await.unwrap();
    client_write.shutdown().await.unwrap();
    serving.await.unwrap().unwrap();
    let mut replies: Vec<Value> = Vec::new();
    let mut reader = BufReader::new(client_read).lines();
    while let Some(line) = reader.next_line().await.unwrap() {
        replies.push(serde_json::from_str(&line).unwrap());
    }
    // The trailing parse error marks the end.
    let last = replies.pop().unwrap();
    assert_eq!(last["error"]["code"], PARSE_ERROR, "{last}");
    replies
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

#[test]
fn tool_annotations_match_effects_and_offer_no_values() {
    let tools = tools::list();
    assert_eq!(tools.len(), 8);
    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        let annotations = &tool["annotations"];
        let rotates = name == "deadbolt_browser_set_password";
        let expected_ro = !rotates && name != "deadbolt_browser_fill";
        assert_eq!(annotations["readOnlyHint"], expected_ro, "{name}");
        assert_eq!(annotations["idempotentHint"], expected_ro, "{name}");
        assert_eq!(annotations["destructiveHint"], rotates, "{name}");
        assert_eq!(annotations["openWorldHint"], !expected_ro, "{name}");
        assert!(name.starts_with("deadbolt_"), "{name}");
        // What the agent reads: the name, title, description and arguments.
        let mut offered = vec![
            name.to_string(),
            tool["title"].as_str().unwrap().into(),
            tool["description"].as_str().unwrap().into(),
        ];
        for (argument, schema) in tool["inputSchema"]["properties"].as_object().unwrap() {
            offered.push(argument.clone());
            offered.push(schema["description"].as_str().unwrap().into());
        }
        for text in &offered {
            for word in words(text) {
                for forbidden in FORBIDDEN {
                    assert!(
                        (!word.starts_with(forbidden) || (rotates && word == "password"))
                            && !word.contains("secret_"),
                        "{name} offers {word:?} in {text:?}"
                    );
                }
            }
        }
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{name}");
    }
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "deadbolt_status",
            "deadbolt_list_vaults",
            "deadbolt_list_items",
            "deadbolt_health_summary",
            "deadbolt_ask",
            "deadbolt_browser_fill",
            "deadbolt_browser_set_password",
            "deadbolt_browser_fill_status",
        ]
    );
}

#[test]
fn only_value_free_commands_reach_the_daemon() {
    assert!(value_free(&Command::Status));
    assert!(value_free(&Command::VaultList));
    let list = |deleted| Command::ItemList {
        vault: None,
        query: Vec::new(),
        kind: None,
        deleted,
        tags: Vec::new(),
        favorites: false,
    };
    assert!(value_free(&list(false)));
    assert!(!value_free(&list(true)), "deleted items stay out");
    assert!(value_free(&Command::Health {
        vault: None,
        online: false
    }));
    assert!(
        !value_free(&Command::Health {
            vault: None,
            online: true
        }),
        "never sends hash prefixes out"
    );
    for refused in [
        Command::ItemGet {
            vault: None,
            query: vec!["x".into()],
            otp: true,
            ssh_private: true,
            files: Vec::new(),
            deleted: false,
        },
        Command::ItemCode {
            vault: None,
            query: vec!["x".into()],
        },
        Command::Resolve {
            refs: vec!["deadbolt://x/y".into()],
            purpose: crate::protocol::Purpose::Read,
        },
        Command::Lock,
        Command::Stop,
    ] {
        assert!(!value_free(&refused), "{refused:?}");
    }
}

#[tokio::test]
async fn speaks_json_rpc_and_refuses_unknown_tools() {
    let dir = tempfile::tempdir().unwrap();
    let paths = nowhere(dir.path());
    let replies = exchange(
        &paths,
        &[
            request(1, "initialize", json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            request(2, "ping", json!({})),
            request(3, "tools/list", json!({})),
            request(4, "tools/call", json!({"name": "deadbolt_get_secret", "arguments": {}})),
            request(5, "tools/call", json!({"name": "deadbolt_list_items", "arguments": {"reveal": true}})),
            request(6, "tools/call", json!({"name": "deadbolt_list_items", "arguments": {"limit": "all"}})),
            request(7, "tools/call", json!({"name": "deadbolt_ask", "arguments": {}})),
            request(8, "resources/read", json!({"uri": "deadbolt://x/y"})),
            json!({"jsonrpc": "1.0", "id": 9, "method": "ping"}),
            request(10, "tools/call", json!({"arguments": {}})),
        ],
    )
    .await;
    // The notification has no reply.
    let ids: Vec<u64> = replies.iter().map(|r| r["id"].as_u64().unwrap()).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let init = &replies[0]["result"];
    assert_eq!(init["protocolVersion"], "2025-03-26");
    assert_eq!(init["serverInfo"]["name"], "deadbolt");
    assert!(init["capabilities"]["tools"].is_object());
    assert!(init["capabilities"].get("resources").is_none());
    assert_eq!(replies[1]["result"], json!({}));
    assert_eq!(replies[2]["result"]["tools"], json!(tools::list()));
    for reply in &replies[3..7] {
        assert_eq!(reply["error"]["code"], INVALID_PARAMS, "{reply}");
        assert!(reply.get("result").is_none(), "{reply}");
    }
    assert_eq!(replies[7]["error"]["code"], METHOD_NOT_FOUND);
    assert_eq!(replies[8]["error"]["code"], INVALID_REQUEST);
    assert_eq!(replies[9]["error"]["code"], INVALID_PARAMS);
}

/// The hint's command is a shell command: an argument with shell syntax
/// in it is refused rather than suggested.
#[tokio::test]
async fn a_hint_refuses_a_command_with_shell_syntax() {
    let dir = tempfile::tempdir().unwrap();
    let paths = nowhere(dir.path());
    let reply = exchange(
        &paths,
        &[request(
            1,
            "tools/call",
            json!({
                "name": "deadbolt_ask",
                "arguments": {"item": "OpenAI", "service": "openai", "command": "curl; rm -rf ~"},
            }),
        )],
    )
    .await;
    assert_eq!(reply[0]["error"]["code"], INVALID_PARAMS, "{reply:?}");
    for command in [
        "a | b",
        "a && b",
        "$(x)",
        "`x`",
        "a > b",
        "a < b",
        "a\nb",
        "a b",
        "a\tb",
        "(curl x)",
        "{ curl x; }",
        "curl *(.N)",
        "curl -x?",
        "curl a[0]",
        "~/curl",
        "a#b",
        "curl\\ x",
        "it's",
        "say \"hi\"",
        "a\u{7f}b",
        "a\u{85}b",
        "\u{202E}curl",
        "a\u{2066}b",
        "\u{200E}curl",
        "\u{061C}curl",
    ] {
        assert!(
            crate::mcp::hint::shell_metacharacter(command).is_some(),
            "{command:?}"
        );
    }
    assert!(crate::mcp::hint::shell_metacharacter("curl").is_none());
    assert!(crate::mcp::hint::shell_metacharacter("/usr/bin/curl").is_none());
}

#[tokio::test]
async fn a_stopped_daemon_is_a_tool_result() {
    let dir = tempfile::tempdir().unwrap();
    let paths = nowhere(dir.path());
    let names: Vec<String> = tools::list()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    let calls: Vec<Value> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let arguments = match name.as_str() {
                "deadbolt_ask" => json!({"item": "OpenAI", "service": "openai"}),
                "deadbolt_browser_fill" => {
                    json!({"origin": "https://acme.test", "purpose": "sign in"})
                }
                "deadbolt_browser_set_password" => {
                    json!({"origin":"https://acme.test","purpose":"reset","item":"Account"})
                }
                "deadbolt_browser_fill_status" => {
                    json!({"request": "00000000000000000000000000000000"})
                }
                _ => json!({}),
            };
            request(
                i as u64,
                "tools/call",
                json!({"name": name, "arguments": arguments}),
            )
        })
        .collect();
    let replies = exchange(&paths, &calls).await;
    assert_eq!(replies.len(), names.len());
    for (name, reply) in names.iter().zip(&replies) {
        let result = &reply["result"];
        let structured = &result["structuredContent"];
        assert_eq!(
            serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
            *structured,
            "{name}"
        );
        match name.as_str() {
            "deadbolt_status" => {
                assert_eq!(result["isError"], false);
                assert_eq!(structured["running"], false);
                assert_eq!(structured["state"], "stopped");
            }
            "deadbolt_ask" => {
                // Still a command, built from what was asked.
                assert_eq!(result["isError"], false, "{reply}");
                let command = structured["command"].as_str().unwrap();
                assert!(
                    command.starts_with("deadbolt ask --route 'openai=https://api.openai.com/v1,bearer=deadbolt://OpenAI/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL' -- "),
                    "{command}"
                );
                assert!(!structured["warnings"].as_array().unwrap().is_empty());
            }
            _ => {
                assert_eq!(result["isError"], true, "{name}: {reply}");
                assert_eq!(structured["error"], "not-running", "{name}");
            }
        }
    }
}

/// The newest handshake revision is negotiated; the stateless one never is,
/// since it has no handshake.
#[tokio::test]
async fn initialize_negotiates_2025_revisions_only() {
    let dir = tempfile::tempdir().unwrap();
    let paths = nowhere(dir.path());
    let init = |id, version: &str| {
        request(
            id,
            "initialize",
            json!({"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
        )
    };
    let replies = exchange(
        &paths,
        &[
            init(1, "2025-11-25"),
            init(2, "2025-06-18"),
            init(3, "2026-07-28"),
            init(4, "1999-01-01"),
        ],
    )
    .await;
    let versions: Vec<&str> = replies
        .iter()
        .map(|r| r["result"]["protocolVersion"].as_str().unwrap())
        .collect();
    assert_eq!(
        versions,
        ["2025-11-25", "2025-06-18", "2025-11-25", "2025-11-25"]
    );
    assert!(
        replies
            .iter()
            .all(|r| r["result"].get("resultType").is_none())
    );
}

/// A stateless (2026-07-28) client discovers the server, then sends each
/// request with its revision in `_meta`: every result says it is complete
/// and names the server, and the tool list says how long it keeps.
#[tokio::test]
async fn speaks_the_stateless_revision() {
    let dir = tempfile::tempdir().unwrap();
    let paths = nowhere(dir.path());
    let meta =
        |version: &str| json!({"_meta": {"io.modelcontextprotocol/protocolVersion": version}});
    let mut call = meta("2026-07-28");
    call["name"] = json!("deadbolt_list_items");
    let replies = exchange(
        &paths,
        &[
            request(1, "server/discover", json!({})),
            request(2, "tools/list", meta("2026-07-28")),
            request(3, "tools/call", call),
            request(4, "tools/list", meta("2027-01-01")),
            request(5, "tools/list", json!({})),
        ],
    )
    .await;
    let discover = &replies[0]["result"];
    assert_eq!(
        discover["supportedVersions"],
        json!([
            "2026-07-28",
            "2025-11-25",
            "2025-06-18",
            "2025-03-26",
            "2024-11-05"
        ])
    );
    assert!(discover["capabilities"]["tools"].is_object());
    for result in [discover, &replies[1]["result"]] {
        assert_eq!(result["resultType"], "complete", "{result}");
        assert_eq!(
            result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "deadbolt"
        );
        assert!(result["ttlMs"].as_u64().is_some() && result["cacheScope"] == "private");
    }
    assert_eq!(replies[1]["result"]["tools"], json!(tools::list()));
    // A stopped daemon is a tool result, stamped too; only lists carry cache hints.
    let called = &replies[2]["result"];
    assert_eq!(called["resultType"], "complete", "{called}");
    assert!(
        called["content"].is_array() && called.get("ttlMs").is_none(),
        "{called}"
    );
    let unsupported = &replies[3]["error"];
    assert_eq!(unsupported["code"], UNSUPPORTED_PROTOCOL_VERSION);
    assert_eq!(unsupported["data"]["requested"], "2027-01-01");
    assert_eq!(unsupported["data"]["supported"][0], "2026-07-28");
    // Without a revision it's the handshake era: unstamped.
    assert!(replies[4]["result"].get("resultType").is_none());
}

#[test]
fn only_pre_dispatch_protocol_refusal_is_replayable() {
    assert!(version_refused(
        &json!({"result":{"isError":true,"structuredContent":{"error":"version"}}})
    ));
    for code in ["failed", "denied", "cancelled", "locked"] {
        assert!(!version_refused(
            &json!({"result":{"isError":true,"structuredContent":{"error":code,"message":"version"}}})
        ));
    }
    assert!(!version_refused(
        &json!({"result":{"structuredContent":{"error":"version"}}})
    ));
}

#[tokio::test]
async fn an_update_that_cannot_answer_is_an_error_reply_not_a_hangup() {
    let gone = std::env::temp_dir()
        .join("deadbolt-mcp-no-such-update")
        .join("deadbolt");
    let out = forwarded(gone.clone(), &request(7, "ping", json!({})).to_string())
        .await
        .unwrap();
    let reply: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["error"]["code"], INTERNAL_ERROR);
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("restart the MCP server")
    );
    // Neither a notification nor a client's response is ever answered.
    for line in [
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 3, "result": {}}),
    ] {
        assert!(
            forwarded(gone.clone(), &line.to_string())
                .await
                .unwrap()
                .is_empty()
        );
    }
}
