//! `deadbolt browser-fill`, `deadbolt browser-fill-status`, `deadbolt mcp`
//! browser sign-in tools, and HTTP broker OTP refusal through the real CLI,
//! daemon, and `deadbolt browser-host`.

use super::*;

fn start_approver(
    device: &Device,
    deny: bool,
    choose: usize,
) -> (Child, std::io::Lines<BufReader<std::process::ChildStdout>>) {
    let choose_str = choose.to_string();
    let mut args = vec!["debug", "approve", "--choose", &choose_str];
    if deny {
        args.push("--deny");
    }
    let mut child = device
        .cmd(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first: serde_json::Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(first["watching"], true, "{first}");
    (child, lines)
}

#[test]
fn browser_fill_cli_and_host_round_trip_with_zero_secrets_and_ask_refuses_otp() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "--name",
            "Acme Brokerage",
            "username=alex@acme.test",
            "url=https://acme.test/login",
            "password=top-secret-pw",
            "otp=JBSWY3DPEHPK3PXP",
        ],
    );

    // Phase 0b: `deadbolt ask` over HTTP refuses `FieldType::Otp`.
    let otp_ask = a.output(&mut a.cmd(&[
        "ask",
        "--upstream",
        "https://api.acme.test/v1",
        "--item",
        "Acme Brokerage",
        "--field",
        "otp",
        "--for",
        "try brokering totp",
        "--",
        "true",
    ]));
    assert_eq!(otp_ask.status.code(), Some(4), "{otp_ask:?}");
    let stderr = String::from_utf8_lossy(&otp_ask.stderr);
    assert!(stderr.contains("one-time password"), "{stderr}");

    // While locked, `deadbolt browser-fill --json` returns `locked` (exit code 3).
    a.run(&["lock"]);
    let locked_out = a.output(&mut a.cmd(&[
        "browser-fill",
        "--origin",
        "https://acme.test",
        "--purpose",
        "check statement",
        "--json",
    ]));
    assert_eq!(locked_out.status.code(), Some(3), "{locked_out:?}");
    let locked_json: serde_json::Value = serde_json::from_slice(&locked_out.stdout).unwrap();
    assert_eq!(locked_json["state"], "refused");
    assert_eq!(locked_json["reason"], "locked");
    a.run(&["unlock"]);

    //Enroll a `browser-host` profile so `logins::forward` watches `browser-watch`.
    let profile = "4d".repeat(32);
    let mut host = Host::start_profiled(&a);
    let hello = host.ask(serde_json::json!({"type": "hello", "profile": profile}));
    assert_eq!(hello["enroll"], true, "{hello}");
    assert!(
        hello["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "agent-login"),
        "{hello}"
    );
    let (mut enroll_child, mut enroll_lines) = start_approver(&a, false, 0);
    assert_eq!(
        host.ask(serde_json::json!({"type": "unlock-prompt"}))["type"],
        "unlock-prompt"
    );
    drop(enroll_lines.next().unwrap().unwrap());
    assert!(wait(&mut enroll_child, Duration::from_secs(30)).success());
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello", "profile": profile}))["status"],
        "ready"
    );

    // Start `deadbolt debug approve` for the single-use sign-in card, then invoke `deadbolt browser-fill`.
    let (mut approve_child, mut approve_lines) = start_approver(&a, false, 0);
    let fill_child = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--match",
            "alex",
            "--purpose",
            "check balance",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // `browser-host` pushes `Body::Login` (`step: "preflight"`) once its watcher connects.
    let preflight = host.login_push(|msg| msg["login"]["step"] == "preflight");
    let req_id = preflight["login"]["request"].as_str().unwrap().to_string();
    let conn = preflight["login"]["conn"].as_u64().unwrap();
    let ack = host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": {
            "kind": "candidates",
            "conn": conn,
            "candidates": [{ "tab": 11, "document": "doc-11", "state": "ready" }],
        }
    }));
    assert_eq!(ack["type"], "login-report", "{ack}");

    // Approval card arrives at `debug approve` and is approved once; `browser-host` pushes `step: "go"`.
    let card: serde_json::Value =
        serde_json::from_str(&approve_lines.next().unwrap().unwrap()).unwrap();
    assert!(wait(&mut approve_child, Duration::from_secs(30)).success());
    assert_eq!(card["confirm"]["allow"], "Sign in", "{card}");
    assert!(
        card["purpose"].as_str().unwrap().contains("check balance"),
        "{card}"
    );

    let go = host.login_push(|msg| msg["login"]["step"] == "go");
    assert_eq!(go["login"]["request"], req_id);
    assert_eq!(go["login"]["tab"], 11);
    assert_eq!(go["login"]["document"], "doc-11");

    // Report `submitted`, settling `browser-fill` without `--wait`, then `signed_in` for `browser-fill-status --wait`.
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": { "kind": "status", "state": "submitted" }
    }));
    let fill_out = fill_child.wait_with_output().unwrap();
    assert!(fill_out.status.success(), "{fill_out:?}");
    let fill_text = String::from_utf8(fill_out.stdout).unwrap();
    for secret_or_meta in [
        "top-secret-pw",
        "JBSWY3DPEHPK3PXP",
        "Acme Brokerage",
        "alex@acme.test",
    ] {
        assert!(
            !fill_text.contains(secret_or_meta),
            "leaked {secret_or_meta} in {fill_text}"
        );
    }
    let fill_json: serde_json::Value = serde_json::from_str(&fill_text).unwrap();
    assert_eq!(fill_json["request"], req_id);
    assert_eq!(fill_json["state"], "submitted");

    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": { "kind": "status", "state": "signed_in" }
    }));
    let status_text = a.run(&["browser-fill-status", &req_id, "--wait", "--json"]);
    let status_json: serde_json::Value = serde_json::from_str(&status_text).unwrap();
    assert_eq!(status_json["state"], "signed_in");

    // Background (`hidden`) candidate on `https://www.acme.test` (where saved URL is
    // `https://acme.test/login` or a sibling subdomain): raises the card with `www.`
    // stripped, `username` + `open_tab` populated on the app card, and zero leakage
    // to the CLI caller.
    let (mut bg_approve, mut bg_lines) = start_approver(&a, false, 0);
    let bg_fill = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://www.acme.test",
            "--purpose",
            "open background dashboard",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bg_pre = host.login_push(|msg| msg["login"]["step"] == "preflight");
    let bg_req = bg_pre["login"]["request"].as_str().unwrap().to_string();
    let bg_conn = bg_pre["login"]["conn"].as_u64().unwrap();
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": bg_req,
        "report": {
            "kind": "candidates",
            "conn": bg_conn,
            "candidates": [{ "tab": 22, "document": "doc-bg-22", "state": "hidden" }],
        }
    }));
    let bg_card: serde_json::Value =
        serde_json::from_str(&bg_lines.next().unwrap().unwrap()).unwrap();
    assert!(wait(&mut bg_approve, Duration::from_secs(30)).success());
    assert_eq!(
        bg_card["confirm"]["title"], "Sign in to acme.test",
        "{bg_card}"
    );
    assert_eq!(
        bg_card["confirm"]["username"], "alex@acme.test",
        "{bg_card}"
    );
    assert_eq!(bg_card["confirm"]["open_tab"], bg_req, "{bg_card}");
    let bg_go =
        host.login_push(|msg| msg["login"]["step"] == "go" && msg["login"]["request"] == bg_req);
    assert_eq!(bg_go["login"]["tab"], 22);
    assert_eq!(bg_go["login"]["document"], "doc-bg-22");
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": bg_req,
        "report": { "kind": "status", "state": "signed_in" }
    }));
    let bg_out = bg_fill.wait_with_output().unwrap();
    assert!(bg_out.status.success(), "{bg_out:?}");
    let bg_stdout = String::from_utf8(bg_out.stdout).unwrap();
    for secret_or_meta in ["top-secret-pw", "Acme Brokerage", "alex@acme.test"] {
        assert!(
            !bg_stdout.contains(secret_or_meta),
            "leaked {secret_or_meta} in {bg_stdout}"
        );
    }
    let bg_json: serde_json::Value = serde_json::from_str(&bg_stdout).unwrap();
    assert_eq!(bg_json["state"], "signed_in");
    host.close();
}
#[test]
fn browser_fill_multi_login_picker_chooses_second_login_with_zero_caller_leak() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    a.run(&["init", "work"]);
    new(
        &a,
        &[
            "login",
            "--name",
            "Acme Personal",
            "username=personal@acme.test",
            "url=https://acme.test/login",
            "password=pw-personal-secret",
        ],
    );
    a.run(&[
        "--vault",
        "work",
        "new",
        "login",
        "--name",
        "Acme Work",
        "username=work@acme.test",
        "url=https://acme.test/login",
        "password=pw-work-secret",
    ]);

    let profile = "5e".repeat(32);
    let mut host = Host::start_profiled(&a);
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello", "profile": profile}))["enroll"],
        true
    );
    let (mut enroll_child, mut enroll_lines) = start_approver(&a, false, 0);
    assert_eq!(
        host.ask(serde_json::json!({"type": "unlock-prompt"}))["type"],
        "unlock-prompt"
    );
    drop(enroll_lines.next().unwrap().unwrap());
    assert!(wait(&mut enroll_child, Duration::from_secs(30)).success());
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello", "profile": profile}))["status"],
        "ready"
    );

    // Choose candidate index 1 on the multi-login picker card without passing `--item` or `--match`.
    let (mut approve_child, mut approve_lines) = start_approver(&a, false, 1);
    let fill_child = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--purpose",
            "release build",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let preflight = host.login_push(|msg| msg["login"]["step"] == "preflight");
    let req_id = preflight["login"]["request"].as_str().unwrap().to_string();
    let conn = preflight["login"]["conn"].as_u64().unwrap();
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": {
            "kind": "candidates",
            "conn": conn,
            "candidates": [{ "tab": 7, "document": "doc-7", "state": "ready" }],
        }
    }));

    let card: serde_json::Value =
        serde_json::from_str(&approve_lines.next().unwrap().unwrap()).unwrap();
    assert!(wait(&mut approve_child, Duration::from_secs(30)).success());
    let cands = card["candidates"].as_array().expect("picker candidates");
    assert_eq!(cands.len(), 2, "{card}");
    let chosen_target = &cands[1]["target"];
    let expected_login = format!(
        "{}:{}",
        chosen_target["vault"].as_str().unwrap(),
        chosen_target["item_id"].as_str().unwrap()
    );

    let go = host.login_push(|msg| msg["login"]["step"] == "go");
    assert_eq!(go["login"]["login"].as_str(), Some(expected_login.as_str()));

    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": { "kind": "status", "state": "signed_in" }
    }));
    let fill_out = fill_child.wait_with_output().unwrap();
    assert!(fill_out.status.success(), "{fill_out:?}");
    let fill_text = String::from_utf8(fill_out.stdout).unwrap();
    for secret_or_meta in [
        "Acme Personal",
        "Acme Work",
        "personal@acme.test",
        "work@acme.test",
        "pw-personal-secret",
        "pw-work-secret",
        &expected_login,
    ] {
        assert!(
            !fill_text.contains(secret_or_meta),
            "leaked {secret_or_meta} in {fill_text}"
        );
    }
    let fill_json: serde_json::Value = serde_json::from_str(&fill_text).unwrap();
    assert_eq!(fill_json["state"], "signed_in");

    // Denying the multi-login picker card exits with code 4 (`reason: "denied"`).
    let (mut deny_child, mut deny_lines) = start_approver(&a, true, 0);
    let denied_fill = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--purpose",
            "deny multi-login",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let preflight2 = host.login_push(|msg| msg["login"]["step"] == "preflight");
    let req_id2 = preflight2["login"]["request"].as_str().unwrap().to_string();
    let conn2 = preflight2["login"]["conn"].as_u64().unwrap();
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id2,
        "report": {
            "kind": "candidates",
            "conn": conn2,
            "candidates": [{ "tab": 7, "document": "doc-8", "state": "ready" }],
        }
    }));
    drop(deny_lines.next().unwrap().unwrap());
    assert!(wait(&mut deny_child, Duration::from_secs(30)).success());
    let denied_out = denied_fill.wait_with_output().unwrap();
    assert_eq!(denied_out.status.code(), Some(4), "{denied_out:?}");
    let denied_json: serde_json::Value = serde_json::from_slice(&denied_out.stdout).unwrap();
    assert_eq!(denied_json["state"], "refused");
    assert_eq!(denied_json["reason"], "denied");
    host.close();
}

#[test]
fn locked_browser_fill_and_fuzzy_ask_prompt_unlock_then_proceed_and_enforce_no_ui_and_cooldown() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "--name",
            "Acme Vault Login",
            "username=alex@acme.test",
            "url=https://acme.test/login",
            "password=top-secret-pw",
        ],
    );
    a.run(&[
        "new",
        "api",
        "--name",
        "OpenAI Prod",
        "credential=sk-locked-fuzzy-token",
    ]);

    let profile = "6f".repeat(32);
    let mut host = Host::start_profiled(&a);
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello", "profile": profile}))["enroll"],
        true
    );
    let (mut enroll_child, mut enroll_lines) = start_approver(&a, false, 0);
    assert_eq!(
        host.ask(serde_json::json!({"type": "unlock-prompt"}))["type"],
        "unlock-prompt"
    );
    drop(enroll_lines.next().unwrap().unwrap());
    assert!(wait(&mut enroll_child, Duration::from_secs(30)).success());
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello", "profile": profile}))["status"],
        "ready"
    );

    a.run(&["lock"]);

    // 1. With an app watcher attached, `DEADBOLT_NO_UI=1` still fails fast with `locked` (exit 3)
    //    for both `browser-fill` and `deadbolt ask --match` without prompting the watcher.
    let (mut approve_child, mut approve_lines) = start_approver(&a, false, 0);
    let no_ui_fill = a.output(
        a.cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--purpose",
            "headless opt-out",
            "--json",
        ])
        .env("DEADBOLT_NO_UI", "1"),
    );
    assert_eq!(no_ui_fill.status.code(), Some(3), "{no_ui_fill:?}");
    let no_ui_json: serde_json::Value = serde_json::from_slice(&no_ui_fill.stdout).unwrap();
    assert_eq!(no_ui_json["reason"], "locked");

    let no_ui_ask = a.output(
        a.cmd(&[
            "ask",
            "--service",
            "openai",
            "--match",
            "OpenAI",
            "--for",
            "headless ask",
            "--",
            "true",
        ])
        .env("DEADBOLT_NO_UI", "1"),
    );
    assert_eq!(no_ui_ask.status.code(), Some(3), "{no_ui_ask:?}");

    // 2. Normal `browser-fill` while locked sends `Unlock to sign in to acme.test` (leaking zero
    //    vault metadata), waits for `deadbolt unlock`, automatically preflights the browser tab,
    //    updates the card to `Sign in to acme.test`, and fills the login.
    let fill_child = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--purpose",
            "sign in after unlock",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let locked_card_raw = approve_lines.next().unwrap().unwrap();
    for secret_meta in ["Acme Vault Login", "alex@acme.test", "top-secret-pw"] {
        assert!(
            !locked_card_raw.contains(secret_meta),
            "locked prompt leaked {secret_meta}: {locked_card_raw}"
        );
    }
    let locked_card: serde_json::Value = serde_json::from_str(&locked_card_raw).unwrap();
    assert_eq!(
        locked_card["confirm"]["title"],
        "Unlock to sign in to acme.test"
    );

    a.run(&["unlock"]);

    let preflight = host.login_push(|msg| msg["login"]["step"] == "preflight");
    let req_id = preflight["login"]["request"].as_str().unwrap().to_string();
    let conn = preflight["login"]["conn"].as_u64().unwrap();
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": {
            "kind": "candidates",
            "conn": conn,
            "candidates": [{ "tab": 5, "document": "doc-unlock-5", "state": "ready" }],
        }
    }));

    let unlocked_card: serde_json::Value =
        serde_json::from_str(&approve_lines.next().unwrap().unwrap()).unwrap();
    assert!(wait(&mut approve_child, Duration::from_secs(30)).success());
    assert_eq!(unlocked_card["id"], locked_card["id"]);
    assert_eq!(unlocked_card["confirm"]["title"], "Sign in to acme.test");

    let go = host.login_push(|msg| msg["login"]["step"] == "go");
    assert_eq!(go["login"]["request"], req_id);
    host.ask(serde_json::json!({
        "type": "login-report",
        "request": req_id,
        "report": { "kind": "status", "state": "signed_in" }
    }));
    let fill_out = fill_child.wait_with_output().unwrap();
    assert!(fill_out.status.success(), "{fill_out:?}");
    let fill_json: serde_json::Value = serde_json::from_slice(&fill_out.stdout).unwrap();
    assert_eq!(fill_json["state"], "signed_in");

    // 3. Fuzzy `deadbolt ask --match` while locked also prompts unlock, then ranks candidates
    //    after unlock and runs the brokered command.
    a.run(&["lock"]);
    let (mut fuzzy_approver, mut fuzzy_lines) = start_approver(&a, false, 0);
    let ask_child = a
        .cmd(&[
            "ask",
            "--service",
            "openai",
            "--match",
            "OpenAI",
            "--for",
            "fuzzy after unlock",
            "--",
            "sh",
            "-c",
            "test -n \"$OPENAI_API_KEY\" && test \"$OPENAI_API_KEY\" != \"sk-locked-fuzzy-token\"",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let fuzzy_locked_raw = fuzzy_lines.next().unwrap().unwrap();
    assert!(!fuzzy_locked_raw.contains("OpenAI Prod"));
    a.run(&["unlock"]);
    let fuzzy_unlocked: serde_json::Value =
        serde_json::from_str(&fuzzy_lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(fuzzy_unlocked["candidates"][0]["title"], "OpenAI Prod");
    assert!(wait(&mut fuzzy_approver, Duration::from_secs(30)).success());
    let ask_out = ask_child.wait_with_output().unwrap();
    assert!(ask_out.status.success(), "{ask_out:?}");

    // 4. Denying `browser-fill` while locked exits with code 4 (`reason: "denied"`) and blocks
    //    immediate retries under the 60s denial cooldown.
    a.run(&["lock"]);
    let (mut deny_child, mut deny_lines) = start_approver(&a, true, 0);
    let denied_spawn = a
        .cmd(&[
            "browser-fill",
            "--origin",
            "https://acme.test",
            "--purpose",
            "denied while locked",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(deny_lines.next().unwrap().unwrap());
    assert!(wait(&mut deny_child, Duration::from_secs(30)).success());
    let denied_out = denied_spawn.wait_with_output().unwrap();
    assert_eq!(denied_out.status.code(), Some(4), "{denied_out:?}");
    let denied_json: serde_json::Value = serde_json::from_slice(&denied_out.stdout).unwrap();
    assert_eq!(denied_json["reason"], "denied");

    let cooled_out = a.output(&mut a.cmd(&[
        "browser-fill",
        "--origin",
        "https://acme.test",
        "--purpose",
        "retry in cooldown",
        "--json",
    ]));
    assert_eq!(cooled_out.status.code(), Some(4), "{cooled_out:?}");
    let cooled_json: serde_json::Value = serde_json::from_slice(&cooled_out.stdout).unwrap();
    assert_eq!(cooled_json["reason"], "denied");
    host.close();
}
