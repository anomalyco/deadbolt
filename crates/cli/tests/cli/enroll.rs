//! Connecting a browser profile (`docs/autofill.md`, "Enrolled profiles"),
//! through the real daemon and `deadbolt browser-host`: a host that names
//! a profile gets vault data only once the person approved it, here by
//! `deadbolt debug approve` answering the app's card.

use super::*;

/// Answers the next `count` approval cards as the app would, once it's
/// watching.
struct Approver {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Approver {
    fn start(device: &Device, deny: bool) -> Self {
        let mut args = vec!["debug", "approve"];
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
        let first: serde_json::Value =
            serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(first["watching"], true, "{first}");
        Self { child, lines }
    }

    /// The card it answered, once it exits.
    fn card(mut self) -> serde_json::Value {
        let card = serde_json::from_str(&self.lines.next().unwrap().unwrap()).unwrap();
        assert!(wait(&mut self.child, Duration::from_secs(30)).success());
        card
    }
}

fn hello(host: &mut Host, profile: &str) -> serde_json::Value {
    let hello = host.ask(serde_json::json!({"type": "hello", "profile": profile}));
    assert_eq!(hello["type"], "hello", "{hello}");
    hello
}

#[test]
fn a_browser_profile_gets_logins_only_once_the_person_connects_it() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=alex@acme.test",
            "url=https://acme.test",
            "password=pw-1",
        ],
    );
    let list_request = serde_json::json!({"type": "list", "origin": "https://acme.test"});
    // A generator's rules read nothing of the vault: any profile, locked or not.
    let generate_check = serde_json::json!({"type": "generate-check", "origin": "https://acme.test", "maxLength": 16});

    // A new profile: unlocked, but it hears locked with `enroll`, and
    // gets nothing.
    let one = "1a".repeat(32);
    let mut host = Host::start_profiled(&a);
    let said = hello(&mut host, &one);
    assert_eq!(said["status"], "locked", "{said}");
    assert_eq!(said["enroll"], true, "{said}");
    assert_error(&host.ask(list_request.clone()), "not_enrolled");
    assert_eq!(host.ask(generate_check.clone())["type"], "generate-check");
    // A profile is one per connection.
    assert_error(
        &host.ask(serde_json::json!({"type": "hello", "profile": "2b".repeat(32)})),
        "bad_request",
    );

    // Its unlock row connects it, on the person's say.
    let approver = Approver::start(&a, false);
    let reply = host.ask(serde_json::json!({"type": "unlock-prompt"}));
    assert_eq!(reply["type"], "unlock-prompt", "{reply}");
    assert_eq!(reply["app"], false, "{reply}");
    let card = approver.card();
    assert!(card.to_string().contains("profile"), "{card}");
    assert_eq!(card["confirm"]["allow"], "Connect", "{card}");
    assert!(
        !card.to_string().contains(&one),
        "the card never shows the secret"
    );
    assert_eq!(hello(&mut host, &one)["status"], "ready");
    assert_eq!(
        list(&mut host, "https://acme.test")["accounts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    a.run(&["lock"]);
    assert_eq!(host.ask(generate_check.clone())["type"], "generate-check");
    assert_error(&host.ask(list_request.clone()), "locked");
    a.run(&["unlock"]);

    // Listed by an id that isn't its secret, and forgotten by it.
    let listed = a.run(&["browser", "profiles", "--json"]);
    let rows: Vec<serde_json::Value> = listed
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let [row] = rows.as_slice() else {
        panic!("{listed}");
    };
    assert!(!listed.contains(&one), "{listed}");
    a.run(&["browser", "forget", &row["id"].as_str().unwrap()[..8]]);
    assert_error(&host.ask(list_request.clone()), "not_enrolled");
    host.close();

    // Another profile the person turns down stays out.
    let mut host = Host::start_profiled(&a);
    assert_eq!(hello(&mut host, &"3c".repeat(32))["enroll"], true);
    let approver = Approver::start(&a, true);
    assert_error(
        &host.ask(serde_json::json!({"type": "unlock-prompt"})),
        "cancelled",
    );
    approver.card();
    assert_error(&host.ask(list_request.clone()), "not_enrolled");
    host.close();

    // An extension that names no profile gets nothing from the vault, and
    // hello says why; a generator's rules and unlocking still answer.
    let mut host = Host::start_profiled(&a);
    let said = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(said["status"], "unavailable", "{said}");
    assert!(
        said["detail"].as_str().unwrap().contains("Update"),
        "{said}"
    );
    assert_error(&host.ask(list_request.clone()), "not_enrolled");
    assert_eq!(host.ask(generate_check.clone())["type"], "generate-check");
    host.close();
}
