//! The native messaging host's passkey messages (see docs/autofill.md).
//! A registration or sign-in waits on Touch ID, so it runs beside other
//! requests and answers when done; `passkey-cancel` (the page navigated or
//! aborted) stops it, which hangs up on the daemon and dismisses the prompt.

use deadbolt_core::passkeys::user_text;
use deadbolt_proto::{browser::CredentialSignal, daemon::FieldInput};

use std::collections::HashMap;
use std::time::{Duration, Instant};

use deadbolt_proto::browser::{
    PasskeyAssertion, PasskeyCancel, PasskeyCreate, PasskeyCreated, PasskeyGet, PasskeyList,
    Passkeys,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use super::host::{
    Body, Bucket, Code, Envelope, InFlight, Refusal, call, encode, parse_ref, unexpected,
};
use crate::paths::Paths;
use crate::protocol::{Command, Reply, Secret};

/// Ceremonies a user starts from Deadbolt's own prompt: a burst, then one a
/// second.
pub const CEREMONIES: (u32, Duration) = (10, Duration::from_secs(1));
/// Ceremonies waiting at once; each holds a Touch ID prompt or is about to.
const MAX_PENDING: usize = 4;
/// Every page's passkey calls list first, before anyone is asked: a burst,
/// then four a second. The extension also limits each page.
pub const LISTS: (u32, Duration) = (20, Duration::from_millis(250));

const MAX_ORIGIN: usize = 2048;
const MAX_RP_ID: usize = 253;
/// Base64url of 1024 bytes.
const MAX_CHALLENGE: usize = 1366;
/// Base64url of 64 bytes.
const MAX_USER_ID: usize = (deadbolt_core::webauthn::MAX_USER_HANDLE * 4).div_ceil(3);
use deadbolt_core::passkeys::MAX_USER_NAME;
/// A user's name or display name, in UTF-8 bytes: up to four per character
/// of the vault's limit, as the extension allows.
const MAX_USER_NAME_BYTES: usize = MAX_USER_NAME * 4;
/// Base64url of 1023 bytes, WebAuthn's longest credential id.
const MAX_CREDENTIAL_ID: usize = 1364;
const MAX_EXCLUDE: usize = 64;
/// The vault passphrase a page's prompt typed here; the daemon checks it.
const MAX_PASSPHRASE: usize = 1024;

fn at_most(what: &str, value: &str, max: usize) -> Result<(), Refusal> {
    if value.is_empty() || value.len() > max {
        return Err(Refusal::bad(format!("{what} is 1 to {max} bytes")));
    }
    Ok(())
}

fn check_page(origin: &str, rp_id: Option<&str>) -> Result<(), Refusal> {
    at_most("origin", origin, MAX_ORIGIN)?;
    if let Some(rp_id) = rp_id {
        at_most("rpId", rp_id, MAX_RP_ID)?;
    }
    Ok(())
}

/// The vault passphrase, when the extension sent one: never empty, never
/// huge, and never anything this host keeps.
fn check_passphrase(passphrase: Option<Secret>) -> Result<Option<Secret>, Refusal> {
    match &passphrase {
        Some(secret) => {
            at_most("passphrase", secret.expose(), MAX_PASSPHRASE)?;
            Ok(passphrase)
        }
        None => Ok(None),
    }
}

pub async fn list(paths: &Paths, list: PasskeyList) -> Result<Body, Refusal> {
    check_page(&list.origin, list.rp_id.as_deref())?;
    let Reply::Passkeys {
        rp_id,
        passkeys,
        can_verify,
        can_verify_passphrase,
    } = call(
        paths,
        Command::PasskeyList {
            origin: list.origin,
            rp_id: list.rp_id,
        },
    )
    .await?
    else {
        return Err(unexpected("passkey-list"));
    };
    Ok(Body::Passkeys(Passkeys {
        rp_id,
        can_verify,
        can_verify_passphrase,
        passkeys: passkeys.into_iter().map(Into::into).collect(),
    }))
}

/// A signal's shape, checked before anything reaches the daemon: its rpId.
fn check_signal(signal: &CredentialSignal) -> Result<&str, Refusal> {
    use deadbolt_core::webauthn;
    Ok(match signal {
        CredentialSignal::Unknown {
            rp_id,
            credential_id,
        } => {
            at_most("credentialId", credential_id, MAX_CREDENTIAL_ID)?;
            webauthn::unb64(credential_id).map_err(|_| Refusal::bad("invalid credentialId"))?;
            rp_id
        }
        CredentialSignal::Accepted {
            rp_id,
            user_id,
            all_accepted_credential_ids,
        } => {
            webauthn::user_handle(user_id).map_err(|_| Refusal::bad("invalid userId"))?;
            if all_accepted_credential_ids.len() > MAX_EXCLUDE {
                return Err(Refusal::bad("too many accepted credentials"));
            }
            for id in all_accepted_credential_ids {
                at_most("credentialId", id, MAX_CREDENTIAL_ID)?;
                webauthn::unb64(id).map_err(|_| Refusal::bad("invalid credentialId"))?;
            }
            rp_id
        }
        CredentialSignal::Details {
            rp_id,
            user_id,
            name,
            display_name,
        } => {
            webauthn::user_handle(user_id).map_err(|_| Refusal::bad("invalid userId"))?;
            if name.len() > MAX_USER_NAME_BYTES || display_name.len() > MAX_USER_NAME_BYTES {
                return Err(Refusal::bad("user details are too long"));
            }
            rp_id
        }
    })
}

/// Signals are advisory. Keep rejected credentials, including previously used
/// ones, and mark them for inspection instead of deleting on a site's say-so.
pub async fn signal(
    paths: &Paths,
    origin: &str,
    signal: CredentialSignal,
) -> Result<Body, Refusal> {
    let rp = check_signal(&signal)?;
    check_page(origin, Some(rp))?;
    let rp = deadbolt_core::passkeys::rp_id(origin, Some(rp))
        .map_err(|_| Refusal::bad("this relying party ID isn't this site's"))?;
    let Reply::Passkeys { passkeys, .. } = call(
        paths,
        Command::PasskeyList {
            origin: origin.into(),
            rp_id: Some(rp.clone()),
        },
    )
    .await?
    else {
        return Err(unexpected("passkey-list"));
    };
    for key in passkeys {
        if let CredentialSignal::Unknown { credential_id, .. } = &signal
            && &key.credential_id != credential_id
        {
            continue;
        }
        let target = key.passkey;
        let item = match call(
            paths,
            Command::ItemGet {
                vault: Some(target.vault.clone()),
                query: vec![target.item.clone()],
                otp: false,
                ssh_private: false,
                files: Vec::new(),
                deleted: false,
            },
        )
        .await
        {
            Ok(Reply::Item { item }) => item,
            Err(error) if error.is_not_found() => continue,
            Err(error) => return Err(error),
            _ => return Err(unexpected("item-get")),
        };
        let value = |name: &str| {
            item.fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.value.as_str())
        };
        // Re-read the identity before writing any metadata.
        if item.kind != "passkey"
            || value("rp-id") != Some(rp.as_str())
            || value("credential-id") != Some(key.credential_id.as_str())
        {
            continue;
        }
        let Some((mut fields, mut unset)) =
            signal_fields(&signal, &key.credential_id, value("user-handle"))
        else {
            continue;
        };
        fields.retain(|field| value(&field.name) != Some(field.value.as_str()));
        unset.retain(|name| value(name).is_some());
        if fields.is_empty() && unset.is_empty() {
            continue;
        }
        // Existing item mutation protocol: no new daemon wire command.
        match call(
            paths,
            Command::ItemSet {
                vault: Some(target.vault),
                query: vec![target.item],
                fields,
                name: None,
                unset,
                favorite: None,
                add_tags: Vec::new(),
                remove_tags: Vec::new(),
            },
        )
        .await
        {
            Err(error) if error.is_not_found() => continue,
            Err(error) => return Err(error),
            Ok(_) => {}
        }
    }
    Ok(Body::PasskeySignal)
}

/// Advisory reconciliation never returns a delete or key-material update.
fn signal_fields(
    signal: &CredentialSignal,
    credential_id: &str,
    user_handle: Option<&str>,
) -> Option<(Vec<FieldInput>, Vec<String>)> {
    let mut fields = Vec::new();
    let mut unset = Vec::new();
    let mut set = |name: &str, value: String| {
        fields.push(FieldInput {
            name: name.into(),
            kind: Some("text".into()),
            value,
        })
    };
    match signal {
        CredentialSignal::Unknown { .. } => set("rp-unknown", "1".into()),
        CredentialSignal::Accepted {
            user_id,
            all_accepted_credential_ids,
            ..
        } => {
            if user_handle != Some(user_id.as_str()) {
                return None;
            }
            if all_accepted_credential_ids
                .iter()
                .any(|id| id == credential_id)
            {
                unset.extend(["unconfirmed".into(), "rp-unknown".into()]);
            } else {
                set("rp-unknown", "1".into());
            }
        }
        CredentialSignal::Details {
            user_id,
            name,
            display_name,
            ..
        } => {
            if user_handle != Some(user_id.as_str()) {
                return None;
            }
            for (field, raw) in [("username", name), ("display-name", display_name)] {
                let text = user_text(raw);
                if text.is_empty() {
                    unset.push(field.into());
                } else {
                    set(field, text);
                }
            }
        }
    }
    Some((fields, unset))
}

pub fn create_command(create: PasskeyCreate) -> Result<Command, Refusal> {
    check_page(&create.origin, create.rp_id.as_deref())?;
    at_most("challenge", &create.challenge, MAX_CHALLENGE)?;
    at_most("user.id", &create.user.id, MAX_USER_ID)?;
    if create.user.name.len() > MAX_USER_NAME_BYTES {
        return Err(Refusal::bad("user.name is too long"));
    }
    if create.user.display_name.len() > MAX_USER_NAME_BYTES {
        return Err(Refusal::bad("user.displayName is too long"));
    }
    if create.exclude.len() > MAX_EXCLUDE {
        return Err(Refusal::bad(format!(
            "exclude names at most {MAX_EXCLUDE} credentials"
        )));
    }
    for id in &create.exclude {
        at_most("a credential id", id, MAX_CREDENTIAL_ID)?;
    }
    Ok(Command::PasskeyCreate {
        origin: create.origin,
        rp_id: create.rp_id,
        challenge: create.challenge,
        user_id: create.user.id,
        user_name: create.user.name,
        user_display_name: create.user.display_name,
        exclude: create.exclude,
        verify: create.user_verification,
        passphrase: check_passphrase(create.passphrase)?,
    })
}

pub fn get_command(get: PasskeyGet) -> Result<Command, Refusal> {
    check_page(&get.origin, get.rp_id.as_deref())?;
    at_most("challenge", &get.challenge, MAX_CHALLENGE)?;
    Ok(Command::PasskeyGet {
        origin: get.origin,
        rp_id: get.rp_id,
        passkey: parse_ref(&get.passkey)?,
        challenge: get.challenge,
        verify: get.user_verification,
        passphrase: check_passphrase(get.passphrase)?,
    })
}

async fn ceremony(paths: &Paths, command: Command) -> Result<Body, Refusal> {
    match call(paths, command).await? {
        Reply::PasskeyCreated {
            passkey,
            credential_id,
            client_data_json,
            attestation_object,
            authenticator_data,
            public_key,
            verified,
        } => Ok(Body::PasskeyCreated(PasskeyCreated {
            passkey: passkey.to_string(),
            credential_id,
            client_data_json,
            attestation_object,
            authenticator_data,
            public_key,
            verified,
        })),
        Reply::PasskeyAssertion {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
            verified,
        } => Ok(Body::PasskeyAssertion(PasskeyAssertion {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
            verified,
        })),
        _ => Err(unexpected("passkey-ceremony")),
    }
}

/// The ceremonies running for one connection, by request id.
pub struct Ceremonies {
    running: HashMap<String, AbortHandle>,
    bucket: Bucket,
    /// Each ceremony counts as under way until it answers or is aborted.
    in_flight: InFlight,
}

impl Ceremonies {
    pub fn new(now: Instant, in_flight: InFlight) -> Self {
        Self {
            running: HashMap::new(),
            bucket: Bucket::new(CEREMONIES, now),
            in_flight,
        }
    }

    /// Starts a registration (`create`) or sign-in, answering `id` on
    /// `frames` when it's done; refused at once if it's malformed or too
    /// many run.
    pub fn start(
        &mut self,
        paths: &Paths,
        id: Value,
        request: Result<Command, Refusal>,
        frames: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    ) -> Result<(), Refusal> {
        let command = request?;
        self.running.retain(|_, task| !task.is_finished());
        let key = id.to_string();
        if self.running.contains_key(&key) {
            return Err(Refusal::bad("a passkey request with this id is running"));
        }
        if self.running.len() >= MAX_PENDING || !self.bucket.take(Instant::now()) {
            return Err(Refusal::slow_down());
        }
        let paths = paths.clone();
        let frames = frames.clone();
        // The connection's span carries into the task, so the ceremony's
        // daemon request joins its trace.
        let ctx = deadbolt_client::telemetry::current();
        let under_way = self.in_flight.enter();
        let task = tokio::spawn(deadbolt_client::telemetry::scope(ctx, async move {
            let _under_way = under_way;
            let body = ceremony(&paths, command)
                .await
                .unwrap_or_else(Refusal::body);
            let envelope = Envelope { id: Some(id), body };
            if let Ok(frame) = encode(&envelope) {
                drop(frames.send(frame).await);
            }
        }));
        self.running.insert(key, task.abort_handle());
        Ok(())
    }

    /// Stops the ceremony `cancel` names, which then answers that it was
    /// cancelled. Whether one was running.
    pub async fn cancel(
        &mut self,
        cancel: PasskeyCancel,
        frames: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    ) -> Body {
        let found = match self.running.remove(&cancel.request.to_string()) {
            Some(task) if !task.is_finished() => {
                task.abort();
                let envelope = Envelope {
                    id: Some(cancel.request),
                    body: Body::Error {
                        code: Code::Cancelled,
                        message: "the passkey request was cancelled".into(),
                    },
                };
                if let Ok(frame) = encode(&envelope) {
                    drop(frames.send(frame).await);
                }
                true
            }
            _ => false,
        };
        Body::PasskeyCancelled { found }
    }
}

impl Drop for Ceremonies {
    /// The connection is gone (Deadbolt stopping, the browser closing it), so
    /// nothing left of it may reach the daemon or hold a Touch ID prompt: every
    /// ceremony still running is aborted here, at once, not when it answers.
    fn drop(&mut self) {
        for task in self.running.values() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Verify;

    fn create(json: Value) -> Result<Command, Refusal> {
        create_command(serde_json::from_value(json).unwrap())
    }

    #[test]
    fn passkey_signals_are_account_bound_and_never_delete_keys() {
        let accepted = CredentialSignal::Accepted {
            rp_id: "example.com".into(),
            user_id: "dXNlcg".into(),
            all_accepted_credential_ids: vec!["Y3JlZA".into()],
        };
        assert!(signal_fields(&accepted, "Y3JlZA", Some("b3RoZXI")).is_none());
        let (fields, unset) = signal_fields(&accepted, "Y3JlZA", Some("dXNlcg")).unwrap();
        assert!(fields.is_empty());
        assert_eq!(unset, ["unconfirmed", "rp-unknown"]);
        let (fields, unset) = signal_fields(&accepted, "b3RoZXI", Some("dXNlcg")).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "rp-unknown");
        assert!(unset.is_empty());
        let unknown = CredentialSignal::Unknown {
            rp_id: "example.com".into(),
            credential_id: "Y3JlZA".into(),
        };
        let (fields, unset) = signal_fields(&unknown, "Y3JlZA", None).unwrap();
        assert_eq!(fields[0].name, "rp-unknown");
        assert!(unset.is_empty());
        let details = CredentialSignal::Details {
            rp_id: "example.com".into(),
            user_id: "dXNlcg".into(),
            name: "Alex".into(),
            display_name: "Alex Example".into(),
        };
        assert!(signal_fields(&details, "Y3JlZA", Some("b3RoZXI")).is_none());
        let (fields, unset) = signal_fields(&details, "Y3JlZA", Some("dXNlcg")).unwrap();
        assert_eq!(
            fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["username", "display-name"]
        );
        assert!(unset.is_empty());
        let empty = CredentialSignal::Details {
            rp_id: "example.com".into(),
            user_id: "dXNlcg".into(),
            name: "\u{202e}\n".into(),
            display_name: "".into(),
        };
        let (fields, unset) = signal_fields(&empty, "Y3JlZA", Some("dXNlcg")).unwrap();
        assert!(fields.is_empty());
        assert_eq!(unset, ["username", "display-name"]);
    }

    #[test]
    fn signal_detail_limits_are_utf8_bytes_for_both_names() {
        let details = |name: String, display_name: String| CredentialSignal::Details {
            rp_id: "example.com".into(),
            user_id: "YQ".into(),
            name,
            display_name,
        };
        // 1024 bytes, as the extension and a registration allow.
        let most = "é".repeat(512);
        assert_eq!(most.len(), MAX_USER_NAME_BYTES);
        assert!(check_signal(&details(most.clone(), most.clone())).is_ok());
        let over = format!("{most}a");
        for signal in [
            details(over.clone(), String::new()),
            details(String::new(), over.clone()),
        ] {
            let Err(error) = check_signal(&signal) else {
                panic!("oversized user details must be refused");
            };
            assert!(matches!(
                error.body(),
                Body::Error {
                    code: Code::BadRequest,
                    ..
                }
            ));
        }
    }

    #[test]
    fn requests_are_checked_for_shape() {
        let ok = serde_json::json!({
            "origin": "https://example.com", "rpId": "example.com",
            "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "user": {"id": "YWxleA", "name": "alex"},
            "exclude": [], "userVerification": "preferred",
        });
        let Ok(Command::PasskeyCreate { verify, .. }) = create(ok.clone()) else {
            panic!("a valid registration");
        };
        assert_eq!(verify, Verify::Preferred);
        for (field, value) in [
            ("origin", Value::from("")),
            ("rpId", Value::from("a".repeat(300))),
            ("challenge", Value::from("A".repeat(2000))),
            ("exclude", Value::from(vec!["AAAA"; 65])),
        ] {
            let mut bad = ok.clone();
            bad[field] = value;
            assert!(create(bad).is_err(), "{field}");
        }
        let mut bad = ok.clone();
        bad["user"]["id"] = "A".repeat(100).into();
        assert!(create(bad).is_err());
        // A passphrase is the vault's: not empty, and bounded like a page's
        // other fields.
        let with = |passphrase: Value| {
            let mut json = ok.clone();
            json["passphrase"] = passphrase;
            create(json)
        };
        assert!(matches!(
            with(Value::from("hunter22")),
            Ok(Command::PasskeyCreate {
                passphrase: Some(_),
                ..
            })
        ));
        assert!(with(Value::from("")).is_err());
        assert!(with(Value::from("a".repeat(MAX_PASSPHRASE))).is_ok());
        assert!(with(Value::from("a".repeat(MAX_PASSPHRASE + 1))).is_err());
        let mut bad = ok;
        bad["userVerification"] = "always".into();
        assert!(serde_json::from_value::<PasskeyCreate>(bad).is_err());

        let get: PasskeyGet = serde_json::from_value(serde_json::json!({
            "origin": "https://example.com", "ref": "not a ref",
            "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "userVerification": "required",
        }))
        .unwrap();
        assert!(get_command(get).is_err());
        let valid = serde_json::json!({
            "origin": "https://example.com",
            "ref": format!("{}:{}", "a".repeat(64), "b".repeat(32)),
            "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "userVerification": "required",
            "passphrase": "hunter22",
        });
        let get: PasskeyGet = serde_json::from_value(valid).unwrap();
        assert!(matches!(
            get_command(get),
            Ok(Command::PasskeyGet {
                passphrase: Some(_),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn a_connection_that_goes_away_aborts_its_ceremonies() {
        let mut ceremonies = Ceremonies::new(Instant::now(), InFlight::default());
        // A ceremony waiting on the user at Touch ID, as one does.
        let task = tokio::spawn(std::future::pending::<()>());
        ceremonies
            .running
            .insert("7".to_string(), task.abort_handle());
        assert!(!task.is_finished());
        drop(ceremonies);
        let done = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the ceremony is aborted, not left to answer");
        assert!(done.unwrap_err().is_cancelled());
    }
}
