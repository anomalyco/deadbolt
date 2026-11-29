//! The native messaging host's passkey messages (see docs/autofill.md).
//! A registration or sign-in waits on Touch ID, so it runs beside other
//! requests and answers when done; `passkey-cancel` (the page navigated or
//! aborted) stops it, which hangs up on the daemon and dismisses the prompt.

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
    Body, Bucket, Code, Envelope, Refusal, call, encode, format_ref, parse_ref, unexpected,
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

pub fn create_command(create: PasskeyCreate) -> Result<Command, Refusal> {
    check_page(&create.origin, create.rp_id.as_deref())?;
    at_most("challenge", &create.challenge, MAX_CHALLENGE)?;
    at_most("user.id", &create.user.id, MAX_USER_ID)?;
    if create.user.name.len() > MAX_USER_NAME * 4 {
        return Err(Refusal::bad("user.name is too long"));
    }
    if create.user.display_name.len() > MAX_USER_NAME * 4 {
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
            passkey: format_ref(&passkey),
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
}

impl Ceremonies {
    pub fn new(now: Instant) -> Self {
        Self {
            running: HashMap::new(),
            bucket: Bucket::new(CEREMONIES, now),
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
        let task = tokio::spawn(deadbolt_client::telemetry::scope(ctx, async move {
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
        let mut ceremonies = Ceremonies::new(Instant::now());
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
