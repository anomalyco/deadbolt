//! Passkeys for pages: listing a relying party's, a registration, a
//! sign-in, and the advisory WebAuthn signals. The passphrase is how this
//! device verifies the user.

use anyhow::Result;
use deadbolt_core::passkeys::user_text;
use deadbolt_engine::{items, passkeys};
use deadbolt_proto::browser::{
    Body, CredentialSignal, Passkey, PasskeyAssertion, PasskeyCreate, PasskeyCreated, PasskeyGet,
    PasskeyList, Passkeys,
};
use deadbolt_proto::daemon::{ErrorCode, FieldInput, Secret, Verify};

use super::{
    Answer, MAX_CHALLENGE, MAX_CREDENTIAL_ID, MAX_EXCLUDE, MAX_USER_ID, MAX_USER_NAME_BYTES,
    Refusal, at_most, check_page, check_passphrase, parse_ref, take,
};
use crate::session::{Session, WallClock, lock};

impl Session {
    pub(super) fn passkey_list(&self, list: PasskeyList) -> Answer {
        check_page(&list.origin, list.rp_id.as_deref())?;
        take(&mut lock(&self.limits).passkeys)?;
        let (rp_id, found) =
            self.read(|s| passkeys::list(s, &list.origin, list.rp_id.as_deref()))?;
        Ok(Body::Passkeys(Passkeys {
            rp_id,
            can_verify: false,
            // The passphrase is how this device verifies the user.
            can_verify_passphrase: true,
            passkeys: found.into_iter().map(Passkey::from).collect(),
        }))
    }

    /// Advisory WebAuthn signals: never a delete, only marks for inspection.
    pub(super) fn passkey_signal(&self, origin: &str, signal: CredentialSignal) -> Answer {
        use deadbolt_core::webauthn;
        let rp = match &signal {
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
        };
        check_page(origin, Some(rp))?;
        take(&mut lock(&self.limits).passkeys)?;
        let rp = deadbolt_core::passkeys::rp_id(origin, Some(rp))
            .map_err(|_| Refusal::bad("this relying party ID isn't this site's"))?;
        self.with(|s| {
            let (_, keys) = passkeys::list(s, origin, Some(&rp))?;
            for key in keys {
                if let CredentialSignal::Unknown { credential_id, .. } = &signal
                    && &key.credential_id != credential_id
                {
                    continue;
                }
                let Ok((_, item)) = passkeys::find(s, &key.passkey, &rp) else {
                    continue;
                };
                let value = |name: &str| item.fields.get(name).map(|f| f.value.to_string());
                let Some((mut set, mut unset)) =
                    signal_fields(&signal, &key.credential_id, value("user-handle").as_deref())
                else {
                    continue;
                };
                set.retain(|field| value(&field.name).as_deref() != Some(field.value.as_str()));
                unset.retain(|name| value(name).is_some());
                if set.is_empty() && unset.is_empty() {
                    continue;
                }
                items::set(
                    s,
                    Some(&key.passkey.vault),
                    std::slice::from_ref(&key.passkey.item),
                    set,
                    None,
                    &unset,
                )?;
            }
            Ok(())
        })?;
        Ok(Body::PasskeySignal)
    }

    /// Verifies the user for a ceremony: the passphrase when given (and
    /// right), else unverified unless the site requires it.
    fn verify(&self, verify: Verify, passphrase: Option<&Secret>) -> Result<bool> {
        if verify == Verify::Discouraged {
            return Ok(false);
        }
        match passphrase {
            Some(passphrase) => {
                if self
                    .store
                    .verify_passphrase(passphrase.expose().as_bytes())?
                {
                    Ok(true)
                } else {
                    Err(deadbolt_engine::fail(
                        ErrorCode::WrongPassphrase,
                        "wrong passphrase",
                    ))
                }
            }
            None if verify == Verify::Required => Err(deadbolt_engine::fail(
                ErrorCode::Forbidden,
                "this site requires user verification: enter your passphrase",
            )),
            None => Ok(false),
        }
    }

    /// A passkey registration (`passkey-create`).
    pub fn passkey_create(&self, create: PasskeyCreate) -> Answer {
        check_page(&create.origin, create.rp_id.as_deref())?;
        at_most("challenge", &create.challenge, MAX_CHALLENGE)?;
        at_most("user.id", &create.user.id, MAX_USER_ID)?;
        if create.user.name.len() > MAX_USER_NAME_BYTES
            || create.user.display_name.len() > MAX_USER_NAME_BYTES
        {
            return Err(Refusal::bad("the user's name is too long"));
        }
        if create.exclude.len() > MAX_EXCLUDE {
            return Err(Refusal::bad(format!(
                "exclude names at most {MAX_EXCLUDE} credentials"
            )));
        }
        for id in &create.exclude {
            at_most("a credential id", id, MAX_CREDENTIAL_ID)?;
        }
        check_passphrase(&create.passphrase)?;
        let mut new = self.read(|s| {
            passkeys::check_create(
                s,
                &create.origin,
                create.rp_id.as_deref(),
                &create.challenge,
                &create.user.id,
                &create.user.name,
                &create.exclude,
            )
        })?;
        new.display_name = user_text(&create.user.display_name);
        let verified = self.verify(create.user_verification, create.passphrase.as_ref())?;
        let now = i64::try_from(WallClock.now_secs()).unwrap_or(i64::MAX);
        let made = self.with(|s| passkeys::create_passkey(s, &new, verified, now))?;
        Ok(Body::PasskeyCreated(PasskeyCreated {
            passkey: made.passkey.to_string(),
            credential_id: made.credential_id,
            client_data_json: made.client_data_json,
            attestation_object: made.attestation_object,
            authenticator_data: made.authenticator_data,
            public_key: made.public_key,
            verified,
        }))
    }

    /// A passkey sign-in (`passkey-get`).
    pub fn passkey_get(&self, get: PasskeyGet) -> Answer {
        check_page(&get.origin, get.rp_id.as_deref())?;
        at_most("challenge", &get.challenge, MAX_CHALLENGE)?;
        check_passphrase(&get.passphrase)?;
        let passkey = parse_ref(&get.passkey)?;
        let rp = passkeys::rp_id(&get.origin, get.rp_id.as_deref())?;
        deadbolt_core::webauthn::challenge(&get.challenge)
            .map_err(|e| Refusal::bad(e.to_string()))?;
        self.read(|s| passkeys::find(s, &passkey, &rp).map(drop))?;
        let verified = self.verify(get.user_verification, get.passphrase.as_ref())?;
        let signed = self.with(|s| {
            let signed = passkeys::sign(s, &get.origin, &rp, &passkey, &get.challenge, verified)?;
            let (_, item) = passkeys::find(s, &passkey, &rp)?;
            if item.fields.contains_key("unconfirmed") || item.fields.contains_key("rp-unknown") {
                items::set(
                    s,
                    Some(&passkey.vault),
                    std::slice::from_ref(&passkey.item),
                    Vec::new(),
                    None,
                    &["unconfirmed".into(), "rp-unknown".into()],
                )?;
            }
            Ok(signed)
        })?;
        Ok(Body::PasskeyAssertion(PasskeyAssertion {
            credential_id: signed.credential_id,
            client_data_json: signed.client_data_json,
            authenticator_data: signed.authenticator_data,
            signature: signed.signature,
            user_handle: signed.user_handle,
            verified,
        }))
    }
}

/// Advisory reconciliation never deletes or changes key material.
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
