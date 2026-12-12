//! Browser profiles (`docs/autofill.md`, "Enrolled profiles"): which
//! browser profiles may have vault data from `deadbolt browser-host`.
//!
//! The extension makes a 32-byte install secret once and keeps it in its
//! profile's `chrome.storage.local`; the host sends it with every request
//! it makes for that extension (`Request::profile`). The daemon keeps only
//! a keyed hash of each secret the person approved, in this device's sealed
//! local state, and serves a browser host's vault commands only for one of
//! those. A browser started with `--load-extension` into a fresh profile
//! (by a script, say) has a new secret, and gets nothing until the person
//! approves it with Touch ID or on Deadbolt's approval card.
//!
//! The secret lives in the browser profile's own files: a process that can
//! read those as this user can present it. It keeps out another browser,
//! not this user's own processes (`docs/design.md`, "Callers").

use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::ask::Confirm;
use super::connection::Conversation;
use super::session::{Session, get_json, now, set_json};
use super::{Daemon, ErrorCode, fail};
use crate::protocol::{
    BrowserProfileInfo, CallerClass, CallerInfo, Command, Reply, Secret, Verify,
};

/// What enrolling cools down under after a refusal: every profile, so a
/// script turned down can't ask again at once with a new secret.
const COOLING: &str = "browser-enroll";

/// Where the enrolled profiles are kept, in the sealed local state.
const META: &str = "cli/browser-profiles";
/// The most profiles one device keeps; enrolling another forgets the oldest.
const MAX_PROFILES: usize = 64;
/// The hash's context: a profile's id is never its secret.
const ID_CONTEXT: &str = "deadbolt 2026-12 browser profile id";

/// One enrolled profile, as kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Enrolled {
    id: String,
    label: String,
    enrolled_unix: u64,
}

/// A browser profile, by the keyed hash of its install secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProfileId([u8; 32]);

impl ProfileId {
    /// The id of `secret`, which must be 64 lowercase hex digits.
    pub(super) fn of(secret: &Secret) -> Result<Self> {
        let text = secret.expose();
        let bytes = (text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| deadbolt_engine::unhex::<32>(text).ok())
        .flatten()
        .ok_or_else(|| fail(ErrorCode::NotEnrolled, "a browser profile is 64 hex digits"))?;
        let id = blake3::derive_key(ID_CONTEXT, &bytes);
        Ok(Self(id))
    }

    fn hex(self) -> String {
        deadbolt_engine::hex(&self.0)
    }

    /// The first characters of its id, as the prompts and lists name it.
    fn short(self) -> String {
        self.hex()[..6].to_owned()
    }
}

fn load(s: &Session) -> Result<Vec<Enrolled>> {
    Ok(get_json(s.store(), META)?.unwrap_or_default())
}

fn is_enrolled(list: &[Enrolled], id: ProfileId) -> bool {
    let hex = id.hex();
    // Every entry, in constant time: which ones exist isn't the caller's to time.
    list.iter().fold(false, |found, e| {
        found | bool::from(e.id.as_bytes().ct_eq(hex.as_bytes()))
    })
}

/// What a browser host may ask for a profile that isn't enrolled: whether
/// Deadbolt runs and is locked, to watch for that, to open the app, to enroll,
/// and a generator's rules for a field (which reads nothing of the vault, and
/// works while it's locked). On Windows, `UnlockBiometric` is NOT open to
/// unenrolled browser profiles (preventing prompt-bombing Windows Hello);
/// enrolled profiles are checked while locked via `state/enrolled-profiles`.
fn open_to_unenrolled(command: &Command) -> bool {
    match command {
        Command::Status
        | Command::Watch { .. }
        | Command::AppActivate { .. }
        | Command::BrowserEnroll
        | Command::BrowserProfile
        | Command::SiteGenerateCheck { .. } => true,
        #[cfg(not(windows))]
        Command::UnlockBiometric { .. } => true,
        _ => false,
    }
}

/// Syncs `list` into the locked-readable `state/enrolled-profiles` HMAC cache:
/// `[32B random device_hmac_key, HMAC-SHA256(key, profile_id)...]` with a
/// protected NTFS DACL on Windows.
#[cfg(windows)]
fn write_enrolled_profiles_cache(path: &std::path::Path, list: &[Enrolled]) {
    use std::io::Write;
    let res = (|| -> std::io::Result<()> {
        if list.is_empty() {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                other => return other,
            }
        }
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut_slice()).map_err(std::io::Error::other)?;
        let mut buf = Vec::with_capacity(32 + list.len() * 32);
        buf.extend_from_slice(key.as_slice());
        for entry in list {
            if let Ok(raw_id) = deadbolt_engine::unhex::<32>(&entry.id) {
                let tag = super::biometric::hmac_sha256(key.as_slice(), &raw_id);
                buf.extend_from_slice(tag.as_slice());
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        deadbolt_os::fs::create_private_dir_all(parent)?;
        let (mut file, tmp) = deadbolt_os::fs::create_private_temp_file(parent, ".profiles-")?;
        let written = (|| -> std::io::Result<()> {
            file.write_all(&buf)?;
            deadbolt_os::fs::sync_file(&file)?;
            drop(file);
            deadbolt_os::fs::replace_file_atomic(&tmp, path)
        })();
        if written.is_err() {
            drop(deadbolt_os::fs::delete_posix(&tmp));
        }
        written
    })();
    if let Err(err) = res {
        tracing::warn!("updating state/enrolled-profiles cache: {err}");
    }
}

/// Constant-time membership check against `state/enrolled-profiles` while the
/// vault is locked on Windows.
#[cfg(windows)]
fn is_enrolled_in_locked_cache(path: &std::path::Path, id: ProfileId) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 64 || !(bytes.len() - 32).is_multiple_of(32) {
        return false;
    }
    let key = &bytes[..32];
    let want = super::biometric::hmac_sha256(key, &id.0);
    let mut found = subtle::Choice::from(0u8);
    for tag in bytes[32..].as_chunks::<32>().0 {
        found |= tag.ct_eq(want.as_slice());
    }
    bool::from(found)
}

impl Daemon {
    /// Syncs enrolled browser profiles from the open store into the
    /// locked-readable `state/enrolled-profiles` cache on Windows.
    #[cfg(windows)]
    pub(super) fn sync_enrolled_profiles_cache(&self, s: &Session) {
        if let Ok(list) = load(s) {
            write_enrolled_profiles_cache(&self.paths.enrolled_profiles(), &list);
        }
    }

    /// Refuses (`not-enrolled`) what a browser host asks for a profile the
    /// person hasn't enrolled. A browser host, and any caller that presents
    /// a profile, is held to it; anyone else is a caller, as before.
    pub(super) fn check_profile(
        &self,
        caller: &CallerInfo,
        command: &Command,
        profile: Option<&Secret>,
    ) -> Result<()> {
        if (caller.class != CallerClass::BrowserHost && profile.is_none())
            || open_to_unenrolled(command)
        {
            return Ok(());
        }
        let not_enrolled = || {
            fail(
                ErrorCode::NotEnrolled,
                "this browser isn't connected to Deadbolt yet: pick \"Connect this browser\" in Deadbolt's menu",
            )
        };
        let id = profile
            .ok_or_else(not_enrolled)
            .and_then(|p| ProfileId::of(p).map_err(|_| not_enrolled()))?;
        #[cfg(windows)]
        if matches!(command, Command::UnlockBiometric { .. }) {
            let enrolled = match self.with(|s| Ok(is_enrolled(&load(s)?, id))) {
                Ok(v) => v,
                Err(_) => is_enrolled_in_locked_cache(&self.paths.enrolled_profiles(), id),
            };
            return if enrolled {
                Ok(())
            } else {
                Err(not_enrolled())
            };
        }
        if self.with(|s| Ok(is_enrolled(&load(s)?, id)))? {
            Ok(())
        } else {
            Err(not_enrolled())
        }
    }

    /// `browser-profile`: whether this connection is served. A caller
    /// that isn't the browser host and names no profile is served as any
    /// caller is, so it hears yes.
    pub(super) fn browser_profile(
        &self,
        caller: &CallerInfo,
        profile: Option<&Secret>,
    ) -> Result<Reply> {
        let Some(profile) = profile else {
            let enrolled = caller.class != CallerClass::BrowserHost;
            return Ok(Reply::BrowserProfile { enrolled });
        };
        let id = ProfileId::of(profile)?;
        let enrolled = self.with(|s| Ok(is_enrolled(&load(s)?, id)))?;
        Ok(Reply::BrowserProfile { enrolled })
    }

    /// `browser-enroll`: asks the person, then keeps the profile. Any
    /// caller may ask (the daemon can't verify a browser it doesn't know,
    /// such as Chrome Canary); the person sees who asks, and decides.
    pub(super) async fn browser_enroll(
        self: &Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        profile: Option<&Secret>,
    ) -> Result<Reply> {
        let id = ProfileId::of(profile.ok_or_else(|| {
            fail(
                ErrorCode::NotEnrolled,
                "the request names no browser profile",
            )
        })?)?;
        if self.with(|s| Ok(is_enrolled(&load(s)?, id)))? {
            return Ok(Reply::BrowserProfile { enrolled: true });
        }
        let browser = super::ask::caller_display(caller);
        let label = format!("{browser} · profile {}", id.short());
        self.approve_profile(conv, &browser, &label).await?;
        self.with(|s| {
            let mut list = load(s)?;
            if !is_enrolled(&list, id) {
                list.insert(
                    0,
                    Enrolled {
                        id: id.hex(),
                        label: label.clone(),
                        enrolled_unix: now(),
                    },
                );
                list.truncate(MAX_PROFILES);
                set_json(s.store(), META, &list)?;
            }
            #[cfg(windows)]
            write_enrolled_profiles_cache(&self.paths.enrolled_profiles(), &list);
            Ok(())
        })?;
        tracing::info!(profile = %id.short(), "enrolled a browser profile");
        Ok(Reply::BrowserProfile { enrolled: true })
    }

    /// The person's approval: Touch ID when it's on for this store, else
    /// the app's approval card. Never the browser's own word: a browser
    /// could click its own menu.
    /// A refusal, either way, cools every enrollment down for a minute.
    async fn approve_profile(
        self: &Arc<Self>,
        conv: &Conversation,
        browser: &str,
        label: &str,
    ) -> Result<()> {
        if self.can_verify() {
            self.ensure_confirm_not_cooling(COOLING)?;
            let reason = format!("connect {label} to Deadbolt, so it can fill your passwords");
            let verified = self
                .verify_user(conv, Verify::Required, &reason, None)
                .await;
            return match verified {
                Ok(true) => Ok(()),
                Ok(false) => {
                    self.note_confirm_refused(COOLING);
                    Err(fail(ErrorCode::Cancelled, "Touch ID did not complete"))
                }
                Err(error) => {
                    if matches!(
                        crate::client::code(&error),
                        Some(ErrorCode::Cancelled | ErrorCode::Denied)
                    ) {
                        self.note_confirm_refused(COOLING);
                    }
                    Err(error)
                }
            };
        }
        let title = format!("Connect {label}");
        self.confirm_on_card(
            conv,
            Confirm {
                scope: COOLING,
                caller: browser,
                service: label,
                vault: "",
                field: "browser profile",
                destination: "this computer",
                title: &title,
                note: "This browser profile can list and fill your logins until you run deadbolt browser forget.",
                allow: "Connect",
                purpose: "",
                username: None,
                saved_host: None,
                open_tab: None,
                candidates: Vec::new(),
            },
        )
        .await
        .map(|_| ())
    }

    /// `browser-profiles`.
    pub(super) fn browser_profiles(&self) -> Result<Reply> {
        let profiles = self.with(|s| load(s))?;
        Ok(Reply::BrowserProfiles {
            profiles: profiles
                .into_iter()
                .map(|e| BrowserProfileInfo {
                    id: e.id,
                    label: e.label,
                    enrolled_unix: e.enrolled_unix,
                })
                .collect(),
        })
    }

    /// `browser-forget`: by id or a prefix of it naming one profile.
    pub(super) fn browser_forget(&self, id: &str) -> Result<Reply> {
        let prefix = id.trim().to_ascii_lowercase();
        if prefix.len() < 4 {
            return Err(fail(
                ErrorCode::NotFound,
                "name a profile by at least 4 characters of its id",
            ));
        }
        self.with(|s| {
            let mut list = load(s)?;
            let matching: Vec<usize> = list
                .iter()
                .enumerate()
                .filter(|(_, e)| e.id.starts_with(&prefix))
                .map(|(i, _)| i)
                .collect();
            match matching.as_slice() {
                [one] => {
                    let removed = list.remove(*one);
                    set_json(s.store(), META, &list)?;
                    #[cfg(windows)]
                    write_enrolled_profiles_cache(&self.paths.enrolled_profiles(), &list);
                    self.watchers.drop_browser_profile(&removed.id);
                    Ok(Reply::Done)
                }
                [] => Err(fail(
                    ErrorCode::NotFound,
                    "no enrolled browser profile has that id",
                )),
                _ => Err(fail(
                    ErrorCode::NotFound,
                    "that names more than one browser profile: give more of its id",
                )),
            }
        })
    }
}

mod login;

pub(super) use login::Logins;

#[cfg(test)]
mod tests;
