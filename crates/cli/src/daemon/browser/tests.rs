use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

use super::super::biometric;
use super::super::passkeys::tests::daemon::{Fixture, conversation, unlocked};
use super::*;
use crate::protocol::{AskDecision, Change};

pub(super) fn secret(byte: u8) -> Secret {
    Secret::new(deadbolt_engine::hex(&[byte; 32]))
}

pub(super) fn host() -> CallerInfo {
    let mut caller = CallerInfo::unverified("browser host (Brave Browser)");
    caller.identified = true;
    caller.class = CallerClass::BrowserHost;
    caller
}

fn code(error: &anyhow::Error) -> Option<ErrorCode> {
    crate::client::code(error)
}

fn list() -> Command {
    Command::SiteLogins {
        origin: "https://github.com".into(),
    }
}

/// Touch ID answers each prompt (counted) with the store's own key.
pub(super) fn touch_id(f: &Fixture) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let (key, seen) = (f.key, calls.clone());
    *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(Zeroizing::new(key))
    }));
    calls
}

#[test]
fn a_profile_id_is_a_keyed_hash_of_a_well_formed_secret() {
    let id = ProfileId::of(&secret(7)).unwrap();
    assert_ne!(
        id.hex(),
        deadbolt_engine::hex(&[7; 32]),
        "never the secret itself"
    );
    assert_eq!(id, ProfileId::of(&secret(7)).unwrap());
    assert_ne!(id, ProfileId::of(&secret(8)).unwrap());
    for bad in [
        "",
        "abc",
        &"A".repeat(64),
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
    ] {
        let error = ProfileId::of(&Secret::new(bad)).unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::NotEnrolled), "{bad:?}");
    }
}

#[test]
fn only_status_unlock_watch_and_enrolling_are_open_to_an_unenrolled_profile() {
    for open in [
        Command::Status,
        Command::Watch { app: false },
        Command::AppActivate { token: None },
        Command::BrowserEnroll,
        Command::BrowserProfile,
    ] {
        assert!(open_to_unenrolled(&open), "{}", open.name());
    }
    #[cfg(not(windows))]
    assert!(open_to_unenrolled(&Command::UnlockBiometric {
        timeout_secs: None,
    }));
    #[cfg(windows)]
    assert!(!open_to_unenrolled(&Command::UnlockBiometric {
        timeout_secs: None,
    }));
    for gated in [
        list(),
        Command::VaultList,
        Command::BrowserProfiles,
        Command::Lock,
    ] {
        assert!(!open_to_unenrolled(&gated), "{}", gated.name());
    }
}

/// The browser host gets vault data only for an enrolled profile: none, a
/// malformed one and an unknown one are all `not-enrolled`. Any other
/// caller is held to a profile only when it presents one.
#[tokio::test]
async fn a_browser_host_gets_nothing_for_a_profile_nobody_enrolled() {
    let f = unlocked().await;
    let (conv, _closed) = conversation();
    let d = &f.daemon;
    for profile in [None, Some(Secret::new("nope")), Some(secret(1))] {
        let error = d
            .check_profile(&host(), &list(), profile.as_ref())
            .unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::NotEnrolled), "{profile:?}");
        assert!(
            d.check_profile(&host(), &Command::Status, profile.as_ref())
                .is_ok()
        );
    }
    let shell = CallerInfo::unverified("zsh › deadbolt");
    assert!(d.check_profile(&shell, &list(), None).is_ok());
    // Which `browser-profile` says: served as a caller, it hears yes.
    assert!(matches!(
        d.browser_profile(&shell, None).unwrap(),
        Reply::BrowserProfile { enrolled: true }
    ));
    assert!(matches!(
        d.browser_profile(&host(), None).unwrap(),
        Reply::BrowserProfile { enrolled: false }
    ));
    let error = d
        .check_profile(&shell, &list(), Some(&secret(1)))
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::NotEnrolled));

    let calls = touch_id(&f);
    let reply = d
        .browser_enroll(&host(), &conv, Some(&secret(1)))
        .await
        .unwrap();
    assert!(matches!(reply, Reply::BrowserProfile { enrolled: true }));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one Touch ID prompt");
    assert!(d.check_profile(&host(), &list(), Some(&secret(1))).is_ok());
    assert!(d.check_profile(&shell, &list(), Some(&secret(1))).is_ok());
    // Another profile, and the browser host without one, still get nothing.
    for other in [None, Some(secret(2))] {
        let error = d
            .check_profile(&host(), &list(), other.as_ref())
            .unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::NotEnrolled));
    }
    // Enrolled already: no second prompt.
    d.browser_enroll(&host(), &conv, Some(&secret(1)))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        d.browser_profile(&host(), Some(&secret(1))).unwrap(),
        Reply::BrowserProfile { enrolled: true }
    ));
    assert!(matches!(
        d.browser_profile(&host(), Some(&secret(2))).unwrap(),
        Reply::BrowserProfile { enrolled: false }
    ));

    // Listed by its hash, never its secret; forgotten by a prefix of it.
    let Reply::BrowserProfiles { profiles } = d.browser_profiles().unwrap() else {
        panic!("expected profiles");
    };
    let [one] = profiles.as_slice() else {
        panic!("{profiles:?}");
    };
    assert_eq!(one.id, ProfileId::of(&secret(1)).unwrap().hex());
    assert!(one.label.contains("profile"), "{}", one.label);
    assert!(!one.id.contains(&deadbolt_engine::hex(&[1; 32])));
    assert_eq!(
        code(&d.browser_forget("ab").unwrap_err()),
        Some(ErrorCode::NotFound),
        "too short to name one"
    );
    d.browser_forget(&one.id[..8]).unwrap();
    let error = d
        .check_profile(&host(), &list(), Some(&secret(1)))
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::NotEnrolled));
}

/// A Touch ID prompt the person cancels enrolls nothing, and cools every
/// enrollment down for a minute: a new secret doesn't ask again at once.
#[tokio::test]
async fn enrolling_needs_the_person() {
    let f = unlocked().await;
    let (conv, _closed) = conversation();
    *f.daemon.biometric_hook.lock().unwrap() =
        Some(Arc::new(|_| Err(biometric::UnlockError::Cancelled)));
    let error = f
        .daemon
        .browser_enroll(&host(), &conv, Some(&secret(3)))
        .await
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::Cancelled));
    assert!(matches!(
        f.daemon.browser_profile(&host(), Some(&secret(3))).unwrap(),
        Reply::BrowserProfile { enrolled: false }
    ));
    let error = f
        .daemon
        .browser_enroll(&host(), &conv, Some(&secret(9)))
        .await
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::Denied), "cooling down");
}

/// Without Touch ID, Deadbolt's approval card asks, saying what it does and
/// offering no lease: allowed, the profile is enrolled; denied, it isn't,
/// and asking again, with any profile, is refused for a minute.
#[tokio::test]
async fn without_touch_id_the_approval_card_asks() {
    let f = unlocked().await;
    *f.daemon.touch_id_available_override.lock().unwrap() = Some(false);
    let d = f.daemon.clone();
    let app = d.watchers.subscribe(true);
    let mut app_caller = CallerInfo::unverified("Deadbolt");
    app_caller.class = CallerClass::App;
    for (byte, decision) in [(5, AskDecision::AllowOnce), (4, AskDecision::Deny)] {
        let enroll = tokio::spawn({
            let d = d.clone();
            async move {
                let (conv, _closed) = conversation();
                d.browser_enroll(&host(), &conv, Some(&secret(byte))).await
            }
        });
        let prompt = loop {
            let changes = tokio::time::timeout(Duration::from_secs(5), app.next())
                .await
                .expect("no card");
            if let Some(prompt) = changes.into_iter().find_map(|c| match c {
                Change::Ask { prompt } => Some(prompt),
                _ => None,
            }) {
                break prompt;
            }
        };
        assert!(prompt.service.contains("profile"), "{}", prompt.service);
        let confirm = prompt
            .confirm
            .as_ref()
            .expect("a card that brokers nothing");
        assert!(confirm.title.starts_with("Connect "), "{}", confirm.title);
        assert_eq!(confirm.allow, "Connect");
        assert!(confirm.note.contains("forget"), "{}", confirm.note);
        let (conv, _closed) = conversation();
        d.ask_decide(&app_caller, &conv, &prompt.id, decision, Vec::new())
            .await
            .unwrap();
        let result = enroll.await.unwrap();
        let enrolled = d.browser_profile(&host(), Some(&secret(byte))).unwrap();
        match decision {
            AskDecision::Deny => {
                assert_eq!(code(&result.unwrap_err()), Some(ErrorCode::Denied));
                assert!(matches!(
                    enrolled,
                    Reply::BrowserProfile { enrolled: false }
                ));
                for profile in [byte, 6] {
                    let (conv, _closed) = conversation();
                    let again = d
                        .browser_enroll(&host(), &conv, Some(&secret(profile)))
                        .await;
                    assert_eq!(
                        code(&again.unwrap_err()),
                        Some(ErrorCode::Denied),
                        "cooling down"
                    );
                }
            }
            _ => {
                result.unwrap();
                assert!(matches!(enrolled, Reply::BrowserProfile { enrolled: true }));
            }
        }
    }
}
