//! `deadbolt browser-fill` (`docs/browser-fill.md`): an agent asks Deadbolt
//! to sign in to a site in the person's own browser tab, and hears back only
//! how it went, never a value, a title or a username.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Where a browser sign-in stands, as its caller hears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum FillState {
    /// Still under way: finding the tab, waiting for the person's approval,
    /// or filling.
    Pending,
    /// The login filled, and the form waits for the person's own submit.
    Filled,
    /// The password was committed, but the browser did not confirm a complete fill.
    Saved,
    /// Committed before filling; the person still needs to submit the form.
    FilledAndSaved,
    /// The login filled and was submitted; the next page hasn't said more.
    Submitted,
    /// The page shows the person signed in.
    SignedIn,
    /// The site asks for a second factor Deadbolt doesn't give (see the
    /// reason).
    #[serde(rename = "needs_2fa")]
    Needs2fa,
    /// The site shows a captcha or bot check.
    Captcha,
    /// Nothing was filled (see the reason).
    Refused,
}

/// Why a sign-in needs more, or was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum FillReason {
    // With `needs_2fa`.
    /// A code sent by SMS, email or a call: never filled from the vault.
    DeliveredCode,
    /// An approval in another app (a bank's push).
    AppPush,
    /// A passkey, which needs the person.
    Passkey,
    // With `refused`.
    /// The person turned it down, or let the approval lapse.
    Denied,
    /// It took too long.
    Expired,
    /// No eligible new-password form, or it changed during approval.
    NoForm,
    /// No browser tab shows the site's sign-in.
    NoTab,
    /// The only tab showing it isn't visible.
    TabHidden,
    /// More than one tab shows it.
    AmbiguousTab,
    /// The tab shows the person signed in already.
    AlreadySignedIn,
    /// No browser with Deadbolt's extension is awake: reload or focus the
    /// sign-in tab, which wakes it, and ask again.
    ExtensionAsleepReloadTab,
    /// The tab moved to another site, or another page, before the fill.
    OriginMismatch,
    /// Deadbolt is locked.
    Locked,
    /// The step isn't a sign-in (a payment, a transfer, a confirmation).
    NotSignIn,
    /// No saved password login matches the site (or `--vault` / `--item` / `--match`).
    NoLogin,
    /// Too many saved logins match to show on one picker card: narrow with `--item` or `--match`.
    AmbiguousLogin,
    /// The extension's "Offer to sign in" setting is off.
    SignInOff,
    /// The fill itself failed.
    Failed,
}

/// `browser-fill` and `browser-fill-status`: where one sign-in stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct FillStatus {
    /// The sign-in's id, for `browser-fill-status`.
    pub request: String,
    pub state: FillState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FillReason>,
}

impl FillStatus {
    /// Whether nothing more will change. An app-push second factor
    /// (`needs_2fa` with `app_push`) stays open while the extension
    /// watches for the page to finish signing in.
    pub fn is_final(&self) -> bool {
        match self.state {
            FillState::Pending | FillState::Submitted => false,
            FillState::Needs2fa => self.reason != Some(FillReason::AppPush),
            FillState::Saved
            | FillState::FilledAndSaved
            | FillState::Filled
            | FillState::SignedIn
            | FillState::Captcha
            | FillState::Refused => true,
        }
    }
}

/// What the daemon tells a browser watcher (`browser-watch`) about an agent
/// sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum BrowserLogin {
    /// Which of your tabs show `origin`'s sign-in? Answer with
    /// `browser-login-report` naming `conn`.
    Preflight {
        request: String,
        origin: String,
        conn: u64,
    },
    /// Inspect only visible top-level password creation forms.
    PasswordProbe {
        request: String,
        origin: String,
        conn: u64,
    },
    /// Recheck the original form after human approval, before writing the vault.
    PasswordPrepare {
        request: String,
        origin: String,
        tab: i64,
        document: String,
        username: String,
        create: bool,
    },
    /// Only on the chosen enrolled watch, and only after durable commit.
    PasswordFill {
        request: String,
        origin: String,
        tab: i64,
        document: String,
        password: super::Secret,
    },
    /// Bring `tab` (still on `origin`) and its browser window forward so the
    /// person can inspect the login page before answering Deadbolt's card.
    Focus {
        request: String,
        origin: String,
        tab: i64,
        document: String,
    },
    /// Sign in with `login` (a reference) in `tab`, which must still show
    /// `document` on `origin`. Only to the browser that offered that tab.
    Go {
        request: String,
        origin: String,
        login: String,
        tab: i64,
        document: String,
    },
    /// The sign-in is over: stop following it.
    Cancel { request: String },
}

/// A browser's answer about one sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LoginReport {
    /// Its tabs on the origin a preflight named, `conn` as it named it.
    Candidates {
        conn: u64,
        candidates: Vec<LoginCandidate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        truncated: Option<bool>,
    },
    /// Only the pinned profile may answer the post-approval check.
    PasswordReady {
        field: Option<crate::browser::FieldRules>,
    },
    /// How the sign-in it was told to go with stands.
    Status {
        state: FillState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<FillReason>,
    },
}

/// One tab whose top page is on the origin a preflight named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct LoginCandidate {
    pub tab: i64,
    /// The top document's id, which `go` must find still there.
    pub document: String,
    pub state: CandidateState,
}

/// What a candidate tab shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    /// A visible, signed-out sign-in.
    Ready,
    /// A sign-in, in a tab or window the person can't see.
    Hidden,
    /// Signed in already.
    SignedIn,
    /// No sign-in on it.
    NoSignIn,
    /// The extension's "Offer to sign in" setting is off.
    SignInOff,
}
