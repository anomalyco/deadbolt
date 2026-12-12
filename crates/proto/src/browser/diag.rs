//! One-way extension diagnostics. Unlike requests these have no id or reply,
//! and never enter a vault backend. The same labels guard the worker's ring
//! and the host's log; only fixed strings can become trace attributes.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! labels {
    ($name:ident { $($variant:ident => $label:literal,)* }) => {
        #[derive(Clone, Copy, Serialize, Deserialize, TS)]
        pub enum $name {
            $(#[serde(rename = $label)] $variant,)*
        }
        impl $name {
            pub const LABELS: &'static [&'static str] = &[$($label,)*];

            pub fn label(self) -> &'static str {
                match self { $(Self::$variant => $label,)* }
            }
        }
    };
}

labels! { DiagEvent {
    FillRefused => "fill_refused",
    FillFailed => "fill_failed",
    FillOk => "fill_ok",
    SetPasswordRefused => "set_password_refused",
    SetPasswordOk => "set_password_ok",
    PickRefused => "pick_refused",
    GenerateFailed => "generate_failed",
    GenerateKeepFailed => "generate_keep_failed",
    GenerateKept => "generate_kept",
    SaveCaptured => "save_captured",
    SavePage => "save_page",
    SaveSettled => "save_settled",
    SaveJudged => "save_judged",
    SaveOffered => "save_offered",
    SaveDropped => "save_dropped",
    SaveOk => "save_ok",
    SaveFailed => "save_failed",
    MenuFailed => "menu_failed",
    HostDisconnected => "host_disconnected",
    ContentError => "content_error",
    BgError => "bg_error",
} }

labels! { DiagSurface {
    Inline => "inline",
    Popup => "popup",
    Corner => "corner",
    Agent => "agent",
    Save => "save",
    Content => "content",
    Bg => "bg",
} }

labels! { DiagReason {
    Ok => "ok",
    NoForm => "no_form",
    NoMatchingTab => "no_matching_tab",
    TabNotVisible => "tab_not_visible",
    AmbiguousForm => "ambiguous_form",
    Busy => "busy",
    PageChanged => "page_changed",
    EmptyFill => "empty_fill",
    NoFields => "no_fields",
    TooLong => "too_long",
    Obscured => "obscured",
    Settling => "settling",
    PatternMismatch => "pattern_mismatch",
    ProviderOnly => "provider_only",
    NewPasswordRequired => "new_password_required",
    Postback => "postback",
    FormStillVisible => "form_still_visible",
    Timeout => "timeout",
    Disconnected => "disconnected",
    AlreadySaved => "already_saved",
    NoUsername => "no_username",
    NoMatch => "no_match",
    BlockedSite => "blocked_site",
    HeldBack => "held_back",
    Edited => "edited",
    Provisional => "provisional",
    Generated => "generated",
    Submitted => "submitted",
    UsernameStep => "username_step",
    Superseded => "superseded",
    Navigated => "navigated",
    Pending => "pending",
    Undecided => "undecided",
    Confirmed => "confirmed",
    Likely => "likely",
    Reset => "reset",
    Later => "later",
    Never => "never",
    WorkerError => "worker_error",
    TypeError => "type_error",
    RangeError => "range_error",
    SyntaxError => "syntax_error",
    ReferenceError => "reference_error",
    Rejection => "rejection",
    Forbidden => "forbidden",
    Locked => "locked",
    NotFound => "not_found",
    DomainMismatch => "domain_mismatch",
    BadRequest => "bad_request",
    RateLimited => "rate_limited",
    Exists => "exists",
    Cancelled => "cancelled",
    Weak => "weak",
    WrongPassphrase => "wrong_passphrase",
    NotEnrolled => "not_enrolled",
    Failed => "failed",
    DeliveredCode => "delivered_code",
    AppPush => "app_push",
    Passkey => "passkey",
    Denied => "denied",
    Expired => "expired",
    NoTab => "no_tab",
    TabHidden => "tab_hidden",
    AmbiguousTab => "ambiguous_tab",
    AlreadySignedIn => "already_signed_in",
    ExtensionAsleepReloadTab => "extension_asleep_reload_tab",
    OriginMismatch => "origin_mismatch",
    NotSignIn => "not_sign_in",
    NoLogin => "no_login",
    AmbiguousLogin => "ambiguous_login",
    SignInOff => "sign_in_off",
} }

labels! { DiagKind {
    Login => "login",
    Signup => "signup",
    ChangePassword => "change-password",
    Reset => "reset",
    Mfa => "mfa",
    None => "none",
} }

labels! { DiagRole {
    Username => "username",
    Email => "email",
    Phone => "phone",
    Password => "password",
    NewPassword => "new-password",
    Otp => "otp",
    Captcha => "captcha",
} }

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub event: DiagEvent,
    pub surface: DiagSurface,
    pub reason: DiagReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub path_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub kind: Option<DiagKind>,
    #[serde(default)]
    pub roles: Vec<DiagRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub line: Option<u32>,
}

#[derive(Deserialize, TS)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "lowercase",
    deny_unknown_fields
)]
pub enum Notice {
    Diag(Diagnostic),
}
