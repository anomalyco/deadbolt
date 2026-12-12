//! `deadbolt browser-fill` (`docs/browser-fill.md`): an agent's sign-in in
//! the person's own browser tab. The daemon finds the one visible,
//! signed-out tab showing the site's sign-in across every enrolled browser,
//! asks the person, then tells that browser alone to sign in with the saved
//! login. The caller hears only how it went ([`FillStatus`]): never a value,
//! a title or a username.
//!
//! ```text
//! browser-fill ─▶ preflight (every browser watcher) ─▶ one ready tab?
//!              ─▶ Deadbolt's card (+ Touch ID) ─▶ go (that browser only)
//!              ◀─ status reports (filled, submitted, signed in, 2FA…)
//! ```

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::super::ask::Confirm;
use super::super::connection::Conversation;
use super::super::watchers::{Browser, Watchers};
use super::super::{Daemon, ErrorCode, fail};
use super::ProfileId;
use crate::lock;
use crate::protocol::{
    AskCandidate, BrowserLogin, CallerInfo, CandidateState, ChosenTarget, FillReason, FillState,
    FillStatus, LoginCandidate, LoginReport, Reply, Secret, SiteLogin, Verify,
};

/// How long a sign-in waits for a browser to wake and watch.
const WAKE: Duration = Duration::from_secs(4);
/// How long the browsers have to say which tabs show the site.
const PREFLIGHT: Duration = Duration::from_secs(3);
/// How long a sign-in told to go may take to fill or submit.
const STEP: Duration = Duration::from_secs(60);
/// How long a sign-in is followed after it submitted: a bank's push
/// approval, say (the extension's `SESSION_TTL_MS`, and some slack).
const FOLLOW: Duration = Duration::from_secs(200);
/// Hard lifetime after which any still-open sign-in expires.
const MAX_ACTIVE: Duration = Duration::from_secs(60 + 200);
/// How long a sign-in's last word is kept for `browser-fill-status`.
const KEEP: Duration = Duration::from_secs(10 * 60);
/// Most sign-ins kept at once.
const MAX_LOGINS: usize = 32;
/// Maximum matching site logins offered on a single picker card before asking
/// the caller to narrow with `--match` or `--item`.
const MAX_LOGIN_CANDIDATES: usize = 64;

/// One browser watcher's preflight answer.
struct BrowserCandidates {
    candidates: Vec<LoginCandidate>,
    truncated: bool,
}

/// The sign-ins under way or recently ended.
#[derive(Default)]
pub(in crate::daemon) struct Logins {
    map: Mutex<HashMap<String, Arc<Login>>>,
}

#[derive(Clone)]
struct ChosenTab {
    browser: Browser,
    tab: LoginCandidate,
    origin: String,
}

struct Login {
    epoch: u64,
    started: Instant,
    /// The browsers asked in the preflight, by `conn`.
    asked: Mutex<Vec<Browser>>,
    /// Their answers, by `conn`.
    candidates: Mutex<HashMap<u64, BrowserCandidates>>,
    answered: Notify,
    /// The candidate tab chosen by preflight, for `Open tab` (`BrowserLogin::Focus`)
    /// while Deadbolt's approval card is open.
    chosen: Mutex<Option<ChosenTab>>,
    /// The browser told to go: only its reports count.
    pinned: Mutex<Option<Browser>>,
    ready: Mutex<Option<tokio::sync::oneshot::Sender<Option<crate::protocol::SiteField>>>>,
    committed: std::sync::atomic::AtomicBool,
    status: watch::Sender<FillStatus>,
}

impl Logins {
    fn sweep(map: &mut HashMap<String, Arc<Login>>) {
        for login in map.values() {
            if !login.status.borrow().is_final() && login.started.elapsed() >= MAX_ACTIVE {
                login.set(FillState::Refused, Some(FillReason::Expired));
            }
        }
        map.retain(|_, l| !l.status.borrow().is_final() || l.started.elapsed() < KEEP);
    }

    fn insert(&self, id: String, login: Arc<Login>) -> Result<()> {
        let mut map = lock(&self.map);
        Self::sweep(&mut map);
        if map.len() >= MAX_LOGINS {
            // Evict only already-settled entries; never drop an in-flight sign-in.
            if let Some(oldest_final) = map
                .iter()
                .filter(|(_, l)| l.status.borrow().is_final())
                .min_by_key(|(_, l)| l.started)
                .map(|(id, _)| id.clone())
            {
                map.remove(&oldest_final);
            } else {
                return Err(fail(
                    ErrorCode::Busy,
                    "too many browser sign-ins are already under way",
                ));
            }
        }
        map.insert(id, login);
        Ok(())
    }

    fn get(&self, id: &str) -> Option<Arc<Login>> {
        let mut map = lock(&self.map);
        Self::sweep(&mut map);
        map.get(id).cloned()
    }

    /// Ends every sign-in still open when the vault locks, telling any pinned
    /// browser to stop following it.
    pub(in crate::daemon) fn on_lock(&self, watchers: &Watchers) {
        let entries: Vec<(String, Arc<Login>)> = lock(&self.map)
            .iter()
            .map(|(id, login)| (id.clone(), login.clone()))
            .collect();
        for (request, login) in entries {
            if login.status.borrow().is_final() {
                continue;
            }
            login.set(FillState::Refused, Some(FillReason::Locked));
            if let Some(browser) = *lock(&login.pinned) {
                watchers.send_login(Some(browser.conn), |_| BrowserLogin::Cancel {
                    request: request.clone(),
                });
            }
        }
    }
}

impl Login {
    fn set(&self, state: FillState, reason: Option<FillReason>) {
        self.status.send_if_modified(|s| {
            // The last word stays the last word.
            if s.is_final() {
                return false;
            }
            if self.committed.load(std::sync::atomic::Ordering::Acquire) {
                s.state = if state == FillState::Filled {
                    FillState::FilledAndSaved
                } else {
                    FillState::Saved
                };
                s.reason = None;
            } else {
                s.state = state;
                s.reason = reason;
            }
            true
        });
    }

    /// Waits until the status is final, or (unless `final_only`) no longer
    /// pending, `until`, or the caller disconnects (`(status, hung_up)`).
    async fn settle(
        &self,
        conv: &Conversation,
        until: Instant,
        final_only: bool,
    ) -> (FillStatus, bool) {
        let mut rx = self.status.subscribe();
        let done = |s: &FillStatus| s.is_final() || (!final_only && s.state != FillState::Pending);
        let cancelled = tokio::select! {
            _ = tokio::time::timeout_at(until, rx.wait_for(done)) => false,
            () = conv.closed() => true,
        };
        (rx.borrow().clone(), cancelled)
    }
}

fn refused(request: &str, reason: FillReason) -> Reply {
    Reply::BrowserFill {
        status: FillStatus {
            request: request.to_owned(),
            state: FillState::Refused,
            reason: Some(reason),
        },
    }
}

/// Keeps the rightmost `max_chars` of a hostname so the registrable domain is
/// never truncated off the right edge of an approval card.
fn tail_host(host: &str, max_chars: usize) -> String {
    let count = host.chars().count();
    if count <= max_chars {
        return host.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let tail: String = host.chars().skip(count - keep).collect();
    format!("…{tail}")
}

/// Strips a redundant leading `www.` when the remainder still contains a dot
/// (`www.chase.com` -> `chase.com`, while `www.com` stays `www.com`).
fn clean_display_host(raw_host: &str) -> &str {
    let host = raw_host.strip_suffix('.').unwrap_or(raw_host);
    match host.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => rest,
        _ => host,
    }
}

/// When none of the login's saved URLs shares the destination's display host
/// (for instance `chaseonline.chase.com` matching `secure.chase.com`, or
/// `twitter.com` matching `x.com`), returns the saved URL's host so Deadbolt's
/// card can explain why it matched.
fn mismatched_saved_host(urls: &[String], dest_clean_host: &str) -> Option<String> {
    let mut first = None;
    for u in urls {
        let Some(raw) = deadbolt_core::site::url_host(u) else {
            continue;
        };
        let clean = clean_display_host(&raw);
        if clean.eq_ignore_ascii_case(dest_clean_host) {
            return None;
        }
        if first.is_none() && !clean.is_empty() {
            first = Some(clean.to_owned());
        }
    }
    first.map(|h| tail_host(&h, 48))
}

/// `origin` as a page's origin (`https://host[:port]`): nothing else.
fn page_origin(origin: &str) -> Result<String> {
    let bad = || {
        fail(
            ErrorCode::Failed,
            "an origin is https://host[:port], with no path",
        )
    };
    let url = url::Url::parse(origin.trim()).map_err(|_| bad())?;
    if !matches!(url.scheme(), "https" | "http")
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad());
    }
    let origin = url.origin().ascii_serialization();
    // The extension's own rule: https, or http on localhost and `.test`.
    deadbolt_core::site::Site::from_origin(&origin).map_err(|why| fail(ErrorCode::Failed, why))?;
    Ok(origin)
}

fn matches_item(login: &SiteLogin, item: &str) -> bool {
    let q = item.trim();
    let hex_prefix = q.len() >= 4 && q.bytes().all(|b| b.is_ascii_hexdigit());
    login.login.item.eq_ignore_ascii_case(q)
        || (hex_prefix && login.login.item.starts_with(&q.to_ascii_lowercase()))
        || login.title.eq_ignore_ascii_case(q)
}

fn matches_query(login: &SiteLogin, query: &str) -> bool {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    !words.is_empty()
        && words.iter().all(|w| {
            login.title.to_lowercase().contains(w)
                || login
                    .username
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(w))
                || login.urls.iter().any(|u| u.to_lowercase().contains(w))
        })
}

/// Builds the candidate rows shown on Deadbolt's sign-in picker card when two
/// or more saved password logins match `origin`. Candidate metadata reaches
/// only app-authenticated watchers — never the caller.
fn login_candidates(fits: &[&SiteLogin], host: &str) -> Vec<AskCandidate> {
    let mut out: Vec<AskCandidate> = fits
        .iter()
        .take(MAX_LOGIN_CANDIDATES)
        .map(|l| {
            let title = super::super::ask::clean_text(&l.title, 80, host);
            let mut detail = l
                .username
                .as_deref()
                .map(|u| super::super::ask::clean_text(u, 80, ""))
                .unwrap_or_default();
            if detail.eq_ignore_ascii_case(&title) {
                detail.clear();
            }
            AskCandidate {
                target: ChosenTarget {
                    vault: l.login.vault.clone(),
                    item_id: l.login.item.clone(),
                    field: "sign-in".into(),
                },
                title,
                vault_name: super::super::ask::clean_text(&l.vault, 80, ""),
                detail,
            }
        })
        .collect();
    let mut counts: HashMap<(String, String, String), usize> = HashMap::new();
    for c in &out {
        *counts
            .entry((c.title.clone(), c.detail.clone(), c.vault_name.clone()))
            .or_default() += 1;
    }
    for c in &mut out {
        let key = (c.title.clone(), c.detail.clone(), c.vault_name.clone());
        if counts.get(&key).copied().unwrap_or(0) > 1 {
            let short: String = c.target.item_id.chars().take(6).collect();
            let base = super::super::ask::clean_text(&c.title, 72, host);
            c.title = format!("{base} #{short}");
        }
    }
    out
}

/// A fresh sign-in id.
fn new_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("making a sign-in id: {e}"))?;
    Ok(deadbolt_engine::hex(&bytes))
}

/// The one ready tab across every asked browser's answer, or why there's none.
/// Every asked browser must have answered so a slow second profile holding a
/// ready tab is never overlooked.
fn pick(
    asked: &[Browser],
    answers: &HashMap<u64, BrowserCandidates>,
) -> Result<(Browser, LoginCandidate), FillReason> {
    if asked.is_empty() {
        return Err(FillReason::ExtensionAsleepReloadTab);
    }
    if !asked.iter().all(|b| answers.contains_key(&b.conn)) {
        return Err(FillReason::Expired);
    }
    let mut seen_profile_tabs = HashSet::new();
    let mut all: Vec<(Browser, &LoginCandidate)> = Vec::new();
    let mut any_truncated = false;
    for b in asked {
        if let Some(ans) = answers.get(&b.conn) {
            any_truncated |= ans.truncated;
            for c in &ans.candidates {
                if seen_profile_tabs.insert((b.profile, c.tab)) {
                    all.push((*b, c));
                }
            }
        }
    }
    let ready: Vec<_> = all
        .iter()
        .filter(|(_, c)| c.state == CandidateState::Ready)
        .collect();
    let hidden: Vec<_> = all
        .iter()
        .filter(|(_, c)| c.state == CandidateState::Hidden)
        .collect();
    match ready.as_slice() {
        [_] if any_truncated => Err(FillReason::AmbiguousTab),
        [(browser, candidate)] => Ok((*browser, (*candidate).clone())),
        [] if all
            .iter()
            .any(|(_, c)| c.state == CandidateState::SignInOff) =>
        {
            Err(FillReason::SignInOff)
        }
        [] => match hidden.as_slice() {
            [_] if any_truncated => Err(FillReason::AmbiguousTab),
            [(browser, candidate)] => Ok((*browser, (*candidate).clone())),
            [_, _, ..] => Err(FillReason::AmbiguousTab),
            [] if all.iter().any(|(_, c)| c.state == CandidateState::SignedIn) => {
                Err(FillReason::AlreadySignedIn)
            }
            [] => Err(FillReason::NoTab),
        },
        _ => Err(FillReason::AmbiguousTab),
    }
}

impl Daemon {
    /// The enrolled profile a `browser-watch` watches for.
    pub(in crate::daemon) fn browser_watcher(
        &self,
        caller: &CallerInfo,
        profile: Option<&Secret>,
    ) -> Result<[u8; 32]> {
        let Some(profile) = profile else {
            return Err(fail(
                ErrorCode::NotEnrolled,
                "a browser watches only for its enrolled profile",
            ));
        };
        self.check_profile(
            caller,
            &crate::protocol::Command::BrowserWatch,
            Some(profile),
        )?;
        Ok(ProfileId::of(profile)?.0)
    }

    fn start_login(&self, request: &str, epoch: u64) -> Result<Arc<Login>> {
        let (tx, _) = watch::channel(FillStatus {
            request: request.to_owned(),
            state: FillState::Pending,
            reason: None,
        });
        let entry = Arc::new(Login {
            epoch,
            started: Instant::now(),
            asked: Mutex::default(),
            candidates: Mutex::default(),
            answered: Notify::new(),
            chosen: Mutex::default(),
            pinned: Mutex::default(),
            ready: Mutex::default(),
            committed: std::sync::atomic::AtomicBool::new(false),
            status: tx,
        });
        self.logins.insert(request.to_owned(), entry.clone())?;
        Ok(entry)
    }

    async fn preflight(
        &self,
        conv: &Conversation,
        entry: &Login,
        request: &str,
        origin: &str,
        mut confirm_slot: Option<&mut super::super::ask::ConfirmSlot<'_>>,
        password: bool,
    ) -> Result<(Browser, LoginCandidate), FillReason> {
        let same_session = || {
            self.with(|s| Ok(s.epoch == entry.epoch)).unwrap_or(false)
                && !entry.status.borrow().is_final()
        };
        let finish_session_lost =
            || Err(entry.status.borrow().reason.unwrap_or(FillReason::Locked));
        // Which browser shows the sign-in, before anyone is asked.
        let browser_awake = tokio::select! {
            awake = self.watchers.wait_for_browser(WAKE) => awake,
            () = async {
                match confirm_slot.as_mut() {
                    Some(slot) => slot.aborted().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(reason) = confirm_slot.as_mut().and_then(|s| s.preflight_aborted(self)) {
                    return Err(reason);
                }
                false
            }
        };
        if let Some(reason) = confirm_slot
            .as_mut()
            .and_then(|s| s.preflight_aborted(self))
        {
            return Err(reason);
        }
        if !browser_awake {
            if !same_session() {
                return finish_session_lost();
            }
            return Err(FillReason::ExtensionAsleepReloadTab);
        }
        if !same_session() {
            return finish_session_lost();
        }
        let asked = self.watchers.browsers();
        if asked.is_empty() {
            return Err(FillReason::ExtensionAsleepReloadTab);
        }
        *lock(&entry.asked) = asked.clone();
        self.watchers.send_login(None, |b| {
            if password {
                BrowserLogin::PasswordProbe {
                    request: request.to_owned(),
                    origin: origin.to_owned(),
                    conn: b.conn,
                }
            } else {
                BrowserLogin::Preflight {
                    request: request.to_owned(),
                    origin: origin.to_owned(),
                    conn: b.conn,
                }
            }
        });
        let deadline = Instant::now() + PREFLIGHT;
        loop {
            let answered = entry.answered.notified();
            tokio::pin!(answered);
            answered.as_mut().enable();
            if let Some(reason) = confirm_slot
                .as_mut()
                .and_then(|s| s.preflight_aborted(self))
            {
                return Err(reason);
            }
            if !same_session() {
                return finish_session_lost();
            }
            let all = {
                let got = lock(&entry.candidates);
                asked.iter().all(|b| got.contains_key(&b.conn))
            };
            if all {
                break;
            }
            tokio::select! {
                () = &mut answered => {}
                () = async {
                    match confirm_slot.as_mut() {
                        Some(slot) => slot.aborted().await,
                        None => std::future::pending().await,
                    }
                } => {}
                () = tokio::time::sleep_until(deadline) => break,
                () = conv.closed() => return Err(FillReason::Expired),
            }
        }
        if let Some(reason) = confirm_slot
            .as_mut()
            .and_then(|s| s.preflight_aborted(self))
        {
            return Err(reason);
        }
        if !same_session() {
            return finish_session_lost();
        }
        let picked = pick(&asked, &lock(&entry.candidates));
        let (browser, tab) = match picked {
            Ok(found) => found,
            Err(FillReason::NoTab) if password => return Err(FillReason::NoForm),
            Err(reason) => return Err(reason),
        };
        if password && (tab.state != CandidateState::Ready || tab.document.is_empty()) {
            return Err(FillReason::TabHidden);
        }
        *lock(&entry.chosen) = Some(ChosenTab {
            browser,
            tab: tab.clone(),
            origin: origin.to_owned(),
        });

        Ok((browser, tab))
    }

    /// `browser-fill`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::daemon) async fn browser_fill(
        self: &Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        origin: &str,
        vault: Option<&str>,
        item: Option<&str>,
        match_query: Option<&str>,
        purpose: &str,
        wait: bool,
        no_ui: bool,
    ) -> Result<Reply> {
        if purpose.trim().is_empty() {
            return Err(fail(ErrorCode::Failed, "--purpose cannot be empty"));
        }
        if item.is_some() && match_query.is_some() {
            return Err(fail(
                ErrorCode::Failed,
                "give either --item or --match, not both",
            ));
        }
        if item.is_some_and(|i| i.trim().is_empty()) {
            return Err(fail(ErrorCode::Failed, "--item cannot be empty"));
        }
        if match_query.is_some_and(|q| q.trim().is_empty()) {
            return Err(fail(ErrorCode::Failed, "--match query cannot be empty"));
        }
        let origin = page_origin(origin)?;
        let request = new_id()?;
        let scope = format!("browser-fill\0{origin}");
        let who = super::super::ask::caller_display(caller);
        let raw_host = url::Url::parse(&origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| origin.clone());
        let clean_host = clean_display_host(&raw_host);
        let host = tail_host(clean_host, 48);

        // Respect the 60-second denial cooldown before prompting unlock or probing tabs.
        if self.ensure_confirm_not_cooling(&scope).is_err() {
            return Ok(refused(&request, FillReason::Denied));
        }

        let read_logins = || {
            self.with(|s| {
                let vid = match vault.map(str::trim).filter(|v| !v.is_empty()) {
                    Some(v) => match s.resolve(Some(v)) {
                        Ok(id) => Some(id),
                        Err(_) => return Ok((s.epoch, None, Vec::new())),
                    },
                    None => None,
                };
                let (_, logins) = deadbolt_engine::autofill::list(s, &origin)?;
                Ok((s.epoch, vid, logins))
            })
        };

        let mut unlocked_rx = self.ask.subscribe_unlocked();
        let seen_unlock = *unlocked_rx.borrow_and_update();

        // The saved login: one for the site (within `vault`, when named), or
        // the one `item` / `match_query` narrows to. When locked and a local
        // desktop UI can prompt, ask the person to unlock first and carry on.
        let (mut confirm_slot, (session_epoch, vault_id, logins)) = match read_logins() {
            Ok(found) => (None, found),
            Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {
                if !self.can_prompt_unlock(no_ui) {
                    return Ok(refused(&request, FillReason::Locked));
                }
                let slot = match self
                    .wait_for_unlock_on_card(
                        conv,
                        &scope,
                        &who,
                        &host,
                        &origin,
                        purpose,
                        &mut unlocked_rx,
                        seen_unlock,
                    )
                    .await?
                {
                    Ok(slot) => slot,
                    Err(reason) => return Ok(refused(&request, reason)),
                };
                match read_logins() {
                    Ok(found) => (Some(slot), found),
                    Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {
                        return Ok(refused(&request, FillReason::Locked));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(error) => return Err(error),
        };

        let entry = self.start_login(&request, session_epoch)?;
        let finish = |reason| {
            entry.set(FillState::Refused, Some(reason));
            Ok(refused(&request, reason))
        };
        let same_session = || {
            self.with(|s| Ok(s.epoch == session_epoch)).unwrap_or(false)
                && !entry.status.borrow().is_final()
        };
        let finish_session_lost = || {
            let reason = entry.status.borrow().reason.unwrap_or(FillReason::Locked);
            finish(reason)
        };

        let vault_hex = vault_id.map(|v| v.to_string());
        let fits: Vec<_> = logins
            .iter()
            .filter(|l| l.has_password)
            .filter(|l| vault_hex.as_deref().is_none_or(|vh| l.login.vault == vh))
            .filter(|l| item.is_none_or(|i| matches_item(l, i)))
            .filter(|l| match_query.is_none_or(|q| matches_query(l, q)))
            .collect();
        if fits.is_empty() {
            return finish(FillReason::NoLogin);
        }
        if fits.len() > MAX_LOGIN_CANDIDATES {
            return finish(FillReason::AmbiguousLogin);
        }

        let (browser, tab) = match self
            .preflight(
                conv,
                &entry,
                &request,
                &origin,
                confirm_slot.as_mut(),
                false,
            )
            .await
        {
            Ok(target) => target,
            Err(reason) => return finish(reason),
        };
        // The person's say: Deadbolt's card (naming the site and the login, or
        // letting them pick when several saved logins match), then Touch ID
        // when configured. Never leased, never auto-approved.
        let title = format!("Sign in to {host}");
        let (single_login, service_card, login_username, saved_host, candidates) =
            match fits.as_slice() {
                [one] => {
                    let card_label = if one.title.trim().is_empty() {
                        host.clone()
                    } else {
                        one.title.trim().to_owned()
                    };
                    let mismatched = mismatched_saved_host(&one.urls, clean_host);
                    (
                        Some(one.login.to_string()),
                        card_label,
                        one.username.as_deref(),
                        mismatched,
                        Vec::new(),
                    )
                }
                many => (
                    None,
                    host.clone(),
                    None,
                    None,
                    login_candidates(many, &host),
                ),
            };
        let approved = self
            .confirm_on_card_in_slot(
                conv,
                confirm_slot,
                Confirm {
                    scope: &scope,
                    caller: &who,
                    service: &service_card,
                    vault: "",
                    field: "sign-in",
                    destination: &origin,
                    title: &title,
                    note: "Fills in your browser · caller gets the signed-in tab, never the password.",
                    allow: "Sign in",
                    purpose,
                    username: login_username,
                    saved_host: saved_host.as_deref(),
                    open_tab: Some(&request),
                    candidates,
                },
            )
            .await;
        let chosen = match approved {
            Ok(chosen) => chosen,
            Err(error) => {
                if !self.with(|s| Ok(s.epoch == session_epoch)).unwrap_or(false) {
                    return finish(FillReason::Locked);
                }
                return match crate::client::code(&error) {
                    Some(ErrorCode::Denied | ErrorCode::Cancelled) => finish(FillReason::Denied),
                    _ => {
                        entry.set(FillState::Refused, Some(FillReason::Failed));
                        Err(error)
                    }
                };
            }
        };
        if !same_session() {
            return finish_session_lost();
        }
        let login = match (single_login, chosen) {
            (Some(login), _) => login,
            (None, Some(c)) => format!("{}:{}", c.vault, c.item_id),
            (None, None) => return finish(FillReason::Denied),
        };

        let touch_expected =
            crate::config::Config::load(&self.paths.config).is_ok_and(|c| c.touch_id());
        if touch_expected || self.can_verify() {
            if !self.can_verify() {
                return finish(FillReason::Denied);
            }
            let reason = format!("let {who} sign in to {host} in your browser");
            match self
                .verify_user(conv, Verify::Required, &reason, None)
                .await
            {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    if !self.with(|s| Ok(s.epoch == session_epoch)).unwrap_or(false) {
                        return finish(FillReason::Locked);
                    }
                    self.note_confirm_refused(&scope);
                    return finish(FillReason::Denied);
                }
            }
        }
        if !same_session() {
            return finish_session_lost();
        }

        // Verify the item hasn't been deleted or stripped of its password while waiting.
        let still_exists = self
            .with(|s| {
                if s.epoch != session_epoch {
                    return Ok(false);
                }
                let (_, fresh) = deadbolt_engine::autofill::list(s, &origin)?;
                Ok(fresh
                    .iter()
                    .any(|l| l.has_password && l.login.to_string() == login))
            })
            .unwrap_or(false);
        if !still_exists {
            if !self.with(|s| Ok(s.epoch == session_epoch)).unwrap_or(false) {
                return finish(FillReason::Locked);
            }
            return finish(FillReason::NoLogin);
        }

        // That browser alone signs in, in that tab, if it still shows it.
        *lock(&entry.pinned) = Some(browser);
        let sent = self
            .watchers
            .send_login(Some(browser.conn), |_| BrowserLogin::Go {
                request: request.clone(),
                origin: origin.clone(),
                login: login.clone(),
                tab: tab.tab,
                document: tab.document.clone(),
            });
        if sent == 0 {
            return finish(FillReason::ExtensionAsleepReloadTab);
        }
        tracing::info!("browser sign-in approved and sent");
        let (step, hung_up) = entry.settle(conv, Instant::now() + STEP, false).await;
        if hung_up {
            self.watchers
                .send_login(Some(browser.conn), |_| BrowserLogin::Cancel {
                    request: request.clone(),
                });
            return finish(FillReason::Expired);
        }
        let (last, hung_up_follow) = if wait && !step.is_final() && step.state != FillState::Pending
        {
            entry.settle(conv, Instant::now() + FOLLOW, true).await
        } else {
            (step, false)
        };
        if hung_up_follow || last.state == FillState::Pending {
            self.watchers
                .send_login(Some(browser.conn), |_| BrowserLogin::Cancel {
                    request: request.clone(),
                });
            if last.state == FillState::Pending {
                return finish(FillReason::Expired);
            }
        }
        Ok(Reply::BrowserFill { status: last })
    }

    /// `browser-fill-focus`: Deadbolt's desktop app (`Open tab`) brings the
    /// candidate browser tab forward without approving or settling the card.
    pub(in crate::daemon) fn browser_fill_focus(
        &self,
        caller: &CallerInfo,
        request: &str,
    ) -> Result<Reply> {
        if !super::super::ask::may_decide_ask(caller) {
            return Err(fail(
                ErrorCode::Forbidden,
                "only Deadbolt's desktop app can open a pending sign-in tab",
            ));
        }
        self.with(|_| Ok(()))?;
        let Some(login) = self.logins.get(request) else {
            return Err(fail(ErrorCode::NotFound, "no such sign-in"));
        };
        if login.status.borrow().is_final() || lock(&login.pinned).is_some() {
            return Ok(Reply::Done);
        }
        if let Some(chosen) = lock(&login.chosen).clone() {
            self.watchers
                .send_login(Some(chosen.browser.conn), |_| BrowserLogin::Focus {
                    request: request.to_owned(),
                    origin: chosen.origin.clone(),
                    tab: chosen.tab.tab,
                    document: chosen.tab.document.clone(),
                });
        }
        Ok(Reply::Done)
    }

    /// `browser-fill-status`.
    pub(in crate::daemon) async fn browser_fill_status(
        &self,
        conv: &Conversation,
        request: &str,
        wait: bool,
    ) -> Result<Reply> {
        if let Err(error) = self.with(|_| Ok(())) {
            if crate::client::code(&error) == Some(ErrorCode::Locked) {
                return Ok(refused(request, FillReason::Locked));
            }
            return Err(error);
        }
        let Some(login) = self.logins.get(request) else {
            return Err(fail(ErrorCode::NotFound, "no such sign-in"));
        };
        let status = if wait {
            login.settle(conv, Instant::now() + FOLLOW, true).await.0
        } else {
            login.status.borrow().clone()
        };
        if let Err(error) = self.with(|_| Ok(()))
            && crate::client::code(&error) == Some(ErrorCode::Locked)
        {
            return Ok(refused(request, FillReason::Locked));
        }
        Ok(Reply::BrowserFill { status })
    }

    /// `browser-login-report`: only from a browser that was asked, as its
    /// profile shows.
    pub(in crate::daemon) fn browser_login_report(
        &self,
        profile: Option<&Secret>,
        request: &str,
        report: LoginReport,
    ) -> Result<Reply> {
        let from = profile
            .map(ProfileId::of)
            .transpose()?
            .ok_or_else(|| fail(ErrorCode::NotEnrolled, "a report names its browser profile"))?;
        let Some(login) = self.logins.get(request) else {
            return Err(fail(ErrorCode::NotFound, "no such sign-in"));
        };
        let not_asked = || fail(ErrorCode::Forbidden, "this browser wasn't asked");
        match report {
            LoginReport::Candidates {
                conn,
                candidates,
                truncated,
            } => {
                let browser = lock(&login.asked)
                    .iter()
                    .find(|b| b.conn == conn && b.profile == from.0)
                    .copied()
                    .ok_or_else(not_asked)?;
                let mut got = lock(&login.candidates);
                if got.contains_key(&browser.conn) {
                    return Err(fail(ErrorCode::Failed, "already answered"));
                }
                let over = truncated == Some(true) || candidates.len() > 16;
                got.insert(
                    browser.conn,
                    BrowserCandidates {
                        candidates: candidates.into_iter().take(16).collect(),
                        truncated: over,
                    },
                );
                drop(got);
                login.answered.notify_waiters();
            }
            LoginReport::PasswordReady { field } => {
                if lock(&login.chosen)
                    .as_ref()
                    .is_none_or(|t| t.browser.profile != from.0)
                {
                    return Err(not_asked());
                }
                lock(&login.ready)
                    .take()
                    .ok_or_else(not_asked)?
                    .send(field.map(Into::into))
                    .map_err(|_| not_asked())?;
            }
            LoginReport::Status { state, reason } => {
                if matches!(state, FillState::Saved | FillState::FilledAndSaved) {
                    return Err(not_asked());
                }
                let pinned = *lock(&login.pinned);
                if pinned.is_none_or(|b| b.profile != from.0) {
                    return Err(not_asked());
                }
                login.set(state, reason);
            }
        }
        Ok(Reply::Done)
    }
}

mod password;

#[cfg(test)]
mod tests;
