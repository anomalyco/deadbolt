//! The extension's requests for pages (`deadbolt_proto::browser`), answered
//! from this device's own vaults: the same messages `deadbolt browser-host`
//! answers for the daemon, with the same checks on their shape. The
//! background sends them; nothing here trusts a page.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use deadbolt_core::site::recipe::MAX_RECIPE_BYTES;
use deadbolt_core::site::{Site, page_url};
use deadbolt_engine::{autofill, forms, generate, items};
use deadbolt_proto::browser::{Body, ErrorCode as Code, FieldRules, HostStatus, PROTOCOL, Request};
use deadbolt_proto::daemon::{
    CARD_FORM_FIELDS, ErrorCode, FieldInput, FormKind, IDENTITY_FORM_FIELDS, InvalidLoginRef,
    LoginRef, PagePassword, Secret, SiteField,
};
use n0_future::time::{Duration, Instant};

use crate::session::{Session, WallClock, lock};

mod passkeys;

/// What this device does, in `hello`. Unlocking opens the extension's own
/// page for the passphrase (`unlock-prompt`, answered by the background).
pub const CAPABILITIES: [&str; 10] = [
    "list",
    "fill",
    "check",
    "save",
    "generate",
    "passkeys",
    "forms",
    "save-form",
    "unlock-prompt",
    "site-recipe",
];

const MAX_TITLE: usize = 128;
const MAX_USERNAME: usize = 500;
const MAX_PASSWORD: usize = 4096;
const MAX_URL: usize = 2048;
const MAX_RULES: usize = 1024;
const MAX_ORIGIN: usize = 2048;
const MAX_RP_ID: usize = 253;
const MAX_CHALLENGE: usize = 1366;
const MAX_USER_ID: usize = (deadbolt_core::webauthn::MAX_USER_HANDLE * 4).div_ceil(3);
const MAX_USER_NAME_BYTES: usize = deadbolt_core::passkeys::MAX_USER_NAME * 4;
const MAX_CREDENTIAL_ID: usize = 1364;
const MAX_EXCLUDE: usize = 64;
const MAX_PASSPHRASE: usize = 1024;

/// A refused request: its code and words.
pub struct Refusal {
    pub code: Code,
    pub message: String,
}

impl Refusal {
    pub fn bad(message: impl Into<String>) -> Self {
        Self {
            code: Code::BadRequest,
            message: message.into(),
        }
    }

    fn slow_down() -> Self {
        Self {
            code: Code::RateLimited,
            message: "too many requests; try again in a moment".into(),
        }
    }

    pub fn locked(message: &str) -> Self {
        Self {
            code: Code::Locked,
            message: message.into(),
        }
    }

    pub fn body(self) -> Body {
        Body::Error {
            code: self.code,
            message: self.message,
        }
    }
}

impl From<anyhow::Error> for Refusal {
    fn from(error: anyhow::Error) -> Self {
        let code = match deadbolt_engine::code(&error) {
            Some(ErrorCode::Locked | ErrorCode::NotInitialized) => Code::Locked,
            Some(ErrorCode::NotFound) => Code::NotFound,
            Some(ErrorCode::DomainMismatch) => Code::DomainMismatch,
            Some(ErrorCode::Forbidden) => Code::Forbidden,
            Some(ErrorCode::Exists) => Code::Exists,
            Some(ErrorCode::Weak) => Code::Weak,
            Some(ErrorCode::WrongPassphrase) => Code::WrongPassphrase,
            Some(ErrorCode::RateLimited) => Code::RateLimited,
            Some(ErrorCode::Cancelled) => Code::Cancelled,
            _ => Code::Failed,
        };
        let mut message = format!("{error:#}");
        if let Some((end, _)) = message.char_indices().nth(200) {
            message.truncate(end);
        }
        Self { code, message }
    }
}

pub(super) type Answer = std::result::Result<Body, Refusal>;

/// A token bucket: `capacity` at once, refilled one per `every`.
pub struct Bucket {
    capacity: u32,
    every: Duration,
    tokens: u32,
    since: Instant,
}

impl Bucket {
    fn new(capacity: u32, every: Duration) -> Self {
        Self {
            capacity,
            every,
            tokens: capacity,
            since: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let earned = now.saturating_duration_since(self.since).as_nanos() / self.every.as_nanos();
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(self.capacity);
            self.since = if self.tokens == self.capacity {
                now
            } else {
                self.since + self.every * earned
            };
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Checks are a password oracle and fills hand out secrets: a burst, then
/// one per interval, as the native host allows.
pub struct Limits {
    checks: Bucket,
    fills: Bucket,
    passkeys: Bucket,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            checks: Bucket::new(20, Duration::from_secs(1)),
            fills: Bucket::new(60, Duration::from_millis(250)),
            passkeys: Bucket::new(20, Duration::from_millis(250)),
        }
    }
}

pub(super) fn take(bucket: &mut Bucket) -> std::result::Result<(), Refusal> {
    if bucket.take() {
        Ok(())
    } else {
        Err(Refusal::slow_down())
    }
}

/// `hello`'s answer for a device in `status`.
pub fn hello(status: HostStatus, version: &str) -> Body {
    Body::Hello {
        protocol: PROTOCOL,
        version: version.into(),
        status,
        detail: None,
        capabilities: CAPABILITIES.iter().map(|c| (*c).to_owned()).collect(),
        touch_id_ready: false,
        enroll: false,
        extension_version: None,
    }
}

fn site(origin: &str) -> std::result::Result<(), Refusal> {
    Site::from_origin(origin)
        .map(drop)
        .map_err(|reason| Refusal::bad(format!("origin {origin:?}: {reason}")))
}

pub(super) fn parse_ref(text: &str) -> std::result::Result<LoginRef, Refusal> {
    text.parse()
        .map_err(|error: InvalidLoginRef| Refusal::bad(error.to_string()))
}

fn field_rules(field: FieldRules) -> std::result::Result<SiteField, Refusal> {
    if field.rules.as_ref().is_some_and(|r| r.len() > MAX_RULES)
        || field
            .confirm_rules
            .as_ref()
            .is_some_and(|r| r.len() > MAX_RULES)
        || field.allowed.as_ref().is_some_and(|a| a.len() > MAX_RULES)
        || field.required.len() > 12
        || field.required.iter().any(|set| set.len() > MAX_RULES)
    {
        return Err(Refusal::bad(format!(
            "rules and allowed are at most {MAX_RULES} bytes"
        )));
    }
    Ok(field.into())
}

fn generated_id(id: &str) -> std::result::Result<String, Refusal> {
    if id.is_empty() || id.len() > 64 {
        return Err(Refusal::bad("generated is 1 to 64 bytes"));
    }
    Ok(id.to_string())
}

fn form_kinds(mut kinds: Vec<FormKind>) -> std::result::Result<Vec<FormKind>, Refusal> {
    kinds.sort_unstable();
    kinds.dedup();
    if kinds.is_empty() {
        return Err(Refusal::bad("kinds names identity and/or card"));
    }
    Ok(kinds)
}

fn form_fields(mut fields: Vec<String>) -> std::result::Result<Vec<String>, Refusal> {
    fields.sort_unstable();
    fields.dedup();
    let known = |f: &String| {
        IDENTITY_FORM_FIELDS.contains(&f.as_str()) || CARD_FORM_FIELDS.contains(&f.as_str())
    };
    if fields.is_empty() || !fields.iter().all(known) {
        return Err(Refusal::bad(
            "fields names an identity's or a card's form fields",
        ));
    }
    Ok(fields)
}

fn check_login(
    username: &str,
    password: Option<Secret>,
    generated: Option<String>,
) -> std::result::Result<PagePassword, Refusal> {
    if username.chars().count() > MAX_USERNAME {
        return Err(Refusal::bad(format!(
            "a username is at most {MAX_USERNAME} characters"
        )));
    }
    match (password, generated) {
        (Some(password), None) => {
            let len = password.expose().chars().count();
            if len == 0 || len > MAX_PASSWORD {
                return Err(Refusal::bad(format!(
                    "a password is 1 to {MAX_PASSWORD} characters"
                )));
            }
            Ok(PagePassword::Typed(password))
        }
        (None, Some(id)) if !id.is_empty() && id.len() <= 64 => Ok(PagePassword::Generated(id)),
        _ => Err(Refusal::bad("a password or a generated one's id, not both")),
    }
}

pub(super) fn at_most(what: &str, value: &str, max: usize) -> std::result::Result<(), Refusal> {
    if value.is_empty() || value.len() > max {
        return Err(Refusal::bad(format!("{what} is 1 to {max} bytes")));
    }
    Ok(())
}

pub(super) fn check_page(origin: &str, rp_id: Option<&str>) -> std::result::Result<(), Refusal> {
    at_most("origin", origin, MAX_ORIGIN)?;
    if let Some(rp_id) = rp_id {
        at_most("rpId", rp_id, MAX_RP_ID)?;
    }
    Ok(())
}

pub(super) fn check_passphrase(passphrase: &Option<Secret>) -> std::result::Result<(), Refusal> {
    if let Some(secret) = passphrase {
        at_most("passphrase", secret.expose(), MAX_PASSPHRASE)?;
    }
    Ok(())
}

impl Session {
    /// Answers one of the extension's requests for a page.
    pub fn browser(&self, request: Request) -> Answer {
        match request {
            Request::List { origin } => {
                site(&origin)?;
                let (site, logins) = self.read(|s| autofill::list(s, &origin))?;
                Ok(Body::List {
                    site,
                    accounts: logins.into_iter().map(Into::into).collect(),
                })
            }
            Request::Fill {
                origin,
                login,
                mut want,
            } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                take(&mut lock(&self.limits).fills)?;
                want.sort_unstable_by_key(|f| *f as u8);
                want.dedup();
                if want.is_empty() || want.len() > 3 {
                    return Err(Refusal::bad("want names username, password and/or totp"));
                }
                let now = deadbolt_engine::Clock::now(&WallClock);
                let values = self.read(|s| autofill::fill(s, &origin, &login, &want, now))?;
                Ok(Body::Fill { values })
            }
            Request::Generate { origin, field } => {
                site(&origin)?;
                let field = field_rules(field)?;
                take(&mut lock(&self.limits).fills)?;
                let password = Secret::new(
                    generate::generate(&origin, &generate::field_rules(&field))?.as_str(),
                );
                let id = lock(&self.generated).offer(&origin, password.clone(), self.elapsed())?;
                Ok(Body::Generate {
                    password,
                    generated: id,
                })
            }
            Request::GenerateCheck { origin, field } => {
                site(&origin)?;
                let field = field_rules(field)?;
                take(&mut lock(&self.limits).checks)?;
                generate::check(&origin, &generate::field_rules(&field))?;
                Ok(Body::GenerateCheck)
            }
            Request::GenerateKeep { origin, generated } => {
                site(&origin)?;
                let id = generated_id(&generated)?;
                lock(&self.generated).keep(&origin, &id, self.elapsed())?;
                Ok(Body::GenerateKeep)
            }
            Request::GenerateDrop { origin, generated } => {
                site(&origin)?;
                let id = generated_id(&generated)?;
                lock(&self.generated).drop_candidate(&origin, &id);
                Ok(Body::GenerateDrop)
            }
            Request::Check {
                origin,
                username,
                password,
                generated,
            } => {
                site(&origin)?;
                let password =
                    check_login(username.as_deref().unwrap_or_default(), password, generated)?;
                let username = username.filter(|u| !u.trim().is_empty());
                take(&mut lock(&self.limits).checks)?;
                let password = lock(&self.generated).resolve(&origin, &password, self.elapsed())?;
                let (status, matches) =
                    self.read(|s| autofill::check(s, &origin, username.as_deref(), &password))?;
                Ok(Body::Check {
                    status,
                    matches: matches.iter().map(ToString::to_string).collect(),
                })
            }
            Request::Save {
                origin,
                entry,
                login,
            } => {
                site(&origin)?;
                take(&mut lock(&self.limits).fills)?;
                let login = login.as_deref().map(parse_ref).transpose()?;
                let title = entry.title.trim().to_owned();
                if title.is_empty() || title.chars().count() > MAX_TITLE {
                    return Err(Refusal::bad(format!(
                        "a title is 1 to {MAX_TITLE} characters"
                    )));
                }
                if entry.url.len() > MAX_URL {
                    return Err(Refusal::bad(format!(
                        "entry.url is at most {MAX_URL} bytes"
                    )));
                }
                let url = page_url(&entry.url)
                    .map_err(|reason| Refusal::bad(format!("entry.url: {reason}")))?
                    .to_owned();
                if let Some(link) = entry.sign_in {
                    if login.is_some()
                        || entry.password.is_some()
                        || entry.generated.is_some()
                        || !entry.username.is_empty()
                    {
                        return Err(Refusal::bad(
                            "a sign-in link is a new login with no username or password",
                        ));
                    }
                    let account = link.account.as_deref().map(parse_ref).transpose()?;
                    let (login, created) = self.with(|s| {
                        autofill::link(
                            s,
                            autofill::Link {
                                origin: &origin,
                                title: &title,
                                url: &url,
                                provider: &link.provider,
                                account: account.as_ref(),
                                test_hosts: cfg!(debug_assertions),
                            },
                        )
                    })?;
                    return Ok(Body::Save {
                        login: login.to_string(),
                        created,
                    });
                }
                let password = check_login(&entry.username, entry.password, entry.generated)?;
                let secret = lock(&self.generated).resolve(&origin, &password, self.elapsed())?;
                let (login, created) = self.with(|s| {
                    autofill::save(
                        s,
                        autofill::Save {
                            origin: &origin,
                            login: login.as_ref(),
                            title: &title,
                            url: &url,
                            username: &entry.username,
                            password: &secret,
                        },
                    )
                })?;
                lock(&self.generated).saved(&password);
                Ok(Body::Save {
                    login: login.to_string(),
                    created,
                })
            }
            Request::Forms { origin, kinds } => {
                site(&origin)?;
                let kinds = form_kinds(kinds)?;
                let (identities, cards) = self.read(|s| forms::list(s, &origin, &kinds))?;
                Ok(Body::Forms {
                    identities: identities.into_iter().map(Into::into).collect(),
                    cards: cards.into_iter().map(Into::into).collect(),
                    can_verify: false,
                })
            }
            Request::FillForm {
                origin,
                item,
                fields,
            } => {
                site(&origin)?;
                let item = parse_ref(&item)?;
                let fields = form_fields(fields)?;
                take(&mut lock(&self.limits).fills)?;
                let values = self.read(|s| -> Result<_> {
                    let found = forms::find(s, &origin, &item, &fields)?;
                    Ok(forms::values(&found, &fields))
                })?;
                Ok(Body::FillForm {
                    values,
                    verified: false,
                })
            }
            Request::SaveForm {
                origin,
                kind,
                item,
                fields,
            } => self.save_form(origin, kind, item, fields),
            Request::PasskeyList(list) => self.passkey_list(list),
            Request::PasskeySignal { origin, signal } => self.passkey_signal(&origin, signal),
            Request::SaveRecipe {
                origin,
                login,
                recipe,
            } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                if recipe.as_ref().is_some_and(|r| r.len() > MAX_RECIPE_BYTES) {
                    return Err(Refusal::bad(format!(
                        "a recipe is at most {MAX_RECIPE_BYTES} bytes"
                    )));
                }
                take(&mut lock(&self.limits).checks)?;
                self.with(|s| autofill::save_recipe(s, &origin, &login, recipe.as_deref()))?;
                Ok(Body::SaveRecipe)
            }
            Request::NoteUsed { origin, login } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                take(&mut lock(&self.limits).checks)?;
                let now = deadbolt_engine::Clock::now(&WallClock);
                self.read(|s| autofill::note_used(s, &origin, &login, now))?;
                Ok(Body::NoteUsed)
            }
            Request::PasskeyCreate(_) | Request::PasskeyGet(_) => {
                Err(Refusal::bad("passkey ceremonies are answered on their own"))
            }
            Request::PasskeyCancel(_) => Ok(Body::PasskeyCancelled { found: false }),
            Request::Hello { .. }
            | Request::UnlockPrompt
            | Request::OpenApp
            | Request::Learn { .. }
            | Request::LearnRead { .. }
            | Request::LearnDelete { .. }
            | Request::CopyCard(_)
            | Request::LoginReport { .. } => {
                Err(Refusal::bad("this device doesn't answer that request"))
            }
        }
    }

    fn save_form(
        &self,
        origin: String,
        kind: FormKind,
        item: Option<String>,
        fields: BTreeMap<String, Secret>,
    ) -> Answer {
        site(&origin)?;
        let target = item.as_deref().map(parse_ref).transpose()?;
        take(&mut lock(&self.limits).fills)?;
        let fields = deadbolt_core::forms::saved_fields(
            kind.as_str(),
            fields
                .iter()
                .map(|(name, value)| (name.clone(), value.expose().to_owned())),
            target.is_some(),
        )
        .map_err(|error| Refusal::bad(error.to_string()))?;
        let inputs: Vec<FieldInput> = fields
            .into_iter()
            .map(|(name, field)| FieldInput {
                name,
                kind: None,
                value: field.value.to_string(),
            })
            .collect();
        let refs = |s: &deadbolt_engine::Engine| -> Result<Vec<LoginRef>> {
            let (identities, cards) = forms::list(s, &origin, &[kind])?;
            Ok(identities
                .into_iter()
                .map(|i| i.item)
                .chain(cards.into_iter().map(|c| c.item))
                .collect())
        };
        if let Some(target) = target {
            self.with(|s| {
                if !refs(s)?.contains(&target) {
                    return Err(deadbolt_engine::fail(
                        ErrorCode::NotFound,
                        format!("no such {}", kind.as_str()),
                    ));
                }
                items::set(
                    s,
                    Some(&target.vault),
                    std::slice::from_ref(&target.item),
                    inputs,
                    None,
                    &[],
                )
            })?;
            return Ok(Body::SaveForm {
                item: target.to_string(),
                created: false,
            });
        }
        let created = self.with(|s| {
            let info = items::create(s, None, kind.as_str(), None, inputs)?;
            refs(s)?
                .into_iter()
                .find(|r| r.item == info.id)
                .ok_or_else(|| anyhow!("the new {} isn't listed", kind.as_str()))
        })?;
        Ok(Body::SaveForm {
            item: created.to_string(),
            created: true,
        })
    }
}
