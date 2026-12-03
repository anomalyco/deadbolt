//! The Activity list (`docs/design.md`, "Callers"): the entry each caller
//! request makes, and each of the app's own reveals and copies, naming items
//! and fields, never values. [`ledger`] keeps all of it in budget; the host
//! stores the entries.

pub mod ledger;

use anyhow::Result;
use deadbolt_proto::daemon::{
    ActivityEntry, ActivityItem, AppAction, CallerClass, CallerInfo, Command, ErrorCode, Fill,
    FormKind, Outcome, Purpose, Reference, Reply, Tier,
};

pub use ledger::Ledger;

/// How long entries are kept.
pub const KEEP_SECS: u64 = 90 * 24 * 60 * 60;

/// The tier of every command, so a new one doesn't compile until it has one.
pub fn tier(command: &Command) -> Tier {
    use Command as C;
    match command {
        C::Status
        | C::Stop
        | C::Lock
        | C::AppActivate { .. }
        | C::RemoteSync { .. }
        | C::Sync { .. }
        | C::Generate { .. }
        // Sends never touch the vault: the client sealed what it shares.
        | C::SendCreate { .. }
        | C::SendList
        | C::SendShow { .. }
        | C::SendRevoke { .. }
        | C::SendWait { .. }
        | C::ActivityReport { .. }
        | C::SshGenerate { .. }
        | C::SshInspect { .. }
        | C::RunTaint
        | C::RunUntaint { .. }
        | C::AskDecide { .. }
        | C::BrowserFillFocus { .. }
        | C::BrowserProfile
        | C::BrowserFillStatus { .. }
        | C::BrowserWatch => Tier::Always,
        C::Setup { .. }
        | C::Unlock { .. }
        | C::UnlockBiometric { .. }
        | C::TouchIdSet { .. }
        | C::VaultCreate { .. }
        | C::VaultRename { .. }
        | C::VaultDefault { .. }
        | C::VaultLeave { .. }
        | C::DeviceRemove { .. }
        | C::DeviceRemoveStolen { .. }
        | C::VaultConfirmReinstated { .. }
        | C::RecoveryRotate { .. }
        | C::RemoteSet { .. }
        | C::RemoteRemove { .. }
        | C::Recover { .. }
        | C::Join { .. }
        | C::DeviceAdd { .. }
        | C::ItemRemove { .. }
        | C::Import { .. }
        | C::ImportKeepass { .. }
        | C::BreachChecksSet { .. }
        | C::SettingsSet { .. }
        // Which browsers get vault data at all, like pairing a device.
        | C::BrowserEnroll
        | C::BrowserForget { .. } => Tier::Never,
        C::Watch { .. }
        | C::VaultList
        | C::Devices { .. }
        | C::VaultStatus { .. }
        | C::RemoteShow { .. }
        | C::ItemList { .. }
        | C::TagList { .. }
        | C::ActivityList { .. }
        | C::Health { .. }
        | C::BrowserProfiles => Tier::Look,
        C::ItemNew { .. } => Tier::Add,
        C::ItemGet { .. } | C::ItemCode { .. } => Tier::Read,
        // Adding a field or editing a plain one will be Add (build order 6).
        C::ItemSet { .. }
        | C::ItemUnset { .. }
        // A restored login fills on its sites again.
        | C::ItemRestore { .. }
        | C::HealthIgnore { .. } => Tier::Write,
        C::SiteLogins { .. }
        | C::SiteFill { .. }
        | C::SiteGenerateCheck { .. }
        | C::SiteGenerate { .. }
        | C::SiteGenerateKeep { .. }
        | C::SiteGenerateDrop { .. }
        | C::SiteCheck { .. }
        | C::SiteSave { .. }
        | C::SiteLink { .. }
        | C::SiteRecipe { .. }
        | C::SiteUsed { .. }
        | C::FormItems { .. }
        | C::FormFill { .. }
        | C::PasskeyList { .. }
        | C::PasskeyCreate { .. }
        | C::PasskeyGet { .. }
        | C::AutofillStatus
        | C::AutofillIdentities
        | C::AutofillList { .. }
        | C::AutofillFill { .. }
        | C::AutofillPasskeyGet { .. }
        | C::AutofillPasskeyCreate { .. }
        | C::BrowserLoginReport { .. } => Tier::Browser,
        C::Resolve { purpose, .. } => match purpose {
            Purpose::Run | Purpose::Inject => Tier::Use,
            Purpose::Read => Tier::Read,
        },
        C::Ask { .. } | C::BrowserSetPassword { .. } | C::BrowserFill { .. } => Tier::Use,
    }
}

/// The command an entry names: its wire name, a resolve's with its purpose.
pub fn entry_name(command: &Command) -> &'static str {
    match command {
        Command::Resolve { purpose, .. } => match purpose {
            Purpose::Run => "resolve-run",
            Purpose::Inject => "resolve-inject",
            Purpose::Read => "resolve-read",
        },
        command => command.name(),
    }
}

/// An entry being written: what the request named, before it ran.
pub struct Draft {
    tier: Tier,
    command: &'static str,
    items: Vec<ActivityItem>,
    fields: Vec<String>,
    /// The browser filling a form: an entry only for a card, not for an
    /// identity's address and contact details.
    cards_only: bool,
    /// Broker destination for `Command::Ask`, appended to each item's title.
    destination: Option<String>,
}

fn named(vault: &Option<String>, query: &[String]) -> Vec<ActivityItem> {
    if query.is_empty() {
        return Vec::new();
    }
    vec![ActivityItem {
        vault: vault.clone(),
        id: None,
        title: query.join(" "),
    }]
}

/// One item, named by text, in no vault: a page or a name a request gave.
fn titled(title: &str) -> Vec<ActivityItem> {
    vec![ActivityItem {
        vault: None,
        id: None,
        title: title.into(),
    }]
}

fn login(vault: &str, item: &str, title: &str) -> Vec<ActivityItem> {
    vec![ActivityItem {
        vault: Some(vault.into()),
        id: Some(item.into()),
        title: title.into(),
    }]
}

/// Adds `value` to `list` unless it is already there.
fn push_once<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn fill_name(fill: &Fill) -> String {
    match fill {
        Fill::Username => "username",
        Fill::Password => "password",
        Fill::Totp => "otp",
    }
    .into()
}

/// The draft of an entry for `command` from a `class` peer, or `None` when
/// it isn't recorded: the app's own requests (it reports its reveals and
/// copies); the `status` every command starts with and the `watch` and
/// `app-activate` that follow from it; the browser host's look-ups, which
/// come with every page (and its generator checks and drops, asked before
/// anyone chose a password, and its form look-ups); and its form fills from
/// an identity (a card fill is an entry; see [`Draft::recorded`]).
///
/// Anything else the browser host asks is recorded as a caller's would be:
/// its class rests on arguments a process can rewrite, so it never hides a
/// request. Reading Activity is never an entry, so a client that reads it on
/// every change can't feed itself.
pub fn draft(command: &Command, class: CallerClass) -> Option<Draft> {
    // Adding a device is an entry once one joins ([`admitted`]), whoever
    // asked, and not before: a code that ends unused added no one.
    if matches!(
        command,
        Command::ActivityList { .. } | Command::DeviceAdd { .. }
    ) {
        return None;
    }
    // Secrets for commands are entries from anyone.
    let daemon = matches!(command, Command::Resolve { .. } | Command::Ask { .. });
    // What a class asks without it being a request of its own.
    let quiet = match class {
        CallerClass::App => true,
        CallerClass::BrowserHost => matches!(
            command,
            Command::Status
                | Command::Watch { .. }
                | Command::AppActivate { .. }
                | Command::SiteLogins { .. }
                | Command::SiteUsed { .. }
                | Command::SiteCheck { .. }
                | Command::FormItems { .. }
                | Command::PasskeyList { .. }
                | Command::SiteGenerateCheck { .. }
                | Command::SiteGenerateDrop { .. }
                | Command::BrowserProfile
                | Command::BrowserWatch
                | Command::BrowserLoginReport { .. }
        ),
        CallerClass::AutoFill => matches!(
            command,
            Command::Status
                | Command::Watch { .. }
                | Command::AppActivate { .. }
                | Command::AutofillStatus
                | Command::AutofillIdentities
                | Command::AutofillList { .. }
        ),
        CallerClass::Caller => matches!(
            command,
            Command::Status
                | Command::Watch { .. }
                | Command::AppActivate { .. }
                | Command::BrowserProfile
                | Command::BrowserFillStatus { .. }
        ),
    };
    if quiet && !daemon {
        return None;
    }
    let (tier, name) = (tier(command), entry_name(command));
    let (items, fields) = match command {
        Command::ItemNew {
            vault,
            name,
            fields,
            ..
        } => (
            named(vault, name.as_slice()),
            fields.iter().map(|f| f.name.clone()).collect(),
        ),
        Command::ItemGet { vault, query, .. }
        | Command::ItemList { vault, query, .. }
        | Command::ItemRemove { vault, query }
        | Command::ItemRestore { vault, query } => (named(vault, query), Vec::new()),
        Command::ItemCode { vault, query } => (named(vault, query), vec!["otp".into()]),
        Command::ItemSet {
            vault,
            query,
            fields,
            unset,
            favorite,
            add_tags,
            remove_tags,
            ..
        } => {
            let mut names: Vec<String> = fields
                .iter()
                .map(|f| f.name.clone())
                .chain(unset.iter().cloned())
                .collect();
            if favorite.is_some() {
                names.push("favorite".into());
            }
            if !add_tags.is_empty() || !remove_tags.is_empty() {
                names.push("tags".into());
            }
            (named(vault, query), names)
        }
        Command::ItemUnset {
            vault,
            query,
            field,
        } => (named(vault, query), vec![field.clone()]),
        Command::HealthIgnore {
            vault, query, kind, ..
        } => (named(vault, query), vec![kind.as_str().into()]),
        // The page or app the browser host looked at, and the login it filled:
        // the login's, under that page.
        Command::SiteFill {
            origin,
            login: target,
            want,
        } => (
            login(&target.vault, &target.item, origin),
            want.iter().map(fill_name).collect(),
        ),
        Command::SiteSave {
            login: target,
            title,
            ..
        } => (
            target
                .as_ref()
                .map(|t| login(&t.vault, &t.item, title))
                .unwrap_or_else(|| titled(title)),
            vec!["username".into(), "password".into()],
        ),
        // The new login, then the provider login it signs in with.
        Command::SiteLink {
            title,
            provider,
            account,
            ..
        } => (
            titled(title)
                .into_iter()
                .chain(
                    account
                        .iter()
                        .flat_map(|a| login(&a.vault, &a.item, provider)),
                )
                .collect(),
            vec!["sign-in-with".into()],
        ),
        // The login a form was taught to (or forgotten from), under its page.
        Command::SiteRecipe {
            origin,
            login: target,
            ..
        } => (
            login(&target.vault, &target.item, origin),
            vec![deadbolt_core::site::recipe::RECIPE_FIELD.into()],
        ),
        Command::SiteUsed {
            origin,
            login: target,
        } => (login(&target.vault, &target.item, origin), Vec::new()),
        Command::PasskeyGet {
            origin, passkey, ..
        } => (login(&passkey.vault, &passkey.item, origin), Vec::new()),
        Command::FormItems { origin, .. } | Command::PasskeyCreate { origin, .. } => {
            (titled(origin), Vec::new())
        }
        Command::FormFill {
            origin,
            item,
            fields,
        } => (login(&item.vault, &item.item, origin), fields.clone()),
        Command::AutofillFill {
            service,
            login: target,
            want,
            ..
        } => {
            let page = service
                .as_ref()
                .map_or("unassociated app", |s| s.identifier.as_str());
            (
                login(&target.vault, &target.item, page),
                want.iter().map(fill_name).collect(),
            )
        }
        Command::AutofillPasskeyGet { rp_id, passkey, .. } => (
            login(&passkey.vault, &passkey.item, rp_id),
            vec!["passkey".into()],
        ),
        Command::AutofillPasskeyCreate { rp_id, .. } => (titled(rp_id), vec!["passkey".into()]),
        // The items and fields named, as given; the reply names what was
        // found. Never a value.
        Command::Resolve { refs, .. } => {
            let mut items: Vec<ActivityItem> = Vec::new();
            let mut fields: Vec<String> = Vec::new();
            for reference in refs {
                let Ok(reference) = Reference::parse(reference) else {
                    continue;
                };
                let item = ActivityItem {
                    vault: reference.vault.clone(),
                    id: None,
                    title: reference.item.clone(),
                };
                push_once(&mut items, item);
                push_once(&mut fields, reference.field);
            }
            (items, fields)
        }
        Command::Ask { broker, .. } => {
            let mut items: Vec<ActivityItem> = Vec::new();
            let mut fields: Vec<String> = Vec::new();
            for reference in &broker.refs {
                let Ok(reference) = Reference::parse(reference) else {
                    continue;
                };
                let item = ActivityItem {
                    vault: reference.vault.clone(),
                    id: None,
                    title: reference.item.clone(),
                };
                push_once(&mut items, item);
                push_once(&mut fields, reference.field);
            }
            for m in &broker.matches {
                if let deadbolt_proto::daemon::AskTargetSpec::Fuzzy {
                    query, field_hint, ..
                } = m
                {
                    push_once(
                        &mut items,
                        ActivityItem {
                            vault: broker.vault.clone(),
                            id: None,
                            title: query.clone(),
                        },
                    );
                    if let Some(fh) = field_hint {
                        push_once(&mut fields, fh.clone());
                    }
                }
            }
            (items, fields)
        }
        // The page, and that a password was made for it: never the password
        // or its id.
        Command::SiteGenerate { origin, .. }
        | Command::SiteGenerateKeep { origin, .. }
        | Command::SiteGenerateCheck { origin, .. }
        | Command::SiteGenerateDrop { origin, .. }
        | Command::BrowserSetPassword { origin, .. }
        | Command::BrowserFill { origin, .. } => (titled(origin), vec!["password".into()]),
        _ => (Vec::new(), Vec::new()),
    };
    Some(Draft {
        tier,
        command: name,
        items,
        fields,
        cards_only: class == CallerClass::BrowserHost
            && matches!(command, Command::FormFill { .. }),
        destination: match command {
            Command::Ask { broker, .. } if !broker.destination.is_empty() => {
                Some(broker.destination.clone())
            }
            _ => None,
        },
    })
}

impl Draft {
    /// Whether the request, answered with `result`, is an entry: all are
    /// but the browser's form fills from an identity.
    pub fn recorded(&self, result: &Result<Reply>) -> bool {
        !(self.cards_only
            && matches!(result, Ok(Reply::FormFill { kind, .. }) if *kind != FormKind::Card))
    }

    /// The entry, with what the reply says about the item it found.
    pub fn finish(
        mut self,
        caller: CallerInfo,
        time: u64,
        result: &Result<Reply>,
    ) -> ActivityEntry {
        let outcome = match result {
            Ok(Reply::BrowserFill { status })
                if status.state == deadbolt_proto::daemon::FillState::Refused =>
            {
                match status.reason {
                    Some(deadbolt_proto::daemon::FillReason::Locked) => Outcome::Locked,
                    Some(deadbolt_proto::daemon::FillReason::Denied) => Outcome::Refused,
                    _ => Outcome::Failed,
                }
            }
            Ok(reply) => {
                self.learn(reply);
                Outcome::Allowed
            }
            Err(error) => match crate::code(error) {
                Some(ErrorCode::Locked) => Outcome::Locked,
                Some(
                    ErrorCode::Forbidden
                    | ErrorCode::RateLimited
                    | ErrorCode::Denied
                    | ErrorCode::Cancelled
                    | ErrorCode::NotEnrolled,
                ) => Outcome::Refused,
                _ => Outcome::Failed,
            },
        };
        ActivityEntry {
            id: 0,
            time,
            caller,
            tier: self.tier,
            command: self.command.into(),
            items: self.items,
            fields: self.fields,
            outcome,
            more: 0,
        }
    }

    fn learn(&mut self, reply: &Reply) {
        let vault = self.items.first().and_then(|i| i.vault.clone());
        match reply {
            Reply::Item { item } => {
                self.items = vec![ActivityItem {
                    vault,
                    id: Some(item.id.clone()),
                    title: item.label.clone(),
                }];
                if self.command == "item-get" {
                    self.fields = item
                        .fields
                        .iter()
                        .filter(|f| !f.value.is_empty())
                        .map(|f| f.name.clone())
                        .collect();
                }
            }
            Reply::SiteSaved { login: saved, .. } => {
                let title = self
                    .items
                    .first()
                    .map(|i| i.title.clone())
                    .unwrap_or_default();
                // The saved login takes the first place; any login it names (a link's account) stays.
                let rest = self.items.split_off(self.items.len().min(1));
                self.items = login(&saved.vault, &saved.item, &title);
                self.items.extend(rest);
            }
            // Which card, on which page: "Visa •••• 4242 · https://shop.com".
            Reply::FormFill { title, .. } => {
                if let Some(item) = self.items.first_mut() {
                    item.title = format!("{title} · {}", item.title);
                }
            }
            Reply::Secrets { secrets } => {
                self.items.clear();
                self.fields.clear();
                for secret in secrets {
                    let item = ActivityItem {
                        vault: Some(secret.vault.clone()),
                        id: Some(secret.item.clone()),
                        title: secret.title.clone(),
                    };
                    push_once(&mut self.items, item);
                    push_once(&mut self.fields, secret.field.clone());
                }
            }
            Reply::Asked {
                secrets,
                auto_approved,
            } => {
                if *auto_approved {
                    self.command = "ask-auto";
                }
                self.items.clear();
                self.fields.clear();
                for secret in secrets {
                    let title = match &self.destination {
                        Some(dest) => format!("{} · {dest}", secret.title),
                        None => secret.title.clone(),
                    };
                    let item = ActivityItem {
                        vault: Some(secret.vault.clone()),
                        id: Some(secret.item.clone()),
                        title,
                    };
                    push_once(&mut self.items, item);
                    push_once(&mut self.fields, secret.field.clone());
                }
            }
            Reply::PasskeyCreated { passkey, .. }
            | Reply::AutofillPasskeyCreated { passkey, .. } => {
                let title = self
                    .items
                    .first()
                    .map(|i| i.title.clone())
                    .unwrap_or_default();
                self.items = login(&passkey.vault, &passkey.item, &title);
            }
            _ => {}
        }
    }
}

/// The entry for a device `device-add` admitted into `vault`, named `device`.
pub fn admitted(caller: CallerInfo, time: u64, vault: String, device: String) -> ActivityEntry {
    ActivityEntry {
        id: 0,
        time,
        caller,
        tier: Tier::Never,
        command: "device-add".into(),
        items: vec![ActivityItem {
            vault: Some(vault),
            id: None,
            title: device,
        }],
        fields: Vec::new(),
        outcome: Outcome::Allowed,
        more: 0,
    }
}

/// The entry for something the app showed or copied.
pub fn reported(
    caller: CallerInfo,
    time: u64,
    action: AppAction,
    vault: Option<String>,
    item: String,
    title: String,
    field: String,
) -> ActivityEntry {
    let (tier, command) = match action {
        AppAction::Reveal => (Tier::Read, "reveal"),
        AppAction::Copy => (Tier::Read, "copy"),
    };
    ActivityEntry {
        id: 0,
        time,
        caller,
        tier,
        command: command.into(),
        items: vec![ActivityItem {
            vault,
            id: Some(item),
            title,
        }],
        fields: vec![field],
        outcome: Outcome::Allowed,
        more: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadbolt_proto::daemon::AskBroker;
    use deadbolt_proto::daemon::{ResolvedSecret, Secret};

    fn ask_entry(auto_approved: bool) -> ActivityEntry {
        let cmd = Command::Ask {
            broker: AskBroker {
                matches: vec![],
                vault: None,
                refs: vec!["deadbolt://ai/OpenAI API/credential".into()],
                destination: "api.openai.com/v1".into(),
                carried: "Bearer header".into(),
                command: "python eval.py".into(),
            },
            purpose: "run eval".into(),
            no_ui: false,
        };
        let pending = draft(&cmd, CallerClass::Caller).unwrap();
        let reply = Ok(Reply::Asked {
            secrets: vec![ResolvedSecret {
                vault: "ai".into(),
                item: "item-1".into(),
                title: "OpenAI API".into(),
                field: "credential".into(),
                value: Secret::from("sk-secret".to_string()),
                file: false,
            }],
            auto_approved,
        });
        pending.finish(CallerInfo::unverified("opencode"), 1_700_000_000, &reply)
    }

    #[test]
    fn ask_records_destination_and_distinguishes_auto_approved() {
        let manual = ask_entry(false);
        assert_eq!(manual.command, "ask");
        assert_eq!(manual.items[0].title, "OpenAI API · api.openai.com/v1");
        assert_eq!(manual.fields, vec!["credential"]);

        let auto = ask_entry(true);
        assert_eq!(auto.command, "ask-auto");
        assert_eq!(auto.items[0].title, "OpenAI API · api.openai.com/v1");
    }
}
