//! Command dispatch: what each control request runs once the connection has
//! authenticated it, and the change stream a watcher follows.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use deadbolt_client::telemetry::{self, Ctx, Span};
use deadbolt_core::DeviceId;
use tokio::io::AsyncWriteExt;

use super::connection::Conversation;
use super::session::Session;
use super::{
    Daemon, ErrorCode, UNLOCK_REASON, autofill, biometric, generate, items, pairing, sync, watchers,
};
use crate::protocol::{CallerInfo, Change, Command, Message, Reply};

/// What a request needs from the connection it came in on.
pub(super) struct ReqCtx<'a> {
    pub conv: &'a Conversation,
    /// Who asked: the commands only some callers may make need it.
    pub caller: &'a CallerInfo,
    /// Whether this caller may be shown recovery kits.
    pub can_show_kits: bool,
    /// The browser profile the request carries (`Request::profile`).
    pub profile: Option<&'a crate::protocol::Secret>,
    /// Where the client's span sits, when the request carried one: the
    /// command's span is its child, so one trace spans both processes.
    pub trace: Option<Ctx>,
    /// The socket it came in on: `control` or `autofill`.
    pub socket: &'static str,
}

#[cfg(test)]
impl<'a> ReqCtx<'a> {
    /// A context for a test that drives [`Daemon::run`] directly.
    pub(super) fn for_tests(conv: &'a Conversation) -> Self {
        static CALLER: std::sync::OnceLock<CallerInfo> = std::sync::OnceLock::new();
        Self {
            conv,
            caller: CALLER.get_or_init(|| CallerInfo::unverified("test")),
            can_show_kits: true,
            profile: None,
            trace: None,
            socket: "control",
        }
    }
}

/// Marks `span` with how `result` ended: `ok`, or a failure and its fixed
/// code, never the error's text.
pub(super) fn finish<T>(span: &mut Span, result: &Result<T>) {
    match result {
        Ok(_) => span.ok(),
        Err(error) => span.fail(Some(error_code(error))),
    }
}

/// What a failure is, decided in one place for the reply a client gets, the
/// span and the log line: by the error's type, never its message, which can
/// quote what someone typed or read from their vault.
enum Failure<'a> {
    /// The daemon gave it a code, or it is a wrong passphrase.
    Code(ErrorCode),
    /// Touch ID's own failure, with no code yet.
    Biometric(&'a biometric::UnlockError),
    Other,
}

fn classify(error: &anyhow::Error) -> Failure<'_> {
    if let Some(code) = crate::client::code(error) {
        return Failure::Code(code);
    }
    if super::wrong_passphrase(error) {
        return Failure::Code(ErrorCode::WrongPassphrase);
    }
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<biometric::UnlockError>())
        .map_or(Failure::Other, Failure::Biometric)
}

/// The code a failure goes to the client with: the one the daemon assigned,
/// `wrong-passphrase`, `cancelled` for a Touch ID prompt the user cancelled
/// or left unanswered, else `failed`.
pub(super) fn reply_code(error: &anyhow::Error) -> ErrorCode {
    match classify(error) {
        Failure::Code(code) => code,
        Failure::Biometric(
            biometric::UnlockError::Cancelled | biometric::UnlockError::TimedOut,
        ) => ErrorCode::Cancelled,
        Failure::Biometric(_) | Failure::Other => ErrorCode::Failed,
    }
}

/// The fixed name for a failure in a span or a log line: [`reply_code`]'s
/// name, but a biometric failure keeps its finer kind (`timed-out`,
/// `invalidated`), which the wire has no code for.
pub fn error_code(error: &anyhow::Error) -> &'static str {
    match classify(error) {
        Failure::Code(code) => code.name(),
        Failure::Biometric(error) => error.kind(),
        Failure::Other => ErrorCode::Failed.name(),
    }
}

impl Daemon {
    /// Runs `command` in a `daemon.command` span when telemetry is on. The
    /// span names the command and the outcome, and an error's code, never
    /// what the request carried or the error's message.
    pub(super) async fn dispatch(
        self: Arc<Self>,
        command: Command,
        ctx: &ReqCtx<'_>,
    ) -> Result<Reply> {
        let span = match ctx.trace {
            Some(trace) => Span::child_of(trace, "daemon.command"),
            None => Span::root("daemon.command"),
        };
        let mut span = span
            .attr("command", command.name())
            .attr("caller", ctx.caller.class.name())
            .attr("socket", ctx.socket);
        // What runs inside (an unlock's Argon2id, a sync round, a passkey
        // ceremony) is this span's child and reports its own timing.
        let result = telemetry::scope(span.ctx(), self.dispatch_command(command, ctx)).await;
        finish(&mut span, &result);
        span.end();
        result
    }

    async fn dispatch_command(
        self: Arc<Self>,
        command: Command,
        ctx: &ReqCtx<'_>,
    ) -> Result<Reply> {
        // Whether it is use and holds the daemon busy: `Command::policy`.
        let policy = command.policy();
        // The guard, not a count: a cancelled request drops it with the
        // future, so it can never leave the daemon busy and defeat the idle
        // lock.
        let _busy = policy.busy.then(|| self.busy());
        if policy.keepalive {
            self.touch();
        }
        let result = self.clone().run(command, ctx).await;
        if policy.keepalive {
            self.touch();
        }
        result
    }

    pub(super) async fn run(self: Arc<Self>, command: Command, ctx: &ReqCtx<'_>) -> Result<Reply> {
        match command {
            Command::Status => Ok(Reply::Status(Box::new(self.status()))),
            Command::Stop => {
                self.cancel_biometric_prompt();
                Ok(Reply::Done)
            }
            Command::Setup {
                passphrase,
                device_name,
            } => {
                self.setup(passphrase.into_inner(), device_name).await?;
                Ok(Reply::Done)
            }
            Command::Unlock {
                passphrase,
                timeout_secs,
            } => {
                let migrated = self
                    .unlock_for(passphrase.into_inner(), timeout_secs, ctx.can_show_kits)
                    .await?;
                // DELETABLE(v1-migrate): back to `Reply::Done` alone.
                Ok(if migrated.is_empty() {
                    Reply::Done
                } else {
                    Reply::Unlocked { migrated }
                })
            }
            Command::UnlockBiometric { timeout_secs } => {
                let caller_pid = (ctx.caller.pid != 0).then_some(ctx.caller.pid);
                self.unlock_biometric_for_caller(ctx.conv, timeout_secs, UNLOCK_REASON, caller_pid)
                    .await?;
                Ok(Reply::Done)
            }
            Command::TouchIdSet { enabled } => {
                self.set_touch_id(enabled).await?;
                Ok(Reply::Done)
            }
            Command::SettingsSet {
                unlock_timeout_secs,
                lock_on_sleep,
                lock_on_screen_lock,
                clipboard_clear_secs,
                unlock_method,
                passphrase_after_secs,
            } => {
                self.set_settings(crate::config::SettingsPatch {
                    unlock_timeout_secs,
                    lock_on_sleep,
                    lock_on_screen_lock,
                    clipboard_clear_secs,
                    unlock_method,
                    passphrase_after_secs,
                })
                .await?;
                Ok(Reply::Done)
            }
            Command::Lock => {
                self.lock().await;
                Ok(Reply::Done)
            }
            Command::Watch { .. } => bail!("watch streams on a connection of its own"),
            Command::AppActivate { token } => Ok(if self.watchers.activate(token).await {
                Reply::Activated
            } else {
                Reply::NoApp
            }),
            command @ Command::ActivityReport { .. } => self.report(ctx.caller, command),
            Command::ActivityList {
                since,
                limit,
                before,
            } => self.activity_list(since, limit, before),
            Command::VaultCreate { name } => {
                let (vault, words) = self.with(|s| {
                    let (id, words) = s.create_vault_with_kit(&name)?;
                    Ok((s.vault_info(&id), words))
                })?;
                Ok(Reply::VaultCreated {
                    vault,
                    recovery_kit: crate::protocol::Secret::new(words.as_str()),
                })
            }
            Command::VaultList => Ok(Reply::Vaults {
                vaults: self.with(|s| Ok(s.vault_infos()))?,
            }),
            Command::VaultRename { vault, name } => {
                let vault = self.with(|s| {
                    let id = s.resolve(Some(&vault))?;
                    if s.name_taken(&name, Some(id)) {
                        bail!("a vault named {name} already exists");
                    }
                    s.update(id, |v, secret| {
                        v.rename(secret, name.clone()).context("renaming")
                    })?;
                    Ok(s.vault_info(&id))
                })?;
                self.push_changes();
                Ok(Reply::Vault { vault })
            }
            Command::VaultDefault { vault } => {
                let vault = self.with(|s| {
                    let id = s.resolve(Some(&vault))?;
                    s.meta.default_vault = Some(id);
                    s.save_meta()?;
                    Ok(s.vault_info(&id))
                })?;
                Ok(Reply::Vault { vault })
            }
            Command::VaultLeave {
                vault,
                force,
                delete,
            } => super::leave::leave(&self, vault, force, delete).await,
            Command::Devices { vault } => {
                let devices = self.with(|s| {
                    let id = s.resolve(vault.as_deref())?;
                    let connected: HashSet<DeviceId> =
                        s.connected_devices(s.node.connected_peers());
                    let mut devices: Vec<_> = s
                        .vault(&id)
                        .members()
                        .map(|member| s.device_info(&member, &connected))
                        .collect();
                    devices
                        .sort_by(|a, b| (!a.this, &a.name, &a.id).cmp(&(!b.this, &b.name, &b.id)));
                    Ok(devices)
                })?;
                Ok(Reply::Devices { devices })
            }
            Command::DeviceRemove { vault, device } => {
                let (vault, device) = self.with(|s| {
                    let id = s.resolve(vault.as_deref())?;
                    let target = s.resolve_device(&id, &device)?;
                    if target == s.id {
                        bail!("cannot remove this device; remove it from another device");
                    }
                    let info = s.device_info(&target, &HashSet::new());
                    s.update(id, |v, secret| {
                        v.remove(secret, target).context("removing device")
                    })?;
                    self.refresh(s);
                    Ok((s.vault_info(&id), info))
                })?;
                self.push_changes();
                Ok(Reply::Device { vault, device })
            }
            command @ (Command::DeviceRemoveStolen { .. }
            | Command::VaultConfirmReinstated { .. }
            | Command::VaultStatus { .. }
            | Command::RecoveryRotate { .. }) => self.recovery_command(command),
            command @ (Command::RemoteSet { .. }
            | Command::RemoteShow { .. }
            | Command::RemoteSync { .. }
            | Command::RemoteRemove { .. }
            | Command::Recover { .. }) => self.remote_command(command).await,
            Command::Sync { vault } => {
                let only =
                    self.with(|s| vault.as_deref().map(|v| s.resolve(Some(v))).transpose())?;
                self.wait_ready().await?;
                Ok(Reply::Sync {
                    peers: sync::sync_all(&self, only).await?,
                })
            }
            Command::Join {
                code,
                device_name,
                passphrase,
            } => pairing::join(&self, ctx.conv, code, device_name, passphrase).await,
            Command::DeviceAdd { vault, mode } => {
                pairing::add(&self, ctx.conv, ctx.caller, vault, mode).await
            }
            Command::ItemGet {
                vault,
                query,
                otp,
                ssh_private,
                files,
                deleted,
            } => {
                // Pin the resolved (vault, item) in one lock acquisition so a
                // non-SSH lookup returns directly without re-resolving and an
                // SSH export refuses any identity drift while Touch ID is up.
                let needs_confirm = ssh_private && self.asks_before_ssh_export(ctx.caller);
                let (vault_id, initial) = self.with(|s| {
                    let vault_id = s.resolve(vault.as_deref())?;
                    let item = items::get(
                        s,
                        vault.as_deref(),
                        &query,
                        otp,
                        ssh_private && !needs_confirm,
                        &files,
                        deleted,
                    )?;
                    Ok((vault_id, item))
                })?;
                if !needs_confirm || initial.kind != "ssh" {
                    return Ok(Reply::Item { item: initial });
                }
                self.confirm_ssh_export(ctx.caller, ctx.conv, &initial.label)
                    .await?;
                let item = self.with(|s| {
                    let fresh_vault = s.resolve(vault.as_deref())?;
                    if fresh_vault != vault_id {
                        return Err(super::fail(
                            ErrorCode::Cancelled,
                            "an item changed while waiting for Touch ID; try again",
                        ));
                    }
                    let fresh =
                        items::get(s, vault.as_deref(), &query, otp, true, &files, deleted)?;
                    if fresh.id != initial.id {
                        return Err(super::fail(
                            ErrorCode::Cancelled,
                            "an item changed while waiting for Touch ID; try again",
                        ));
                    }
                    Ok(fresh)
                })?;
                Ok(Reply::Item { item })
            }
            Command::ItemCode { vault, query } => Ok(Reply::Code {
                code: self.with(|s| {
                    items::code(s, vault.as_deref(), &query, crate::config::wall_clock())
                })?,
            }),
            Command::ItemList {
                vault,
                query,
                kind,
                deleted,
                tags,
                favorites,
            } => Ok(Reply::Items {
                items: self.with(|s| {
                    items::list_filtered(
                        s,
                        vault.as_deref(),
                        &query,
                        kind.as_deref(),
                        deleted,
                        &tags,
                        favorites,
                    )
                })?,
            }),
            Command::TagList { vault } => Ok(Reply::Tags {
                tags: self.with(|s| items::tags(s, vault.as_deref()))?,
            }),
            Command::ItemNew {
                vault,
                kind,
                name,
                fields,
                favorite,
                tags,
            } => self.item_write(|s| {
                items::create_with(s, vault.as_deref(), &kind, name, fields, favorite, tags)
            }),
            Command::ItemSet {
                vault,
                query,
                fields,
                name,
                unset,
                favorite,
                add_tags,
                remove_tags,
            } => self.item_write(|s| {
                items::set_with(
                    s,
                    vault.as_deref(),
                    &query,
                    fields,
                    name,
                    &unset,
                    favorite,
                    &add_tags,
                    &remove_tags,
                )
            }),
            Command::ItemUnset {
                vault,
                query,
                field,
            } => self.item_write(|s| items::unset(s, vault.as_deref(), &query, &field)),
            Command::ItemRemove { vault, query } => {
                // Resolve once before consent: a renamed item, default-vault
                // change or sync during Touch ID must not retarget the delete.
                let (vault, id, passkey) = self.with(|s| {
                    let vault = s.resolve(vault.as_deref())?;
                    let item = items::find_live(s.vault(&vault), &query)?;
                    Ok((vault, item.id, item.kind == "passkey"))
                })?;
                if passkey {
                    self.verify_user(
                        ctx.conv,
                        crate::protocol::Verify::Preferred,
                        "delete a saved passkey",
                        None,
                    )
                    .await?;
                }
                self.item_write(|s| items::remove_id(s, vault, id))
            }
            Command::ItemRestore { vault, query } => {
                self.item_write(|s| items::restore(s, vault.as_deref(), &query))
            }
            Command::Import {
                vault,
                export,
                files,
                apply,
                by_vault,
            } => {
                // Mapping needs no session: it runs before taking the lock.
                let parsed = crate::import::parse_with(export.expose(), &files)?;
                drop((export, files));
                let (report, created) = self.with(|s| {
                    let (report, created) =
                        super::import::import(s, vault.as_deref(), parsed, apply, by_vault)?;
                    let created = created
                        .into_iter()
                        .map(|(id, words)| crate::protocol::CreatedVault {
                            vault: s.vault_info(&id),
                            recovery_kit: crate::protocol::Secret::new(words.as_str()),
                        })
                        .collect();
                    Ok((report, created))
                })?;
                if apply {
                    self.push_changes();
                }
                Ok(Reply::Import { report, created })
            }
            Command::ImportKeepass {
                vault,
                path,
                passphrase,
                key_file,
                apply,
            } => {
                // Mapping needs no session: it runs before taking the lock.
                let parsed = crate::import::keepass::import(
                    std::path::Path::new(&path),
                    passphrase.expose(),
                    key_file.as_deref().map(std::path::Path::new),
                )?;
                drop((passphrase, path, key_file));
                let (report, created) = self.with(|s| {
                    let (report, created) =
                        super::import::import(s, vault.as_deref(), parsed, apply, false)?;
                    let created = created
                        .into_iter()
                        .map(|(id, words)| crate::protocol::CreatedVault {
                            vault: s.vault_info(&id),
                            recovery_kit: crate::protocol::Secret::new(words.as_str()),
                        })
                        .collect();
                    Ok((report, created))
                })?;
                if apply {
                    self.sync_now.notify_one();
                }
                Ok(Reply::Import { report, created })
            }
            Command::SendCreate {
                secret,
                sealed,
                opens,
                ttl_secs,
                label,
            } => {
                self.send_create(secret, sealed, opens, ttl_secs, label)
                    .await
            }
            Command::SendList => Ok(self.send_list().await),
            Command::SendShow { id } => self.send_show(&id).await,
            Command::SendRevoke { id } => self.send_revoke(&id).await,
            Command::SendWait { id } => self.send_wait(&id, ctx.conv).await,
            Command::Generate {
                length,
                symbols,
                url,
            } => Ok(Reply::Password {
                password: deadbolt_core::site_password::generate_for_url(
                    url.as_deref(),
                    length,
                    symbols,
                )?
                .into(),
            }),
            Command::SiteLogins { origin } => {
                let (site, logins) = self.with(|s| autofill::list(s, &origin))?;
                Ok(Reply::SiteLogins { site, logins })
            }
            Command::SiteFill {
                origin,
                login,
                want,
            } => Ok(Reply::SiteFill {
                values: self.with(|s| {
                    autofill::fill(s, &origin, &login, &want, crate::config::wall_clock())
                })?,
            }),
            Command::SiteGenerateCheck { origin, field } => {
                generate::check(&origin, &generate::field_rules(&field))?;
                Ok(Reply::Done)
            }
            Command::SiteGenerate { origin, field } => {
                let password = crate::protocol::Secret::new(
                    generate::generate(&origin, &generate::field_rules(&field))?.as_str(),
                );
                let id =
                    self.with(|s| s.generated.offer(&origin, password.clone(), s.elapsed()))?;
                Ok(Reply::SiteGenerated { password, id })
            }
            Command::SiteGenerateKeep { origin, id } => {
                self.with(|s| s.generated.keep(&origin, &id, s.elapsed()))?;
                Ok(Reply::Done)
            }
            Command::SiteGenerateDrop { origin, id } => {
                self.with(|s| {
                    s.generated.drop_candidate(&origin, &id);
                    Ok(())
                })?;
                Ok(Reply::Done)
            }
            Command::SiteCheck {
                origin,
                username,
                password,
            } => {
                let (status, matches) = self.with(|s| {
                    let password = s.generated.resolve(&origin, &password, s.elapsed())?;
                    autofill::check(s, &origin, username.as_deref(), &password)
                })?;
                Ok(Reply::SiteCheck { status, matches })
            }
            Command::SiteSave {
                origin,
                login,
                title,
                url,
                username,
                password,
            } => {
                let (login, created) = self.with(|s| {
                    let secret = s.generated.resolve(&origin, &password, s.elapsed())?;
                    let saved = autofill::save(
                        s,
                        autofill::Save {
                            origin: &origin,
                            login: login.as_ref(),
                            title: &title,
                            url: &url,
                            username: &username,
                            password: &secret,
                        },
                    )?;
                    s.generated.saved(&password);
                    Ok(saved)
                })?;
                self.push_changes();
                Ok(Reply::SiteSaved { login, created })
            }
            Command::SiteLink {
                origin,
                title,
                url,
                provider,
                account,
            } => {
                let (login, created) = self.with(|s| {
                    autofill::link(
                        s,
                        autofill::Link {
                            origin: &origin,
                            title: &title,
                            url: &url,
                            provider: &provider,
                            account: account.as_ref(),
                            test_hosts: crate::config::test_env("DEADBOLT_TEST_PROVIDER_HOSTS")
                                .as_deref()
                                == Some("1"),
                        },
                    )
                })?;
                if created {
                    self.push_changes();
                }
                Ok(Reply::SiteSaved { login, created })
            }
            Command::SiteRecipe {
                origin,
                login,
                recipe,
            } => {
                let changed =
                    self.with(|s| autofill::save_recipe(s, &origin, &login, recipe.as_deref()))?;
                if changed {
                    self.push_changes();
                }
                Ok(Reply::Done)
            }
            Command::SiteUsed { origin, login } => {
                self.with(|s| {
                    autofill::note_used(s, &origin, &login, crate::config::wall_clock())
                })?;
                Ok(Reply::Done)
            }
            Command::FormItems { origin, kinds } => self.form_items(&origin, &kinds),
            Command::FormFill {
                origin,
                item,
                fields,
            } => self.form_fill(&origin, &item, &fields, ctx.conv).await,
            command @ (Command::PasskeyList { .. }
            | Command::PasskeyCreate { .. }
            | Command::PasskeyGet { .. }) => self.passkey(command, ctx.conv).await,
            Command::RunTaint | Command::RunUntaint { .. } => {
                bail!("runs are answered with the caller")
            }
            Command::Resolve { refs, purpose } => {
                self.resolve(ctx.caller, ctx.conv, &refs, purpose).await
            }
            Command::Ask {
                broker,
                purpose,
                no_ui,
            } => self.ask(ctx.caller, ctx.conv, broker, purpose, no_ui).await,
            Command::AskDecide {
                id,
                decision,
                chosen,
            } => {
                self.ask_decide(ctx.caller, ctx.conv, &id, decision, chosen)
                    .await
            }
            Command::BrowserEnroll => self.browser_enroll(ctx.caller, ctx.conv, ctx.profile).await,
            Command::BrowserProfile => self.browser_profile(ctx.caller, ctx.profile),
            Command::BrowserProfiles => self.browser_profiles(),
            Command::BrowserForget { id } => self.browser_forget(&id),
            Command::BrowserSetPassword {
                origin,
                vault,
                item,
                title,
                username,
                purpose,
            } => {
                self.browser_set_password(
                    ctx.caller,
                    ctx.conv,
                    &origin,
                    vault.as_deref(),
                    item.as_deref(),
                    title.as_deref(),
                    username.as_deref(),
                    &purpose,
                )
                .await
            }
            Command::BrowserFill {
                origin,
                vault,
                item,
                match_query,
                purpose,
                wait,
                no_ui,
            } => {
                self.browser_fill(
                    ctx.caller,
                    ctx.conv,
                    &origin,
                    vault.as_deref(),
                    item.as_deref(),
                    match_query.as_deref(),
                    &purpose,
                    wait,
                    no_ui,
                )
                .await
            }
            Command::BrowserFillStatus { request, wait } => {
                self.browser_fill_status(ctx.conv, &request, wait).await
            }
            Command::BrowserFillFocus { request } => self.browser_fill_focus(ctx.caller, &request),
            Command::BrowserLoginReport { request, report } => {
                self.browser_login_report(ctx.profile, &request, report)
            }
            // Streamed by the connection, before any dispatch.
            Command::BrowserWatch => Err(super::fail(
                ErrorCode::Forbidden,
                "browser-watch streams on the control socket only",
            )),
            command @ (Command::Health { .. }
            | Command::HealthIgnore { .. }
            | Command::BreachChecksSet { .. }) => self.health_command(command).await,
            Command::SshGenerate { kind, comment } => self.ssh_generate(kind, comment.as_deref()),
            Command::SshInspect {
                private_key,
                passphrase,
                comment,
            } => self.ssh_inspect(&private_key, passphrase.as_ref(), comment.as_deref()),
            command @ (Command::AutofillStatus
            | Command::AutofillIdentities
            | Command::AutofillList { .. }
            | Command::AutofillFill { .. }
            | Command::AutofillPasskeyGet { .. }
            | Command::AutofillPasskeyCreate { .. }) => {
                self.macos_autofill(command, ctx.conv).await
            }
        }
    }

    /// Runs a local item write, then syncs it out right away.
    pub(super) fn item_write(
        &self,
        f: impl FnOnce(&mut Session) -> Result<crate::protocol::ItemInfo>,
    ) -> Result<Reply> {
        let item = self.with(f)?;
        self.push_changes();
        Ok(Reply::Item { item })
    }

    /// Streams changes to one watcher until it hangs up or the daemon stops.
    /// A watcher that stops reading is dropped after [`watchers::SEND_TIMEOUT`];
    /// publishing never waits for it.
    /// Streams `subscription`'s changes until the client hangs up or the
    /// daemon stops.
    pub(super) async fn watch(
        &self,
        conv: &Conversation,
        subscription: watchers::Subscription<'_>,
    ) -> Result<()> {
        let send = |change| async move {
            tokio::time::timeout(
                watchers::SEND_TIMEOUT,
                conv.send(&Message::Change { change }),
            )
            .await
            .context("the watcher stopped reading")?
        };
        send(Change::Watching).await?;
        loop {
            let changes = tokio::select! {
                changes = subscription.next() => changes,
                () = conv.closed() => return Ok(()),
            };
            for change in changes {
                let stopping = change == Change::Stopping;
                send(change).await?;
                if stopping {
                    conv.send(&Message::Ok { reply: Reply::Done }).await?;
                    conv.write.lock().await.shutdown().await?;
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::DaemonError;

    /// A failure is named by its code, never by its message: the message can
    /// quote what someone typed or an item's title, and both reach the log.
    #[test]
    fn a_failure_is_named_by_its_code_never_its_message() {
        let error = anyhow::Error::new(DaemonError {
            code: ErrorCode::NotFound,
            message: "the item \"My Bank\" is gone".into(),
        });
        assert_eq!(error_code(&error), "not-found");

        let error = anyhow::Error::new(biometric::UnlockError::Invalidated(
            "hunter22 is the passphrase".into(),
        ));
        assert_eq!(error_code(&error), "invalidated");

        // A failure the daemon didn't assign a code to is just "failed".
        let error = anyhow::anyhow!("could not save the login for my-bank.example");
        assert_eq!(error_code(&error), "failed");
        assert!(!error_code(&error).contains("my-bank"));
    }
}
