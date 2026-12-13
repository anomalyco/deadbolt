//! An approved password change is never retried or rolled back on a missing
//! browser acknowledgement. The site could already have accepted the value.

use super::*;
use crate::daemon::ask::{caller_display, clean_text};
use deadbolt_engine::autofill::{self, PasswordPlan};

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::daemon) async fn browser_set_password(
        self: &Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        origin: &str,
        vault: Option<&str>,
        item: Option<&str>,
        title: Option<&str>,
        username: Option<&str>,
        purpose: &str,
    ) -> Result<Reply> {
        let request = new_id()?;
        let Ok(origin) = page_origin(origin) else {
            return Ok(refused(&request, FillReason::OriginMismatch));
        };
        if !origin.starts_with("https://") || origin.len() > 160 {
            return Ok(refused(&request, FillReason::OriginMismatch));
        }
        let scope = format!("browser-set-password\0{origin}");
        if purpose.trim().is_empty() || self.ensure_confirm_not_cooling(&scope).is_err() {
            return Ok(refused(&request, FillReason::Denied));
        }
        let plan = self.with(|s| {
            let plan = match (item, title, username) {
                (Some(query), None, None) if !query.trim().is_empty() => {
                    let id = vault
                        .map(|q| s.resolve(Some(q)).map(|v| v.to_string()))
                        .transpose()?;
                    let (_, logins) = autofill::list(s, &origin)?;
                    let mut fits = logins.iter().filter(|l| {
                        l.has_password
                            && matches_item(l, query)
                            && id.as_ref().is_none_or(|id| id == &l.login.vault)
                    });
                    let Some(one) = fits.next() else {
                        return Ok(Err(FillReason::NoLogin));
                    };
                    if fits.next().is_some() {
                        return Ok(Err(FillReason::AmbiguousLogin));
                    }
                    PasswordPlan::update(s, &origin, &one.login)?
                }
                (None, Some(title), Some(username)) => {
                    PasswordPlan::create(s, &origin, vault, title, username)?
                }
                _ => return Ok(Err(FillReason::NoLogin)),
            };
            Ok(Ok((s.epoch, plan)))
        });
        let (epoch, plan) = match plan {
            Ok(Ok(v)) => v,
            Ok(Err(reason)) => return Ok(refused(&request, reason)),
            Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {
                return Ok(refused(&request, FillReason::Locked));
            }
            Err(_) => return Ok(refused(&request, FillReason::NoLogin)),
        };
        // Never approve truncated or directionally misleading account text.
        if clean_text(plan.title(), 80, "") != plan.title()
            || clean_text(plan.username(), 96, "") != plan.username()
            || clean_text(plan.vault_name(), 80, "") != plan.vault_name()
        {
            return Ok(refused(&request, FillReason::NoLogin));
        }
        let entry = self.start_login(&request, epoch)?;
        let finish = |reason| {
            entry.set(FillState::Refused, Some(reason));
            Ok(Reply::BrowserFill {
                status: entry.status.borrow().clone(),
            })
        };
        let (browser, tab) = match self
            .preflight(conv, &entry, &request, &origin, None, true)
            .await
        {
            Ok(found) => found,
            Err(reason) => return finish(reason),
        };
        let create = item.is_none();
        let who = caller_display(caller);
        let (headline, field, allow) = if create {
            ("Generate & save new login", "create-login", "Save login")
        } else {
            (
                "Generate & update password",
                "update-password",
                "Update password",
            )
        };
        if self.confirm_on_card(conv, Confirm {
            scope: &scope, caller: &who, service: plan.title(), vault: plan.vault_name(), field,
            destination: &origin, title: headline, note: "Saves before filling. You submit the form. The caller never gets the password.",
            allow, purpose, username: Some(plan.username()), saved_host: None,
            open_tab: Some(&request), candidates: Vec::new(),
        }).await.is_err() {
            return finish(FillReason::Denied);
        }
        let touch = crate::config::Config::load(&self.paths.config).is_ok_and(|c| c.touch_id());
        if touch || self.can_verify() {
            let reason = format!("{headline} for {origin}");
            if !self.can_verify()
                || !matches!(
                    self.verify_user(conv, Verify::Required, &reason, None)
                        .await,
                    Ok(true)
                )
            {
                self.note_confirm_refused(&scope);
                return finish(FillReason::Denied);
            }
        }
        if entry.status.borrow().is_final() {
            return finish(FillReason::Locked);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        *lock(&entry.ready) = Some(tx);
        if self
            .watchers
            .send_login(Some(browser.conn), |_| BrowserLogin::PasswordPrepare {
                request: request.clone(),
                origin: origin.clone(),
                tab: tab.tab,
                document: tab.document.clone(),
                username: plan.username().into(),
                create,
            })
            == 0
        {
            return finish(FillReason::ExtensionAsleepReloadTab);
        }
        let field = tokio::select! {
            biased;
            () = conv.closed() => return finish(FillReason::Expired),
            answer = tokio::time::timeout(PREFLIGHT, rx) => match answer {
                Ok(Ok(Some(field))) => field,
                Ok(Ok(None)) => return finish(FillReason::NoForm),
                _ => return finish(FillReason::Expired),
            },
        };

        // Keep the session lock through dispatch: locking cannot interleave
        // with the durable append and deliver a late fill after cancellation.
        let sent = self.with(|s| {
            if s.epoch != epoch || entry.status.borrow().is_final() || *conv.closed.borrow() {
                return Ok(None);
            }
            let password = plan.commit(s, &field)?;
            entry
                .committed
                .store(true, std::sync::atomic::Ordering::Release);
            *lock(&entry.pinned) = Some(browser);
            Ok(Some(self.watchers.send_login(Some(browser.conn), |_| {
                BrowserLogin::PasswordFill {
                    request: request.clone(),
                    origin: origin.clone(),
                    tab: tab.tab,
                    document: tab.document.clone(),
                    password: password.clone(),
                }
            })))
        });
        let sent = match sent {
            Ok(Some(n)) => n,
            Ok(None) => return finish(FillReason::Expired),
            Err(_) => return finish(FillReason::Failed),
        };
        self.push_changes();
        if sent > 0 {
            let (status, _) = entry.settle(conv, Instant::now() + STEP, true).await;
            if status.is_final() {
                return Ok(Reply::BrowserFill { status });
            }
            self.watchers
                .send_login(Some(browser.conn), |_| BrowserLogin::Cancel {
                    request: request.clone(),
                });
        }
        finish(FillReason::Expired)
    }
}
