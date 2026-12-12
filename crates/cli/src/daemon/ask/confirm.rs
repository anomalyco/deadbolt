//! A yes-or-no card on Deadbolt's Quick Panel that hands out no credential:
//! the approval for something other than a brokered secret (connecting a
//! browser profile, or signing in to a site in the person's browser). It
//! takes the one prompt slot an `ask` would, so it never stacks on top of
//! one, and an explicit `Deny` cools it down for a minute as an `ask`'s does.

use super::*;
use crate::protocol::{AskConfirm, FillReason};

/// What the card says. Every field is shown as the daemon wrote it.
pub(in crate::daemon) struct Confirm<'a> {
    /// What only this kind of request shares, so identical requests
    /// coalesce and a denied one cools down on its own.
    pub scope: &'a str,
    /// Who is asking ("Brave Browser"), as the kernel named it.
    pub caller: &'a str,
    /// The thing being approved, as its card's item title.
    pub service: &'a str,
    pub vault: &'a str,
    /// What kind of thing it is, as the item's field.
    pub field: &'a str,
    pub destination: &'a str,
    /// The headline, the note under the facts, and the allow button.
    pub title: &'a str,
    pub note: &'a str,
    pub allow: &'a str,
    /// Why, in the caller's own words (shown quoted, as unverified), or
    /// empty.
    pub purpose: &'a str,
    /// Saved login username on a single-login `browser-fill` card.
    pub username: Option<&'a str>,
    /// Saved URL host when the login matched across a sibling subdomain or
    /// shared-credential domain.
    pub saved_host: Option<&'a str>,
    /// Sign-in request id when Deadbolt's card can bring the candidate tab
    /// forward (`Open tab`) before deciding.
    pub open_tab: Option<&'a str>,
    /// Selectable candidates when the person picks among 2+ saved logins right
    /// on the approval card (empty for single-item confirmations).
    pub candidates: Vec<AskCandidate>,
}

/// Holds the single active prompt slot across a locked-start `ask-locked`
/// unlock wait, browser tab preflight, and the post-unlock confirmation card
/// so the floating card updates in place without closing or losing its slot.
pub(in crate::daemon) struct ConfirmSlot<'a> {
    id: String,
    scope: String,
    rx: watch::Receiver<Option<Settled>>,
    _guard: AskGuard<'a>,
}

impl ConfirmSlot<'_> {
    /// Returns the refusal reason if the person already denied or dismissed the
    /// card during post-unlock preflight (recording the 60s cooldown on `Deny`).
    pub(in crate::daemon) fn preflight_aborted(&mut self, daemon: &Daemon) -> Option<FillReason> {
        let settled = self.rx.borrow_and_update().clone()?;
        Some(match settled.outcome {
            Outcome::Decided(AskDecision::Deny) => {
                daemon.ask.note_denied(&self.scope, Instant::now());
                FillReason::Denied
            }
            _ if daemon.with(|_| Ok(())).is_err() => FillReason::Locked,
            _ => FillReason::Denied,
        })
    }

    /// Resolves once the person denies or dismisses the open card mid-preflight.
    pub(in crate::daemon) async fn aborted(&mut self) {
        if self.rx.borrow().is_some() {
            return;
        }
        drop(self.rx.changed().await);
    }
}

fn next_confirm_key(scope: &str) -> AskKey {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Never coalesce: each card confirms one specific request and caller;
    // a second caller while a card is open hears `busy` from `ask.enter`.
    AskKey {
        caller: format!("confirm\0{seq}"),
        scope: scope.to_owned(),
    }
}

impl Daemon {
    /// Refuses (`denied`) while `scope` cools down from a refusal.
    pub(in crate::daemon) fn ensure_confirm_not_cooling(&self, scope: &str) -> Result<()> {
        self.ask.ensure_not_cooling(&cooling_key(scope))
    }

    /// Cools `scope` down for a minute: the person turned it down.
    pub(in crate::daemon) fn note_confirm_refused(&self, scope: &str) {
        self.ask.note_denied(&cooling_key(scope), Instant::now());
    }

    /// Opens an `ask-locked` confirmation card while Deadbolt is locked and
    /// waits up to [`ASK_TIMEOUT`] for the person to unlock Deadbolt.
    /// Propagates `Err(ErrorCode::Busy)` when another prompt is already open,
    /// or returns `Ok(Err(reason))` when refused (`Denied` with a 60-second
    /// cooldown, `Expired` on caller disconnect, or `Locked` when headless,
    /// dismissed, screen-locked, or timed out).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::daemon) async fn wait_for_unlock_on_card<'a>(
        self: &'a Arc<Self>,
        conv: &Conversation,
        raw_scope: &str,
        caller: &str,
        host: &str,
        destination: &str,
        purpose: &str,
        unlocked: &mut watch::Receiver<u64>,
        mut seen_unlock: u64,
    ) -> Result<std::result::Result<ConfirmSlot<'a>, FillReason>> {
        let scope = cooling_key(raw_scope);
        if self.ask.ensure_not_cooling(&scope).is_err() {
            return Ok(Err(FillReason::Denied));
        }
        let (id, mut rx, is_leader) =
            self.ask
                .enter(next_confirm_key(&scope), true, Some(Vec::new()))?;
        let guard = AskGuard {
            daemon: self,
            id: id.clone(),
        };
        if !is_leader {
            return Err(fail(
                ErrorCode::Busy,
                "another confirmation prompt is already open",
            ));
        }
        let service = clean_text(host, 80, "browser");
        let mut shown = Card::new(&id, caller, purpose, destination, "", "").prompt(
            service,
            Vec::new(),
            String::new(),
            Vec::new(),
        );
        shown.locked = true;
        shown.confirm = Some(AskConfirm {
            title: clean_text(
                &format!("Unlock to sign in to {host}"),
                80,
                "Unlock Deadbolt",
            ),
            note: "Unlock Deadbolt to check your browser tab and review this sign-in.".into(),
            allow: "Sign in".into(),
            username: None,
            saved_host: None,
            open_tab: None,
        });
        if !self.deliver_prompt_to_app(shown).await {
            self.settle_ask(&id, Outcome::Cancelled);
            return Ok(Err(FillReason::Locked));
        }

        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();
        loop {
            if self.is_screen_locked() {
                self.settle_ask(&id, Outcome::Cancelled);
                return Ok(Err(FillReason::Locked));
            }
            if let Some(settled) = rx.borrow_and_update().clone() {
                return Ok(match settled.outcome {
                    Outcome::Decided(AskDecision::Deny) => {
                        self.ask.note_denied(&scope, Instant::now());
                        Err(FillReason::Denied)
                    }
                    _ => Err(FillReason::Locked),
                });
            }
            let current = *unlocked.borrow_and_update();
            if current != seen_unlock {
                seen_unlock = current;
                if self.is_screen_locked() {
                    self.settle_ask(&id, Outcome::Cancelled);
                    return Ok(Err(FillReason::Locked));
                }
                if self.with(|_| Ok(())).is_ok() {
                    return Ok(Ok(ConfirmSlot {
                        id,
                        scope,
                        rx,
                        _guard: guard,
                    }));
                }
            }
            tokio::select! {
                res = rx.changed() => {
                    if res.is_err() {
                        return Ok(Err(FillReason::Locked));
                    }
                }
                res = unlocked.changed() => {
                    if res.is_err() {
                        return Ok(Err(FillReason::Locked));
                    }
                }
                () = conv.closed() => {
                    self.settle_ask(&id, Outcome::Cancelled);
                    return Ok(Err(FillReason::Expired));
                }
                _ = stopping.wait_for(|s| *s) => {
                    self.settle_ask(&id, Outcome::Cancelled);
                    return Ok(Err(FillReason::Locked));
                }
                () = tokio::time::sleep_until(deadline) => {
                    self.settle_ask(&id, Outcome::Cancelled);
                    return Ok(Err(FillReason::Locked));
                }
            }
        }
    }

    /// Shows `card` on the app and waits for the person: `Ok` (with the picked
    /// [`ChosenTarget`] when `card.candidates` was non-empty) once they allow
    /// it, `denied` (and a minute's cooldown) when they refuse, `cancelled`
    /// when they dismiss it, it times out or the caller hangs up, and
    /// `interaction-required` when no app can show it.
    pub(in crate::daemon) async fn confirm_on_card(
        self: &Arc<Self>,
        conv: &Conversation,
        card: Confirm<'_>,
    ) -> Result<Option<ChosenTarget>> {
        self.confirm_on_card_in_slot(conv, None, card).await
    }

    /// Like [`Daemon::confirm_on_card`], reusing `slot` when a locked-start
    /// card already holds the active prompt slot.
    pub(in crate::daemon) async fn confirm_on_card_in_slot<'a>(
        self: &'a Arc<Self>,
        conv: &Conversation,
        slot: Option<ConfirmSlot<'a>>,
        card: Confirm<'_>,
    ) -> Result<Option<ChosenTarget>> {
        let has_candidates = !card.candidates.is_empty();
        let mut slot = match slot {
            Some(mut existing) => {
                if let Some(settled) = existing.rx.borrow_and_update().clone() {
                    return match settled.outcome {
                        Outcome::Decided(AskDecision::Deny) => {
                            self.ask.note_denied(&existing.scope, Instant::now());
                            Err(fail(
                                ErrorCode::Denied,
                                "denied (won't ask again for a minute)",
                            ))
                        }
                        _ => Err(fail(
                            ErrorCode::Cancelled,
                            "approval cancelled or timed out",
                        )),
                    };
                }
                if !self.ask.take_unlock_refresh(&existing.id, Some(Vec::new())) {
                    return Err(fail(
                        ErrorCode::Cancelled,
                        "approval cancelled or timed out",
                    ));
                }
                existing
            }
            None => {
                let scope = cooling_key(card.scope);
                self.ask.ensure_not_cooling(&scope)?;
                let (id, rx, is_leader) =
                    self.ask
                        .enter(next_confirm_key(&scope), false, Some(Vec::new()))?;
                let guard = AskGuard {
                    daemon: self,
                    id: id.clone(),
                };
                if !is_leader {
                    return Err(fail(
                        ErrorCode::Busy,
                        "another confirmation prompt is already open",
                    ));
                }
                ConfirmSlot {
                    id,
                    scope,
                    rx,
                    _guard: guard,
                }
            }
        };
        {
            let title = clean_text(card.service, 80, "browser");
            let (items, candidates) = if has_candidates {
                self.ask.offer_candidates(&slot.id, card.candidates.clone());
                (Vec::new(), card.candidates)
            } else {
                (
                    vec![AskPromptItem {
                        title: title.clone(),
                        field: clean_text(card.field, 64, "approval"),
                    }],
                    Vec::new(),
                )
            };
            let mut shown = Card::new(
                &slot.id,
                card.caller,
                card.purpose,
                card.destination,
                "",
                "",
            )
            .prompt(title, items, clean_text(card.vault, 80, ""), candidates);
            let opt_text = |raw: Option<&str>, max: usize| {
                raw.map(|s| clean_text(s, max, ""))
                    .filter(|s| !s.is_empty())
            };
            shown.confirm = Some(AskConfirm {
                title: clean_text(card.title, 80, "Approve"),
                note: clean_text(card.note, 180, ""),
                allow: clean_text(card.allow, 24, "Allow"),
                username: opt_text(card.username, 96),
                saved_host: opt_text(card.saved_host, 80),
                open_tab: opt_text(card.open_tab, 64),
            });
            if !self.deliver_prompt_to_app(shown).await {
                self.settle_ask(&slot.id, Outcome::Cancelled);
                return Err(fail(
                    ErrorCode::InteractionRequired,
                    "Deadbolt's desktop app isn't running to approve this; start Deadbolt and try again",
                ));
            }
        }
        let settled = self
            .wait_for_settlement(conv, &slot.id, &mut slot.rx, None)
            .await?;
        match settled.outcome {
            Outcome::Decided(AskDecision::AllowOnce | AskDecision::AllowSession) => {
                if has_candidates && settled.chosen.len() != 1 {
                    return Err(fail(ErrorCode::Cancelled, "no login selected"));
                }
                Ok(settled.chosen.into_iter().next())
            }
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(&slot.scope, Instant::now());
                Err(fail(
                    ErrorCode::Denied,
                    "denied (won't ask again for a minute)",
                ))
            }
            Outcome::Decided(AskDecision::Cancel) | Outcome::Cancelled | Outcome::AutoApproved => {
                Err(fail(
                    ErrorCode::Cancelled,
                    "approval cancelled or timed out",
                ))
            }
        }
    }
}

/// The ask hub's key for `scope`'s cooldown.
fn cooling_key(scope: &str) -> String {
    blake3::hash(format!("confirm\0{scope}").as_bytes())
        .to_hex()
        .to_string()
}
