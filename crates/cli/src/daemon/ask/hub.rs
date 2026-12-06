use super::*;

pub(super) struct ResolvedBroker {
    pub(super) secrets: Vec<ResolvedSecret>,
    pub(super) targets: Vec<ResolvedTarget>,
    pub(super) service: String,
    pub(super) vault: String,
    pub(super) vault_hint: Option<VaultId>,
    pub(super) auto_approved: bool,
    pub(super) session_epoch: u64,
}

impl AskHub {
    pub(super) fn offer_candidates(&self, id: &str, candidates: Vec<AskCandidate>) {
        if let Some(active) = lock(&self.state).active.as_mut().filter(|a| a.id == id) {
            active.candidates = candidates;
        }
    }

    pub(super) fn choose(&self, id: &str, chosen: &[ChosenTarget]) -> Result<()> {
        let mut state = lock(&self.state);
        let active = state
            .active
            .as_mut()
            .filter(|a| a.id == id)
            .ok_or_else(|| fail(ErrorCode::Cancelled, "approval is no longer pending"))?;
        if active.candidates.is_empty() {
            if !chosen.is_empty() {
                bail!("unexpected selection");
            }
        } else {
            let spec_count = active
                .candidates
                .iter()
                .map(|c| c.target.spec + 1)
                .max()
                .unwrap_or(1);
            if chosen.len() != spec_count
                || chosen.iter().enumerate().any(|(i, c)| {
                    c.spec != i || !active.candidates.iter().any(|cand| &cand.target == c)
                })
            {
                bail!("select a displayed credential");
            }
        }
        active.chosen = chosen.to_vec();
        Ok(())
    }

    pub(super) fn attach_flight(&self, id: &str, flight: OutFlight) -> bool {
        let mut state = lock(&self.state);
        if let Some(active) = state.active.as_mut().filter(|a| a.id == id) {
            active.out_flight = Some(flight);
            drop(state);
            self.mailbox_wake.notify_waiters();
            return true;
        }
        false
    }

    pub(super) fn active_flight(&self) -> Option<(OutFlight, Option<Vec<ResolvedTarget>>)> {
        let state = lock(&self.state);
        let active = state.active.as_ref()?;
        Some((active.out_flight.clone()?, active.targets.clone()))
    }

    pub(super) fn has_active(&self) -> bool {
        lock(&self.state).active.is_some()
    }

    pub(super) fn enter_remote(
        &self,
        id: String,
        remote: IncomingRemote,
        candidates: Vec<AskCandidate>,
    ) -> bool {
        let mut state = lock(&self.state);
        if state.active.is_some() || state.seen_remote.contains(&remote.req_hash) {
            return false;
        }
        if state.seen_remote.len() >= 1024 {
            state.seen_remote.clear();
        }
        let (tx, rx) = watch::channel(None);
        state.active = Some(ActiveAsk {
            id,
            key: AskKey {
                caller: "remote".into(),
                scope: deadbolt_core::hex(&remote.req_hash),
            },
            locked_start: false,
            targets: remote.expected_targets.clone(),
            tx,
            rx,
            waiters: 1,
            candidates,
            chosen: Vec::new(),
            out_flight: None,
            incoming_remote: Some(remote),
        });
        true
    }

    /// Marks an incoming remote prompt as deciding or dismisses it on `Deny`/`Cancel`.
    pub(super) fn begin_remote_decide(
        &self,
        id: &str,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<Option<(IncomingRemote, Vec<ChosenTarget>)>> {
        let mut state = lock(&self.state);
        let Some(is_remote) = state
            .active
            .as_ref()
            .filter(|a| a.id == id)
            .map(|a| a.incoming_remote.is_some())
        else {
            return Ok(None);
        };
        if !is_remote {
            return Ok(None);
        }
        if matches!(decision, AskDecision::Cancel | AskDecision::Deny) {
            if let Some(active) = state.active.take() {
                if let Some(rem) = &active.incoming_remote {
                    state.seen_remote.insert(rem.req_hash);
                }
                active.settle(Outcome::Cancelled, None);
            }
            return Ok(None);
        }
        drop(state);
        self.choose(id, chosen)?;
        let mut state = lock(&self.state);
        let active = state
            .active
            .as_mut()
            .filter(|a| a.id == id)
            .ok_or_else(|| fail(ErrorCode::Cancelled, "approval is no longer pending"))?;
        let chosen_copy = active.chosen.clone();
        let rem = active
            .incoming_remote
            .as_mut()
            .ok_or_else(|| fail(ErrorCode::Cancelled, "approval is no longer pending"))?;
        if rem.deciding {
            return Err(fail(
                ErrorCode::Busy,
                "Touch ID verification already in progress",
            ));
        }
        rem.deciding = true;
        Ok(Some((rem.clone(), chosen_copy)))
    }

    pub(super) fn abort_remote_decide(&self, id: &str) {
        let mut state = lock(&self.state);
        if let Some(rem) = state
            .active
            .as_mut()
            .filter(|a| a.id == id)
            .and_then(|a| a.incoming_remote.as_mut())
        {
            rem.deciding = false;
        }
    }

    pub(super) fn finish_remote_decide(&self, id: &str, req_hash: &[u8; 32]) -> bool {
        let mut state = lock(&self.state);
        if state.active.as_ref().is_some_and(|a| {
            a.id == id
                && a.incoming_remote
                    .as_ref()
                    .is_some_and(|r| &r.req_hash == req_hash)
        }) && let Some(active) = state.active.take()
        {
            state.seen_remote.insert(*req_hash);
            active.settle(Outcome::Decided(AskDecision::AllowOnce), None);
            return true;
        }
        false
    }

    pub(super) fn withdraw_remote(
        &self,
        withdraw: &deadbolt_core::approve::SignedWithdraw,
    ) -> Option<String> {
        let mut state = lock(&self.state);
        let matches = state.active.as_ref().and_then(|a| {
            let rem = a.incoming_remote.as_ref()?;
            withdraw.verify(&rem.signed.request).ok()?;
            Some((a.id.clone(), rem.req_hash))
        })?;
        let active = state.active.take()?;
        state.seen_remote.insert(matches.1);
        active.settle(Outcome::Cancelled, None);
        Some(matches.0)
    }

    pub(super) fn settle_remote_answer(
        &self,
        req_hash: &[u8; 32],
        outcome: Outcome,
        granted: Option<RemoteGranted>,
    ) -> Option<(String, OutFlight)> {
        let mut state = lock(&self.state);
        let matches = state.active.as_ref().is_some_and(|a| {
            a.out_flight
                .as_ref()
                .is_some_and(|f| &f.req_hash == req_hash)
        });
        if !matches {
            return None;
        }
        let mut active = state.active.take()?;
        let id = active.id.clone();
        let flight = active.out_flight.take()?;
        active.settle(outcome, granted);
        Some((id, flight))
    }

    pub fn on_locked(&self) -> Option<String> {
        *lock(&self.bg_task) = None;
        let mut state = lock(&self.state);
        state.leases.clear();
        state.seen_remote.clear();
        let active = state.active.take()?;
        let id = active.id.clone();
        active.settle(Outcome::Cancelled, None);
        Some(id)
    }

    pub fn on_unlocked(&self) {
        self.unlocked.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn cancel_active(&self) -> Option<String> {
        *lock(&self.bg_task) = None;
        let mut state = lock(&self.state);
        let active = state.active.take()?;
        let id = active.id.clone();
        active.settle(Outcome::Cancelled, None);
        Some(id)
    }

    pub(super) fn is_cooling_down(&self, scope: &str, now: Instant) -> bool {
        let mut state = lock(&self.state);
        state.denied_until.retain(|_, until| *until > now);
        state.denied_until.contains_key(scope)
    }

    pub(super) fn note_denied(&self, scope: &str, now: Instant) {
        let mut state = lock(&self.state);
        state
            .denied_until
            .insert(scope.to_string(), now + DENY_COOLDOWN);
    }

    pub(super) fn has_live_lease(
        &self,
        key: &AskKey,
        epoch: u64,
        targets: &[ResolvedTarget],
        now: Instant,
    ) -> bool {
        self.leased_targets(key, epoch, now)
            .is_some_and(|leased| leased == targets)
    }

    pub(super) fn leased_targets(
        &self,
        key: &AskKey,
        epoch: u64,
        now: Instant,
    ) -> Option<Vec<ResolvedTarget>> {
        let mut state = lock(&self.state);
        state.leases.retain(|_, entry| entry.until > now);
        state
            .leases
            .get(key)
            .filter(|entry| entry.epoch == epoch)
            .map(|entry| entry.targets.clone())
    }

    pub(super) fn grant_lease(
        &self,
        key: AskKey,
        epoch: u64,
        targets: Vec<ResolvedTarget>,
        now: Instant,
    ) {
        let mut state = lock(&self.state);
        state.leases.insert(
            key,
            LeaseEntry {
                until: now + SESSION_LEASE,
                epoch,
                targets,
            },
        );
    }

    pub(super) fn enter(
        &self,
        key: AskKey,
        locked_start: bool,
        targets: Option<Vec<ResolvedTarget>>,
    ) -> Result<(String, watch::Receiver<Option<Settled>>, bool)> {
        let mut state = lock(&self.state);
        if let Some(active) = state.active.as_mut() {
            if active.incoming_remote.is_none() && active.key == key {
                active.waiters += 1;
                return Ok((active.id.clone(), active.rx.clone(), false));
            }
            return Err(fail(
                ErrorCode::Busy,
                "another approval prompt is already open; wait up to a minute and retry",
            ));
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("generating ask id: {e}"))?;
        let id = deadbolt_engine::hex(&bytes);
        let (tx, rx) = watch::channel(None);
        state.active = Some(ActiveAsk {
            id: id.clone(),
            key,
            locked_start,
            targets,
            tx,
            rx: rx.clone(),
            waiters: 1,
            candidates: Vec::new(),
            chosen: Vec::new(),
            out_flight: None,
            incoming_remote: None,
        });
        Ok((id, rx, true))
    }

    pub(super) fn take_unlock_refresh(
        &self,
        id: &str,
        targets: Option<Vec<ResolvedTarget>>,
    ) -> bool {
        let mut state = lock(&self.state);
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        if active.id != id || !active.locked_start {
            return false;
        }
        active.locked_start = false;
        active.targets = targets;
        true
    }

    pub(super) fn is_locked_start(&self, id: &str) -> bool {
        lock(&self.state)
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.locked_start)
    }

    pub(super) fn decide(&self, id: &str, outcome: Outcome) -> (bool, Option<OutFlight>) {
        let mut state = lock(&self.state);
        if state
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.incoming_remote.is_none())
            && let Some(mut active) = state.active.take()
        {
            let flight = active.out_flight.take();
            active.settle(outcome, None);
            return (true, flight);
        }
        (false, None)
    }

    pub(super) fn leave(&self, id: &str) -> (bool, Option<OutFlight>) {
        let mut state = lock(&self.state);
        let Some(active) = state.active.as_mut() else {
            return (false, None);
        };
        if active.id != id || active.incoming_remote.is_some() {
            return (false, None);
        }
        active.waiters = active.waiters.saturating_sub(1);
        if active.waiters == 0
            && let Some(mut done) = state.active.take()
        {
            let flight = done.out_flight.take();
            done.settle(Outcome::Cancelled, None);
            return (true, flight);
        }
        (false, None)
    }
}

pub(super) struct AskGuard<'a> {
    pub(super) daemon: &'a Arc<Daemon>,
    pub(super) id: String,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        let (cleared, flight) = self.daemon.ask.leave(&self.id);
        if cleared {
            self.daemon.watchers.clear_ask(self.id.clone());
            if let Some(flight) = flight {
                self.daemon.retire_flight(flight, WithdrawReason::Cancelled);
            }
        }
    }
}

impl Daemon {
    pub(super) fn inspect_broker_refs(&self, parsed: &[Reference]) -> Result<ResolvedBroker> {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| {
            let now = crate::config::wall_clock();
            let session_epoch = s.epoch;
            let mut secrets = Vec::with_capacity(parsed.len());
            let mut targets = Vec::with_capacity(parsed.len());
            let mut all_auto = true;
            let mut vault_names = Vec::new();
            let mut vault_ids = Vec::new();
            let mut titles = Vec::new();
            for r in parsed {
                let found = find(s, r, now)?;
                if found.file {
                    return Err(fail(
                        ErrorCode::Failed,
                        format!(
                            "{} is a file and cannot be sent through a broker route ({})",
                            named(&found),
                            reference_of(&found)
                        ),
                    ));
                }
                let vault_obj = s.vaults.values().find(|v| v.name() == found.vault);
                let vault_id_str = vault_obj.map(|v| v.id().to_string()).unwrap_or_default();
                if let Some(v) = vault_obj
                    && !vault_ids.contains(&v.id())
                {
                    vault_ids.push(v.id());
                }
                if !config.is_auto_approve_vault(&vault_id_str, &found.vault) {
                    all_auto = false;
                }
                if !vault_names.contains(&found.vault) {
                    vault_names.push(found.vault.clone());
                }
                if !titles.contains(&found.title) {
                    titles.push(found.title.clone());
                }
                targets.push(ResolvedTarget {
                    vault: found.vault.clone(),
                    item_id: found.item.clone(),
                    field: found.field.clone(),
                });
                secrets.push(found);
            }
            let raw_service = if titles.len() == 1 {
                titles[0].clone()
            } else {
                format!("{} ({} items)", titles[0], titles.len())
            };
            Ok(ResolvedBroker {
                secrets,
                targets,
                service: clean_text(&raw_service, 80, "credential"),
                vault: clean_text(&vault_names.join(", "), 80, ""),
                vault_hint: (vault_ids.len() == 1).then(|| vault_ids[0]),
                auto_approved: all_auto,
                session_epoch,
            })
        })
    }

    pub(super) fn settle_ask(self: &Arc<Self>, id: &str, outcome: Outcome) {
        let (decided, flight) = self.ask.decide(id, outcome);
        if decided {
            self.watchers.clear_ask(id.to_owned());
            if let Some(flight) = flight {
                let reason = match outcome {
                    Outcome::Cancelled => WithdrawReason::Cancelled,
                    _ => WithdrawReason::Settled,
                };
                self.retire_flight(flight, reason);
            }
        }
    }

    pub(super) fn resolve_verified(
        &self,
        parsed: &[Reference],
        expected: Option<&[ResolvedTarget]>,
    ) -> Result<ResolvedBroker> {
        let fresh = self.inspect_broker_refs(parsed)?;
        if expected != Some(fresh.targets.as_slice()) {
            return Err(fail(
                ErrorCode::Cancelled,
                "item changed while waiting for approval; ask again",
            ));
        }
        Ok(fresh)
    }
}
