use super::*;

pub(super) struct ResolvedBroker {
    pub(super) secrets: Vec<ResolvedSecret>,
    pub(super) pairs: Vec<(Reference, ResolvedTarget)>,
    pub(super) canonical_targets: Vec<ResolvedTarget>,
    pub(super) service: String,
    pub(super) fields: Vec<String>,
    pub(super) items: Vec<AskPromptItem>,
    pub(super) vault: String,
    pub(super) vault_hint: Option<VaultId>,
    pub(super) auto_approved: bool,
    pub(super) session_epoch: u64,
}

fn take_flight_meta(active: &mut ActiveAsk) -> Option<OutFlightMeta> {
    let flight = active.out_flight.take()?;
    flight.meta.cancel.cancel();
    let meta = flight.meta.clone();
    drop(flight);
    Some(meta)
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

    /// Public metadata only — never exposes `KemSecret` outside `ActiveAsk`.
    pub(super) fn active_flight_meta(&self) -> Option<OutFlightMeta> {
        let state = lock(&self.state);
        Some(state.active.as_ref()?.out_flight.as_ref()?.meta.clone())
    }

    pub(super) fn active_incoming_mailbox(
        &self,
    ) -> Option<(String, [u8; 32], VaultId, SignedRequest)> {
        let state = lock(&self.state);
        let active = state.active.as_ref()?;
        let rem = active.incoming_remote.as_ref()?;
        Some((
            active.id.clone(),
            rem.req_hash,
            rem.source_mailbox?,
            rem.signed.clone(),
        ))
    }

    pub(super) fn is_incoming_live(&self, id: &str, req_hash: &[u8; 32]) -> bool {
        lock(&self.state).active.as_ref().is_some_and(|a| {
            a.id == id
                && a.incoming_remote
                    .as_ref()
                    .is_some_and(|r| &r.req_hash == req_hash)
        })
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
            expected: remote.expected_targets.clone(),
            tx,
            rx,
            waiters: 1,
            candidates,
            chosen: Vec::new(),
            out_flight: None,
            incoming_remote: Some(remote),
        });
        drop(state);
        self.mailbox_wake.notify_waiters();
        true
    }

    pub(super) fn expire_remote(&self, id: &str, req_hash: &[u8; 32]) -> bool {
        let mut state = lock(&self.state);
        let should_clear = state.active.as_ref().is_some_and(|a| {
            a.id == id
                && a.incoming_remote
                    .as_ref()
                    .is_some_and(|r| &r.req_hash == req_hash)
        });
        if should_clear && let Some(active) = state.active.take() {
            state.seen_remote.insert(*req_hash);
            active.settle(Outcome::Cancelled, None);
            return true;
        }
        false
    }

    /// Marks an incoming remote prompt as deciding (`Allow*` / `Deny`) or locally
    /// dismisses it on `Cancel` (leaving other devices free to answer).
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
        if decision == AskDecision::Cancel {
            if let Some(active) = state.active.take() {
                if let Some(rem) = &active.incoming_remote {
                    state.seen_remote.insert(rem.req_hash);
                }
                active.settle(Outcome::Cancelled, None);
            }
            return Ok(None);
        }
        let is_allow = matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession);
        drop(state);
        if is_allow {
            self.choose(id, chosen)?;
        }
        let mut state = lock(&self.state);
        let active = state
            .active
            .as_mut()
            .filter(|a| a.id == id)
            .ok_or_else(|| fail(ErrorCode::Cancelled, "approval is no longer pending"))?;
        let chosen_copy = if is_allow {
            active.chosen.clone()
        } else {
            Vec::new()
        };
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

    pub(super) fn abort_remote_decide(&self, id: &str, req_hash: &[u8; 32]) -> bool {
        let mut state = lock(&self.state);
        if let Some(rem) = state
            .active
            .as_mut()
            .filter(|a| a.id == id)
            .and_then(|a| a.incoming_remote.as_mut())
            .filter(|r| &r.req_hash == req_hash)
        {
            rem.deciding = false;
            return true;
        }
        false
    }

    pub(super) fn finish_remote_decide(
        &self,
        id: &str,
        req_hash: &[u8; 32],
        decision: AskDecision,
    ) -> bool {
        let mut state = lock(&self.state);
        if state.active.as_ref().is_some_and(|a| {
            a.id == id
                && a.incoming_remote
                    .as_ref()
                    .is_some_and(|r| &r.req_hash == req_hash)
        }) && let Some(active) = state.active.take()
        {
            state.seen_remote.insert(*req_hash);
            active.settle(Outcome::Decided(decision), None);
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

    /// Evaluates `f` against the active `OutFlight` (borrowing `&v2::KemSecret`
    /// in place) and atomically settles + drops `OutFlight` on `Ok(Some(...))`.
    /// Callers MUST already hold `Daemon::session` (`session -> ask.state` order).
    pub(super) fn try_settle_flight<T>(
        &self,
        session_epoch: u64,
        req_hash: &[u8; 32],
        f: impl FnOnce(
            &OutFlightMeta,
            &v2::KemSecret,
            Option<&[(Reference, ResolvedTarget)]>,
        ) -> Result<(Outcome, Option<RemoteGranted>, T)>,
    ) -> Option<(String, OutFlightMeta, T)> {
        let mut state = lock(&self.state);
        let active = state.active.as_ref()?;
        let flight = active.out_flight.as_ref()?;
        if flight.origin_epoch != session_epoch || &flight.meta.req_hash != req_hash {
            return None;
        }
        let (outcome, granted, extra) =
            f(&flight.meta, &flight.kem_sk, active.expected.as_deref()).ok()?;
        let mut active = state.active.take()?;
        let id = active.id.clone();
        let meta = take_flight_meta(&mut active)?;
        active.settle(outcome, granted);
        Some((id, meta, extra))
    }

    pub(super) fn take_for_lock(&self) -> Option<(String, Option<OutFlightMeta>)> {
        self.mailbox_cursor.store(0, Ordering::Relaxed);
        lock(&self.bg_tasks).clear();
        let mut state = lock(&self.state);
        state.leases.clear();
        state.seen_remote.clear();
        let mut active = state.active.take()?;
        let id = active.id.clone();
        let meta = take_flight_meta(&mut active);
        active.settle(Outcome::Cancelled, None);
        Some((id, meta))
    }

    pub(super) fn take_for_shutdown(&self) -> Option<(String, Option<OutFlightMeta>)> {
        lock(&self.bg_tasks).clear();
        let mut state = lock(&self.state);
        let mut active = state.active.take()?;
        let id = active.id.clone();
        let meta = take_flight_meta(&mut active);
        active.settle(Outcome::Cancelled, None);
        Some((id, meta))
    }

    pub fn on_unlocked(&self) {
        self.unlocked.send_modify(|n| *n = n.wrapping_add(1));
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
        canonical_targets: &[ResolvedTarget],
        now: Instant,
    ) -> bool {
        self.leased_targets(key, epoch, now)
            .is_some_and(|leased| leased == canonical_targets)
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
                targets: sorted_unique_targets(targets),
            },
        );
    }

    pub(super) fn enter(
        &self,
        key: AskKey,
        locked_start: bool,
        expected: Option<Vec<(Reference, ResolvedTarget)>>,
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
            expected,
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
        expected: Option<Vec<(Reference, ResolvedTarget)>>,
    ) -> bool {
        let mut state = lock(&self.state);
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        if active.id != id || !active.locked_start {
            return false;
        }
        active.locked_start = false;
        active.expected = expected;
        true
    }

    pub(super) fn is_locked_start(&self, id: &str) -> bool {
        lock(&self.state)
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.locked_start)
    }

    pub(super) fn decide(&self, id: &str, outcome: Outcome) -> (bool, Option<OutFlightMeta>) {
        let mut state = lock(&self.state);
        if state
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.incoming_remote.is_none())
            && let Some(mut active) = state.active.take()
        {
            let meta = take_flight_meta(&mut active);
            active.settle(outcome, None);
            return (true, meta);
        }
        (false, None)
    }

    pub(super) fn leave(&self, id: &str) -> (bool, Option<OutFlightMeta>) {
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
            let meta = take_flight_meta(&mut done);
            done.settle(Outcome::Cancelled, None);
            return (true, meta);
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
        let (cleared, meta) = self.daemon.ask.leave(&self.id);
        if cleared {
            self.daemon.watchers.clear_ask(self.id.clone());
            if let Some(meta) = meta {
                self.daemon.retire_flight(meta, WithdrawReason::Cancelled);
            }
        }
    }
}

/// Scrubs pre-approval resolution errors so unapproved item titles, vault names,
/// candidate listings, and field lists NEVER leak to untrusted/tainted callers.
pub(super) fn scrub_pre_approval_error(error: anyhow::Error) -> anyhow::Error {
    match crate::client::code(&error) {
        Some(ErrorCode::Locked) => error,
        Some(ErrorCode::NotFound) => fail(
            ErrorCode::NotFound,
            "requested credential or field was not found",
        ),
        Some(ErrorCode::Forbidden) => fail(
            ErrorCode::Forbidden,
            "requested credential is not permitted",
        ),
        _ => fail(
            ErrorCode::Failed,
            "requested credential cannot be brokered; specify an exact non-file credential field",
        ),
    }
}

impl Daemon {
    pub(super) fn inspect_broker_refs_in(
        s: &super::super::session::Session,
        config: &Config,
        parsed: &[Reference],
    ) -> Result<ResolvedBroker> {
        let now = crate::config::wall_clock();
        let session_epoch = s.epoch;
        let mut secrets = Vec::with_capacity(parsed.len());
        let mut pairs = Vec::with_capacity(parsed.len());
        let mut all_auto = true;
        let mut vault_names = Vec::new();
        let mut vault_ids = Vec::new();
        let mut fields = Vec::new();
        let mut seen_targets = HashSet::new();
        let mut seen_items = HashSet::new();
        let mut distinct_item_titles: Vec<String> = Vec::new();
        let mut unique_rows: Vec<(ResolvedTarget, String, String)> = Vec::new();

        for r in parsed {
            let found = find(s, r, now).map_err(scrub_pre_approval_error)?;
            if found.file {
                return Err(fail(
                    ErrorCode::Failed,
                    "requested credential cannot be brokered; file fields are not supported",
                ));
            }
            let vid = s
                .resolve(Some(&found.vault))
                .map_err(scrub_pre_approval_error)?;
            let vault_id_str = vid.to_string();
            if !vault_ids.contains(&vid) {
                vault_ids.push(vid);
            }
            if !config.is_auto_approve_vault(&vault_id_str, &found.vault) {
                all_auto = false;
            }
            if !vault_names.contains(&found.vault) {
                vault_names.push(found.vault.clone());
            }
            if !fields.contains(&found.field) {
                fields.push(found.field.clone());
            }
            let clean80 = clean_text(&found.title, 80, "credential");
            if seen_items.insert((vid, found.item.clone())) {
                distinct_item_titles.push(clean80);
            }
            let target = ResolvedTarget {
                vault: vid,
                item_id: found.item.clone(),
                field: found.field.clone(),
            };
            if seen_targets.insert(target.clone()) && unique_rows.len() < MAX_SPECS {
                unique_rows.push((target.clone(), found.vault.clone(), found.title.clone()));
            }
            pairs.push((r.clone(), target));
            secrets.push(found);
        }

        let multi_vault = vault_ids.len() > 1;
        let items = format_prompt_items(&unique_rows, multi_vault);

        let raw_service = match distinct_item_titles.as_slice() {
            [] => "credential".to_string(),
            [one] => one.clone(),
            [first, ..] => format!(
                "{} ({} items)",
                clean_text(first, 60, "credential"),
                distinct_item_titles.len()
            ),
        };
        let canonical_targets = sorted_unique_targets(pairs.iter().map(|(_, t)| t.clone()));
        Ok(ResolvedBroker {
            secrets,
            pairs,
            canonical_targets,
            service: clean_text(&raw_service, 80, "credential"),
            fields,
            items,
            vault: clean_text(&vault_names.join(", "), 80, ""),
            vault_hint: (vault_ids.len() == 1).then(|| vault_ids[0]),
            auto_approved: all_auto,
            session_epoch,
        })
    }

    pub(super) fn inspect_broker_refs(&self, parsed: &[Reference]) -> Result<ResolvedBroker> {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| Self::inspect_broker_refs_in(s, &config, parsed))
    }

    pub(super) fn settle_ask(self: &Arc<Self>, id: &str, outcome: Outcome) {
        let (decided, meta) = self.ask.decide(id, outcome);
        if decided {
            self.watchers.clear_ask(id.to_owned());
            if let Some(meta) = meta {
                let reason = match outcome {
                    Outcome::Cancelled => WithdrawReason::Cancelled,
                    _ => WithdrawReason::Settled,
                };
                self.retire_flight(meta, reason);
            }
        }
    }

    /// Resolves `parsed` in the waiter's exact order (including repeated refs)
    /// and verifies every `(ref, target)` matches `expected` by reference identity.
    pub(super) fn resolve_verified(
        &self,
        parsed: &[Reference],
        expected: Option<&[(Reference, ResolvedTarget)]>,
    ) -> Result<ResolvedBroker> {
        let fresh = self.inspect_broker_refs(parsed)?;
        let Some(exp) = expected else {
            return Err(fail(
                ErrorCode::Cancelled,
                "item changed while waiting for approval; ask again",
            ));
        };
        for (r, target) in &fresh.pairs {
            let matched = exp
                .iter()
                .find(|(er, _)| er == r)
                .is_some_and(|(_, et)| et == target);
            if !matched {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "item changed while waiting for approval; ask again",
                ));
            }
        }
        Ok(fresh)
    }
}

/// Formats resolved exact-target rows into display items whose rendered labels
/// uniquely identify every distinct `(VaultId, item_id)` within the 80-char cap.
pub(super) fn format_prompt_items(
    rows: &[(ResolvedTarget, String, String)],
    multi_vault: bool,
) -> Vec<AskPromptItem> {
    let base_label = |vault_name: &str, raw_title: &str| -> String {
        if multi_vault {
            format!(
                "{} · {}",
                clean_text(raw_title, 54, "credential"),
                clean_text(vault_name, 22, "vault")
            )
        } else {
            clean_text(raw_title, 80, "credential")
        }
    };
    let disambiguated_label = |target: &ResolvedTarget,
                               vault_name: &str,
                               raw_title: &str,
                               id_len: usize,
                               vault_hex_len: usize|
     -> String {
        let item_short: String = target.item_id.chars().take(id_len).collect();
        let suffix = if vault_hex_len > 0 {
            let vid = target.vault.to_string();
            let vshort: String = vid.chars().take(vault_hex_len).collect();
            format!(" #{vshort}:{item_short}")
        } else {
            format!(" #{item_short}")
        };
        let suffix_chars = suffix.chars().count();
        if multi_vault && vault_hex_len == 0 {
            let vcap = 16usize.min(80usize.saturating_sub(suffix_chars + 11));
            let vtext = clean_text(vault_name, vcap.max(4), "vault");
            let vchars = vtext.chars().count();
            let tcap = 80usize.saturating_sub(suffix_chars + vchars + 3).max(4);
            format!(
                "{} · {vtext}{suffix}",
                clean_text(raw_title, tcap, "credential")
            )
        } else {
            let tcap = 80usize.saturating_sub(suffix_chars).max(4);
            format!("{}{suffix}", clean_text(raw_title, tcap, "credential"))
        }
    };

    let mut labels: Vec<String> = rows
        .iter()
        .map(|(_, vault_name, raw_title)| base_label(vault_name, raw_title))
        .collect();
    let max_id_len = rows
        .iter()
        .map(|(t, _, _)| t.item_id.chars().count())
        .max()
        .unwrap_or(0);
    let mut id_len = 6usize;
    let mut vault_hex_len = 0usize;

    loop {
        let mut by_label: HashMap<&str, HashSet<(VaultId, &str)>> = HashMap::new();
        for (idx, (target, _, _)) in rows.iter().enumerate() {
            by_label
                .entry(labels[idx].as_str())
                .or_default()
                .insert((target.vault, target.item_id.as_str()));
        }
        let colliding: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter(|(idx, _)| {
                by_label
                    .get(labels[*idx].as_str())
                    .is_some_and(|s| s.len() > 1)
            })
            .map(|(idx, _)| idx)
            .collect();
        if colliding.is_empty() {
            break;
        }
        for idx in colliding {
            let (target, vault_name, raw_title) = &rows[idx];
            labels[idx] = disambiguated_label(target, vault_name, raw_title, id_len, vault_hex_len);
        }
        if id_len < max_id_len {
            id_len = (id_len + 4).min(max_id_len);
        } else if vault_hex_len < 32 {
            vault_hex_len = (vault_hex_len + 8).min(32);
        } else {
            // Guaranteed-unique terminal fallback keyed by distinct (VaultId, item_id),
            // so multiple fields of one item always share one label while distinct items never collide.
            let mut final_by_label: HashMap<&str, HashSet<(VaultId, &str)>> = HashMap::new();
            for (idx, (target, _, _)) in rows.iter().enumerate() {
                final_by_label
                    .entry(labels[idx].as_str())
                    .or_default()
                    .insert((target.vault, target.item_id.as_str()));
            }
            let mut assigned: HashMap<(VaultId, &str), String> = HashMap::new();
            let mut used: HashSet<String> = HashSet::new();
            let mut dup_keys: HashSet<(VaultId, &str)> = HashSet::new();
            for (label, keys) in &final_by_label {
                if keys.len() > 1 {
                    dup_keys.extend(keys.iter().copied());
                } else if let Some(&only) = keys.iter().next() {
                    assigned.insert(only, (*label).to_string());
                    used.insert((*label).to_string());
                }
            }
            let mut next_ord = 1usize;
            for (target, _, raw_title) in rows {
                let key = (target.vault, target.item_id.as_str());
                if !dup_keys.contains(&key) || assigned.contains_key(&key) {
                    continue;
                }
                let vid = target.vault.to_string();
                let vtail = &vid[vid.len().saturating_sub(8)..];
                let ishort: String = target.item_id.chars().take(8).collect();
                let cand = loop {
                    let ord = next_ord;
                    next_ord += 1;
                    let suffix = format!(" #{vtail}:{ishort} ({ord})");
                    let tcap = 80usize.saturating_sub(suffix.chars().count()).max(4);
                    let c = format!("{}{suffix}", clean_text(raw_title, tcap, "credential"));
                    if used.insert(c.clone()) {
                        break c;
                    }
                };
                assigned.insert(key, cand);
            }
            labels = rows
                .iter()
                .map(|(target, _, _)| assigned[&(target.vault, target.item_id.as_str())].clone())
                .collect();
            break;
        }
    }

    rows.iter()
        .zip(labels)
        .map(|((target, _, _), title)| AskPromptItem {
            title,
            field: clean_text(&target.field, 64, "credential"),
        })
        .collect()
}
