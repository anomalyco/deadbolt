use super::*;

/// Most answered incoming request hashes remembered for replay refusal.
const MAX_SEEN_REMOTE: usize = 1024;

pub(super) struct ResolvedBroker {
    pub(super) secrets: Vec<ResolvedSecret>,
    pub(super) pairs: Vec<(Reference, ResolvedTarget)>,
    pub(super) canonical_targets: Vec<ResolvedTarget>,
    pub(super) service: String,
    pub(super) items: Vec<AskPromptItem>,
    pub(super) vault: String,
    pub(super) vault_hint: Option<VaultId>,
    pub(super) auto_approved: bool,
    pub(super) session_epoch: u64,
}

/// The ask being answered is gone: settled elsewhere, withdrawn, or expired.
pub(super) fn withdrawn() -> anyhow::Error {
    fail(ErrorCode::Withdrawn, "approval is no longer pending")
}

/// A selection must name one of the candidates shown (or nothing, when none were).
fn check_choice(candidates: &[AskCandidate], chosen: &[ChosenTarget]) -> Result<()> {
    let ok = match chosen {
        [] => candidates.is_empty(),
        [one] => candidates.iter().any(|c| &c.target == one),
        _ => false,
    };
    if !ok {
        bail!("select a displayed credential");
    }
    Ok(())
}

impl AskState {
    fn local_mut(&mut self, id: &str) -> Option<&mut LocalAsk> {
        match self.active.as_mut()? {
            Active::Local(a) if a.id == id => Some(a),
            _ => None,
        }
    }

    fn incoming_mut(&mut self, id: &str, hash: Option<&[u8; 32]>) -> Option<&mut IncomingAsk> {
        match self.active.as_mut()? {
            Active::Incoming(a) if a.id == id && hash.is_none_or(|h| *h == a.remote.req_hash) => {
                Some(a)
            }
            _ => None,
        }
    }

    fn take_local(&mut self, id: &str) -> Option<LocalAsk> {
        self.local_mut(id)?;
        match self.active.take() {
            Some(Active::Local(a)) => Some(a),
            _ => None,
        }
    }

    /// Closes the incoming ask, remembering its hash so a replay never reopens it.
    fn settle_incoming(&mut self, id: &str, hash: Option<&[u8; 32]>) -> bool {
        if self.incoming_mut(id, hash).is_none() {
            return false;
        }
        let Some(Active::Incoming(a)) = self.active.take() else {
            return false;
        };
        self.remember_seen(a.remote.req_hash, a.remote.signed.request.expires_unix);
        true
    }

    /// Drops hashes whose request can no longer verify. Unexpired hashes are
    /// never evicted; once `MAX_SEEN_REMOTE` live entries are held, new remote
    /// admissions fail closed until earlier entries expire.
    pub(super) fn remember_seen(&mut self, hash: [u8; 32], expires_unix: u64) {
        let now = super::super::session::now();
        self.seen_remote.retain(|_, exp| *exp > now);
        if expires_unix <= now {
            return;
        }
        if self.seen_remote.len() < MAX_SEEN_REMOTE || self.seen_remote.contains_key(&hash) {
            self.seen_remote.insert(hash, expires_unix);
        }
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(super) fn was_seen(&self, hash: &[u8; 32]) -> bool {
        let now = super::super::session::now();
        self.seen_remote.get(hash).is_some_and(|exp| *exp > now)
    }

    pub(super) fn can_admit_remote(&mut self, hash: &[u8; 32]) -> bool {
        let now = super::super::session::now();
        self.seen_remote.retain(|_, exp| *exp > now);
        !self.seen_remote.contains_key(hash) && self.seen_remote.len() < MAX_SEEN_REMOTE
    }
}

impl AskHub {
    pub(super) fn offer_candidates(&self, id: &str, candidates: Vec<AskCandidate>) {
        if let Some(a) = lock(&self.state).local_mut(id) {
            a.candidates = candidates;
        }
    }

    pub(super) fn choose(&self, id: &str, chosen: &[ChosenTarget]) -> Result<()> {
        let mut state = lock(&self.state);
        let a = state.local_mut(id).ok_or_else(withdrawn)?;
        check_choice(&a.candidates, chosen)?;
        a.chosen = chosen.to_vec();
        Ok(())
    }

    pub(super) fn attach_flight(&self, id: &str, flight: OutFlight) -> bool {
        let mut state = lock(&self.state);
        let Some(a) = state.local_mut(id) else {
            return false;
        };
        a.flight = Some(flight);
        drop(state);
        self.mailbox_wake.notify_waiters();
        true
    }

    /// Public metadata only — never exposes `KemSecret` outside `LocalAsk`.
    pub(super) fn active_flight_meta(&self) -> Option<OutFlightMeta> {
        match lock(&self.state).active.as_ref()? {
            Active::Local(a) => Some(a.flight.as_ref()?.meta.clone()),
            Active::Incoming(_) => None,
        }
    }

    pub(super) fn active_incoming_mailbox(
        &self,
    ) -> Option<(String, [u8; 32], VaultId, SignedRequest)> {
        match lock(&self.state).active.as_ref()? {
            Active::Incoming(a) => Some((
                a.id.clone(),
                a.remote.req_hash,
                a.remote.source_mailbox?,
                a.remote.signed.clone(),
            )),
            Active::Local(_) => None,
        }
    }

    pub(super) fn is_incoming(&self, id: &str, hash: Option<&[u8; 32]>) -> bool {
        lock(&self.state).incoming_mut(id, hash).is_some()
    }

    pub(super) fn has_active(&self) -> bool {
        lock(&self.state).active.is_some()
    }

    pub(super) fn enter_remote(
        &self,
        id: String,
        remote: IncomingRemote,
        candidates: Vec<AskCandidate>,
        expiry: AbortOnDrop,
    ) -> bool {
        let mut state = lock(&self.state);
        if state.active.is_some() || !state.can_admit_remote(&remote.req_hash) {
            return false;
        }
        state.active = Some(Active::Incoming(IncomingAsk {
            id,
            remote,
            candidates,
            deciding: false,
            _expiry: expiry,
        }));
        drop(state);
        self.mailbox_wake.notify_waiters();
        true
    }

    /// Closes the incoming ask `id` (expired, withdrawn, dismissed or answered).
    pub(super) fn settle_incoming(&self, id: &str, hash: Option<&[u8; 32]>) -> bool {
        lock(&self.state).settle_incoming(id, hash)
    }

    /// Marks an incoming remote prompt as deciding (`Allow*` / `Deny`), or
    /// dismisses it locally on `Cancel` (leaving other devices free to answer).
    pub(super) fn begin_remote_decide(
        &self,
        id: &str,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<Option<(IncomingRemote, Vec<ChosenTarget>)>> {
        let mut state = lock(&self.state);
        if decision == AskDecision::Cancel {
            state.settle_incoming(id, None);
            return Ok(None);
        }
        let a = state.incoming_mut(id, None).ok_or_else(withdrawn)?;
        if a.deciding {
            return Err(fail(
                ErrorCode::Busy,
                "Touch ID verification already in progress",
            ));
        }
        let chosen = if matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession) {
            check_choice(&a.candidates, chosen)?;
            chosen.to_vec()
        } else {
            Vec::new()
        };
        a.deciding = true;
        Ok(Some((a.remote.clone(), chosen)))
    }

    pub(super) fn abort_remote_decide(&self, id: &str, req_hash: &[u8; 32]) -> bool {
        let mut state = lock(&self.state);
        let Some(a) = state.incoming_mut(id, Some(req_hash)) else {
            return false;
        };
        a.deciding = false;
        true
    }

    pub(super) fn withdraw_remote(
        &self,
        withdraw: &deadbolt_core::approve::SignedWithdraw,
    ) -> Option<String> {
        let mut state = lock(&self.state);
        let Some(Active::Incoming(a)) = state.active.as_ref() else {
            return None;
        };
        withdraw.verify(&a.remote.signed.request).ok()?;
        let id = a.id.clone();
        state.settle_incoming(&id, None).then_some(id)
    }

    /// Evaluates `f` against the active `OutFlight` (borrowing `&v2::KemSecret`
    /// in place) and atomically settles + drops `OutFlight` on `Ok(...)`.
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
        let Some(Active::Local(a)) = state.active.as_ref() else {
            return None;
        };
        let flight = a.flight.as_ref()?;
        if flight.origin_epoch != session_epoch || &flight.meta.req_hash != req_hash {
            return None;
        }
        let (outcome, granted, extra) = match f(&flight.meta, &flight.kem_sk, a.expected.as_deref())
        {
            Ok(settled) => settled,
            Err(error) => {
                tracing::warn!(%error, "rejected a cross-device approval response");
                return None;
            }
        };
        let id = a.id.clone();
        let meta = state.take_local(&id)?.settle(outcome, granted)?;
        Some((id, meta, extra))
    }

    /// Ends whatever prompt is open, for lock (`locking`, which also forgets
    /// leases and replay hashes) or shutdown. Returns its id and any flight.
    pub(super) fn take_all(&self, locking: bool) -> Option<(String, Option<OutFlightMeta>)> {
        lock(&self.bg_tasks).clear();
        let mut state = lock(&self.state);
        if locking {
            state.leases.clear();
            state.seen_remote.clear();
        }
        match state.active.take()? {
            Active::Local(a) => Some((a.id.clone(), a.settle(Outcome::Cancelled, None))),
            Active::Incoming(a) => Some((a.id, None)),
        }
    }

    /// True once every `MAILBOX_GC_EVERY`: whether this poll may delete expired objects.
    pub(super) fn take_gc_turn(&self, every: Duration) -> bool {
        let now = Instant::now();
        let mut after = lock(&self.gc_after);
        if now < *after {
            return false;
        }
        *after = now + every;
        true
    }

    pub fn on_unlocked(&self) {
        self.unlocked.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub(in crate::daemon) fn subscribe_unlocked(&self) -> watch::Receiver<u64> {
        self.unlocked.subscribe()
    }

    pub(super) fn ensure_not_cooling(&self, scope: &str) -> Result<()> {
        let now = Instant::now();
        let mut state = lock(&self.state);
        state.denied_until.retain(|_, until| *until > now);
        if state.denied_until.contains_key(scope) {
            return Err(fail(
                ErrorCode::Denied,
                "denied recently; wait a minute before asking again",
            ));
        }
        Ok(())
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
        match state.active.as_mut() {
            Some(Active::Local(a)) if a.key == key => {
                a.waiters += 1;
                return Ok((a.id.clone(), a.tx.subscribe(), false));
            }
            Some(_) => {
                return Err(fail(
                    ErrorCode::Busy,
                    "another approval prompt is already open; wait up to a minute and retry",
                ));
            }
            None => {}
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("generating ask id: {e}"))?;
        let id = deadbolt_engine::hex(&bytes);
        let (tx, rx) = watch::channel(None);
        state.active = Some(Active::Local(LocalAsk {
            id: id.clone(),
            key,
            locked_start,
            expected,
            tx,
            waiters: 1,
            candidates: Vec::new(),
            chosen: Vec::new(),
            flight: None,
        }));
        Ok((id, rx, true))
    }

    pub(super) fn take_unlock_refresh(
        &self,
        id: &str,
        expected: Option<Vec<(Reference, ResolvedTarget)>>,
    ) -> bool {
        let mut state = lock(&self.state);
        let Some(a) = state.local_mut(id).filter(|a| a.locked_start) else {
            return false;
        };
        a.locked_start = false;
        a.expected = expected;
        true
    }

    pub(super) fn is_locked_start(&self, id: &str) -> bool {
        lock(&self.state)
            .local_mut(id)
            .is_some_and(|a| a.locked_start)
    }

    pub(super) fn decide(&self, id: &str, outcome: Outcome) -> (bool, Option<OutFlightMeta>) {
        match lock(&self.state).take_local(id) {
            Some(a) => (true, a.settle(outcome, None)),
            None => (false, None),
        }
    }

    pub(super) fn leave(&self, id: &str) -> (bool, Option<OutFlightMeta>) {
        let mut state = lock(&self.state);
        let Some(a) = state.local_mut(id) else {
            return (false, None);
        };
        a.waiters = a.waiters.saturating_sub(1);
        if a.waiters > 0 {
            return (false, None);
        }
        match state.take_local(id) {
            Some(a) => (true, a.settle(Outcome::Cancelled, None)),
            None => (false, None),
        }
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
        Some(ErrorCode::Forbidden) => {
            let text = error.to_string();
            let msg = if text.contains("SSH private") {
                "SSH private material cannot be brokered over HTTP"
            } else if text.contains("one-time password") {
                "one-time password codes cannot be brokered over HTTP"
            } else {
                "requested credential is not permitted"
            };
            fail(ErrorCode::Forbidden, msg)
        }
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
        let mut secrets = Vec::with_capacity(parsed.len());
        let mut pairs = Vec::with_capacity(parsed.len());
        let mut all_auto = true;
        let mut vault_names = Vec::new();
        let mut vault_ids = Vec::new();
        let mut seen_items = HashSet::new();
        let mut titles = Vec::new();
        let mut rows: Vec<(ResolvedTarget, String, String)> = Vec::new();
        for r in parsed {
            let resolved = lookup(s, r, now).map_err(scrub_pre_approval_error)?;
            resolved
                .ensure_brokerable()
                .map_err(scrub_pre_approval_error)?;
            let found = resolved.secret;
            let vid = s
                .resolve(Some(&found.vault))
                .map_err(scrub_pre_approval_error)?;
            if !vault_ids.contains(&vid) {
                vault_ids.push(vid);
            }
            all_auto &= config.is_auto_approve_vault(&vid.to_string(), &found.vault);
            if !vault_names.contains(&found.vault) {
                vault_names.push(found.vault.clone());
            }
            if seen_items.insert((vid, found.item.clone())) {
                titles.push(found.title.clone());
            }
            let target = ResolvedTarget {
                vault: vid,
                item_id: found.item.clone(),
                field: found.field.clone(),
            };
            if rows.len() < MAX_SPECS && !rows.iter().any(|(t, _, _)| t == &target) {
                rows.push((target.clone(), found.vault.clone(), found.title.clone()));
            }
            pairs.push((r.clone(), target));
            secrets.push(found);
        }
        let canonical_targets = sorted_unique_targets(pairs.iter().map(|(_, t)| t.clone()));
        Ok(ResolvedBroker {
            secrets,
            pairs,
            canonical_targets,
            service: service_label(&titles),
            items: format_prompt_items(&rows, vault_ids.len() > 1),
            vault: clean_text(&vault_names.join(", "), 80, ""),
            vault_hint: (vault_ids.len() == 1).then(|| vault_ids[0]),
            auto_approved: all_auto,
            session_epoch: s.epoch,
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
                    Outcome::Cancelled | Outcome::Decided(AskDecision::Cancel) => {
                        WithdrawReason::Cancelled
                    }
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

/// Formats resolved exact-target rows into display labels that are unique per
/// distinct `(VaultId, item_id)` (so two fields of one item share a label)
/// and at most 80 chars. Colliding items gain a short item-id tag, then an
/// ordinal no other label uses.
pub(super) fn format_prompt_items(
    rows: &[(ResolvedTarget, String, String)],
    multi_vault: bool,
) -> Vec<AskPromptItem> {
    let label = |(_, vault_name, title): &(ResolvedTarget, String, String), tag: &str| {
        let room = 80 - tag.chars().count();
        if !multi_vault {
            return format!("{}{tag}", clean_text(title, room, "credential"));
        }
        let vault = clean_text(vault_name, 22.min(room / 3), "vault");
        let title = clean_text(title, room - vault.chars().count() - 3, "credential");
        format!("{title} · {vault}{tag}")
    };
    let key = |row: &(ResolvedTarget, String, String)| (row.0.vault, row.0.item_id.clone());
    let mut labels: HashMap<(VaultId, String), String> = HashMap::new();
    for row in rows {
        labels.entry(key(row)).or_insert_with(|| label(row, ""));
    }
    let (mut round, mut ordinal) = (0, 0);
    loop {
        let mut owners: HashMap<&str, usize> = HashMap::new();
        for l in labels.values() {
            *owners.entry(l.as_str()).or_default() += 1;
        }
        let colliding: HashSet<(VaultId, String)> = labels
            .iter()
            .filter(|(_, l)| owners[l.as_str()] > 1)
            .map(|(k, _)| k.clone())
            .collect();
        if colliding.is_empty() {
            break;
        }
        let mut retagged = HashSet::new();
        for row in rows.iter().filter(|r| colliding.contains(&key(r))) {
            if retagged.insert(key(row)) {
                ordinal += 1;
                let tag = match round {
                    0 => format!(" #{}", row.0.item_id.chars().take(6).collect::<String>()),
                    _ => format!(" #{ordinal}"),
                };
                labels.insert(key(row), label(row, &tag));
            }
        }
        round += 1;
    }
    rows.iter()
        .map(|row| AskPromptItem {
            title: labels[&key(row)].clone(),
            field: clean_text(&row.0.field, 64, "credential"),
        })
        .collect()
}
