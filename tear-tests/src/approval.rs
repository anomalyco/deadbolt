//! Model 2: `cross-device-approval`.
//!
//! A real approver `MobileSession`, a real origin `MobileSession` and a real
//! non-member attacker device share (or fail to share) one real v2 vault.
//! Requests are built with `deadbolt_core::approve`, signed by the origin's
//! own key, and handed to `MobileSession::ingest_p2p_approval_request` and
//! `decide_approval_local` exactly as the network inbox and UI do. The
//! planted bug skips the user-verification gate on Allow.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use deadbolt_core::approve::{
    new_request_id, ApprovalRequest, AskTargetSpec, DecisionPayload, SignedRequest, WithdrawReason,
    VERSION,
};
use deadbolt_core::v2::KemSecret;
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_mobile::{KdfParams, MobileError, MobileSession};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tear_host::{expect_eq, Choice, Ctx, Failure, Test, TestInfo};
use tempfile::TempDir;

use crate::util::{copy_dir, mobile, secret_field, unlock, T0};

const BUG: &str = "bypass-uv-gate";
const MAX_STEPS: u32 = 16;
/// Request lifetime, in logical seconds.
const TTL: u64 = 90;
const TARGET: &str = "target";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bug {
    None,
    BypassUvGate,
}

impl Bug {
    fn from_context(bug: Option<&str>) -> Self {
        if bug == Some(BUG) {
            Self::BypassUvGate
        } else {
            Self::None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqState {
    Pending,
    /// Still live, but a lock wiped the session's cache: it must be
    /// re-delivered before it can be decided again.
    Wiped,
    Decided,
    Denied,
    Withdrawn,
    Invalidated,
}

/// Every move the approval model may make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Action {
    IssueValidRequest,
    IssueSelfRequest,
    IssueSpoofedPeerRequest,
    RedeliverPendingRequest,
    Decide {
        allow: bool,
        allow_session: bool,
        uv_verified: bool,
    },
    RepeatDecision {
        allow: bool,
    },
    WithdrawRequest,
    AdvanceTime {
        secs: u64,
    },
    MutateSecretMidFlight,
    ReplaceTargetItem,
    LockAndReopen,
    RevokeOrigin,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    applied: bool,
    pending: u32,
    granted: bool,
    lease: bool,
}

#[derive(Clone)]
struct LiveRequest {
    req_id: String,
    request: ApprovalRequest,
    signed: SignedRequest,
    kem_seed: [u8; 32],
    expires: u64,
    /// The item id the snapshot was taken against.
    target_item: String,
    state: ReqState,
}

pub struct App {
    _dir: TempDir,
    approver: Arc<MobileSession>,
    approver_dir: PathBuf,
    origin: Arc<MobileSession>,
    origin_id: String,
    approver_id: String,
    origin_net: [u8; 32],
    approver_net: [u8; 32],
    attacker_net: [u8; 32],
    vault: String,
    vault_key: VaultId,
    /// The live target item's id and current password on the approver.
    target: String,
    secret: String,
    now: u64,
    bug: Bug,
    issued: u32,
    live: Option<LiveRequest>,
    revoked: bool,
    unverified_grants: u32,
}

struct Template {
    _root: TempDir,
    dirs: [PathBuf; 3],
    vault: String,
}

fn template() -> Result<&'static Template, Failure> {
    static TEMPLATE: OnceLock<Result<Template, String>> = OnceLock::new();
    match TEMPLATE.get_or_init(build_template) {
        Ok(template) => Ok(template),
        Err(error) => Err(Failure::assert("template", error.clone())),
    }
}

/// Approver (0), origin (1) and a real non-member attacker (2).
fn build_template() -> Result<Template, String> {
    let root = tempfile::tempdir().map_err(|error| error.to_string())?;
    let mut dirs = Vec::with_capacity(3);
    let mut sessions = Vec::with_capacity(3);
    for i in 0..3 {
        let dir = root.path().join(format!("device-{i}"));
        let session = MobileSession::setup_with_params(
            &dir,
            crate::util::PASS,
            &format!("Device {i}"),
            KdfParams::FAST_TEST,
        )
        .map_err(|error| error.to_string())?;
        dirs.push(dir);
        sessions.push(session);
    }
    let created = sessions[0]
        .create_vault("shared".to_owned())
        .map_err(|error| error.to_string())?;
    let key =
        VaultId::from_hex(&created.vault.id).ok_or_else(|| "the vault id is not hex".to_owned())?;
    sessions[1]
        .pair_local(&sessions[0], key)
        .map_err(|error| error.to_string())?;
    // Device 2 is a real device that never joined: the attacker's transport
    // key is real, just not a member of the approver's vault.
    for session in &sessions {
        session.lock();
    }
    drop(sessions);
    let dirs: [PathBuf; 3] = dirs
        .try_into()
        .map_err(|_| "expected three device directories".to_owned())?;
    Ok(Template {
        _root: root,
        dirs,
        vault: created.vault.id,
    })
}

impl App {
    fn open() -> Result<Self, Failure> {
        let template = template()?;
        let dir = TempDir::new().map_err(|error| Failure::assert("open", error.to_string()))?;
        let mut sessions = Vec::with_capacity(3);
        let mut dirs = Vec::with_capacity(3);
        for (i, source) in template.dirs.iter().enumerate() {
            let path = dir.path().join(format!("device-{i}"));
            copy_dir(source, &path)
                .map_err(|error| Failure::assert("open-copy", error.to_string()))?;
            sessions.push(unlock(&path)?);
            dirs.push(path);
        }
        let approver = sessions[0].clone();
        let origin = sessions[1].clone();
        let attacker = sessions[2].clone();
        let approver_id = mobile(approver.device_id())?;
        let origin_id = mobile(origin.device_id())?;
        let approver_net = mobile(approver.net_public())?;
        let origin_net = mobile(origin.net_public())?;
        let attacker_net = mobile(attacker.net_public())?;
        let vault = template.vault.clone();
        let secret = "pw-0".to_owned();
        let detail = mobile(approver.create_item(
            Some(vault.clone()),
            "login".to_owned(),
            Some(TARGET.to_owned()),
            vec![secret_field("password", &secret)],
            false,
            Vec::new(),
        ))?;
        Ok(Self {
            _dir: dir,
            approver,
            approver_dir: dirs[0].clone(),
            origin,
            origin_id,
            approver_id,
            origin_net,
            approver_net,
            attacker_net,
            vault,
            vault_key: VaultId::from_hex(&template.vault)
                .ok_or_else(|| Failure::assert("open", "the vault id is not hex"))?,
            target: detail.id,
            secret,
            now: T0,
            bug: Bug::None,
            issued: 0,
            live: None,
            revoked: false,
            unverified_grants: 0,
        })
    }

    fn tick(&mut self) {
        self.now = self.now.saturating_add(1);
    }

    fn reply(&self) -> Reply {
        Reply {
            applied: true,
            pending: u32::try_from(self.pending_count()).unwrap_or(u32::MAX),
            granted: false,
            lease: false,
        }
    }

    fn pending_count(&self) -> usize {
        match &self.live {
            Some(live) if self.is_pending(live) => 1,
            _ => 0,
        }
    }

    fn is_pending(&self, live: &LiveRequest) -> bool {
        live.state == ReqState::Pending && self.now < live.expires && !self.revoked
    }

    fn pending_now(&self) -> bool {
        self.live.as_ref().is_some_and(|live| self.is_pending(live))
    }

    fn set_state(&mut self, state: ReqState) {
        if let Some(live) = &mut self.live {
            live.state = state;
        }
    }

    fn origin_device(&self) -> Result<DeviceId, Failure> {
        DeviceId::from_hex(&self.origin_id)
            .ok_or_else(|| Failure::assert("origin", "the origin device id is not hex"))
    }

    fn approver_device(&self) -> Result<DeviceId, Failure> {
        DeviceId::from_hex(&self.approver_id)
            .ok_or_else(|| Failure::assert("approver", "the approver device id is not hex"))
    }

    /// Builds a fresh request with deterministic KEM material and a bounded
    /// lifetime on the model's logical clock.
    fn new_request(&mut self, origin: DeviceId) -> Result<(ApprovalRequest, [u8; 32]), Failure> {
        self.issued = self.issued.saturating_add(1);
        let mut seed = [0u8; 32];
        seed[0] = 0x40;
        seed[1] = u8::try_from(self.issued & 0xff).unwrap_or(0);
        seed[2] = 0x5a;
        let kem = KemSecret::from_bytes(&seed);
        let req_id = new_request_id(self.now.saturating_mul(1000))
            .map_err(|error| Failure::assert("new-request", error.to_string()))?;
        let request = ApprovalRequest {
            version: VERSION,
            req_id,
            vault_hint: Some(self.vault_key),
            specs: vec![AskTargetSpec::Exact {
                vault: None,
                item: TARGET.to_owned(),
                field: "password".to_owned(),
            }],
            destination: "https://example.com/api".to_owned(),
            carried: "Authorization: Bearer".to_owned(),
            command: "curl https://example.com/api".to_owned(),
            caller: "tear".to_owned(),
            purpose: "model-based approval".to_owned(),
            origin_device: origin,
            req_kem_pk: *kem.public_key().as_bytes(),
            issued_unix: self.now,
            expires_unix: self.now.saturating_add(TTL),
        };
        Ok((request, seed))
    }

    fn issue_valid(&mut self) -> Result<Reply, Failure> {
        let origin = self.origin_device()?;
        let (request, kem_seed) = self.new_request(origin)?;
        let signed = mobile(self.origin.sign_approval_request(&request))?;
        let req_id = deadbolt_core::hex(&request.req_id);
        let result =
            self.approver
                .ingest_p2p_approval_request(self.origin_net, signed.clone(), self.now);
        if self.revoked {
            match result {
                Err(MobileError::Forbidden { .. }) => {
                    let pending = mobile(self.approver.pending_approvals(self.now))?;
                    expect_eq!("revoked-origin-pending", pending.len(), 0usize);
                    return Ok(self.reply());
                }
                Ok(_) => {
                    return Err(Failure::assert(
                        "revoked-origin",
                        "a revoked origin's request was accepted",
                    ));
                }
                Err(other) => {
                    return Err(Failure::assert(
                        "revoked-origin",
                        format!("a revoked origin's request failed with {other:?}"),
                    ));
                }
            }
        }
        let presented = mobile(result)?;
        let Some(pending) = presented else {
            return Err(Failure::assert(
                "issue-valid",
                "a verified request was not presented",
            ));
        };
        expect_eq!("issue-valid-id", pending.req_id, req_id);
        expect_eq!("issue-valid-p2p", pending.via_p2p, true);
        expect_eq!(
            "issue-valid-origin",
            pending.origin_device_id,
            self.origin_id.clone()
        );
        self.live = Some(LiveRequest {
            req_id,
            request,
            signed,
            kem_seed,
            expires: pending.expires_unix,
            target_item: self.target.clone(),
            state: ReqState::Pending,
        });
        let mut reply = self.reply();
        reply.applied = true;
        Ok(reply)
    }

    fn issue_self(&mut self) -> Result<Reply, Failure> {
        let me = self.approver_device()?;
        let (request, _kem) = self.new_request(me)?;
        let signed = mobile(self.approver.sign_approval_request(&request))?;
        let result = self
            .approver
            .ingest_p2p_approval_request(self.approver_net, signed, self.now);
        match result {
            Err(MobileError::Forbidden { .. }) => {}
            Ok(_) => {
                return Err(Failure::assert(
                    "self-approval",
                    "a device accepted its own request",
                ));
            }
            Err(other) => {
                return Err(Failure::assert(
                    "self-approval",
                    format!("a self request failed with {other:?}"),
                ));
            }
        }
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("self-approval-pending", pending.len(), 0usize);
        Ok(self.reply())
    }

    fn issue_spoofed(&mut self) -> Result<Reply, Failure> {
        let origin = self.origin_device()?;
        let (request, _kem) = self.new_request(origin)?;
        let signed = mobile(self.origin.sign_approval_request(&request))?;
        // The origin's own signed request, delivered on the attacker's
        // transport key: the transport binding must refuse it.
        let result = self
            .approver
            .ingest_p2p_approval_request(self.attacker_net, signed, self.now);
        match result {
            Err(MobileError::Forbidden { .. }) => {}
            Ok(_) => {
                return Err(Failure::assert(
                    "spoofed-peer",
                    "a request delivered on the attacker's transport key was accepted",
                ));
            }
            Err(other) => {
                return Err(Failure::assert(
                    "spoofed-peer",
                    format!("a spoofed request failed with {other:?}"),
                ));
            }
        }
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("spoofed-pending", pending.len(), 0usize);
        Ok(self.reply())
    }

    fn redeliver(&mut self) -> Result<Reply, Failure> {
        let Some(live) = self.live.clone() else {
            return Ok(self.reply());
        };
        let result = self.approver.ingest_p2p_approval_request(
            self.origin_net,
            live.signed.clone(),
            self.now,
        );
        if self.now >= live.expires {
            match result {
                Err(MobileError::Expired { .. }) => {}
                other => {
                    return Err(Failure::assert(
                        "redeliver-expired",
                        format!("redelivery after expiry returned {other:?}"),
                    ));
                }
            }
        } else if self.revoked {
            // A revoked origin's request is either refused outright or
            // already invalidated; it must never present again.
            match result {
                Ok(None) | Err(MobileError::Forbidden { .. }) => {}
                other => {
                    return Err(Failure::assert(
                        "redeliver-revoked",
                        format!("redelivery from a revoked origin returned {other:?}"),
                    ));
                }
            }
            let pending = mobile(self.approver.pending_approvals(self.now))?;
            expect_eq!("redeliver-revoked-pending", pending.len(), 0usize);
        } else if self.is_pending(&live) {
            let pending = mobile(result)?;
            if pending.is_none() {
                return Err(Failure::assert(
                    "redeliver-pending",
                    "redelivering a live request dropped it",
                ));
            }
        } else if live.state == ReqState::Wiped {
            // A lock cleared the cache; the same signed request presents
            // again and is decidable once more.
            let pending = mobile(result)?;
            if pending.is_none() {
                return Err(Failure::assert(
                    "redeliver-wiped",
                    "a live request did not present again after unlock",
                ));
            }
            // Re-presenting after a wipe takes a fresh snapshot of the item
            // as it is now, so the model rebinds to the current target.
            if let Some(live) = &mut self.live {
                live.target_item = self.target.clone();
            }
            self.set_state(ReqState::Pending);
        } else {
            let pending = mobile(result)?;
            expect_eq!("redeliver-settled", pending.is_none(), true);
        }
        Ok(self.reply())
    }

    fn decide(
        &mut self,
        allow: bool,
        allow_session: bool,
        uv_verified: bool,
    ) -> Result<Reply, Failure> {
        let Some(live) = self.live.clone() else {
            return Ok(self.reply());
        };
        let pending = self.is_pending(&live);
        let effective_uv = uv_verified || self.bug == Bug::BypassUvGate;

        if allow && !uv_verified {
            let result = self.approver.decide_approval_local(
                live.req_id.clone(),
                true,
                allow_session,
                Vec::new(),
                effective_uv,
                self.now,
            );
            match result {
                Err(MobileError::VerificationRequired) => {
                    if !self.is_pending(&live) {
                        return Err(Failure::assert(
                            "uv-required",
                            "the unverified Allow consumed the request",
                        ));
                    }
                    self.unverified_grants = self.unverified_grants.saturating_add(0);
                }
                Ok(_) => {
                    self.unverified_grants = self.unverified_grants.saturating_add(1);
                    return Err(Failure::assert(
                        "uv-required",
                        "an unverified Allow minted a grant",
                    ));
                }
                Err(other) => {
                    return Err(Failure::assert(
                        "uv-required",
                        format!("an unverified Allow failed with {other:?}"),
                    ));
                }
            }
            return Ok(self.reply());
        }

        let result = self.approver.decide_approval_local(
            live.req_id.clone(),
            allow,
            allow_session,
            Vec::new(),
            effective_uv,
            self.now,
        );

        if !allow {
            if pending {
                let response = mobile(result)?;
                let payload = response
                    .open(
                        &live.request,
                        &KemSecret::from_bytes(&live.kem_seed),
                        self.now,
                    )
                    .map_err(|error| Failure::assert("deny-open", error.to_string()))?;
                expect_eq!(
                    "deny-payload",
                    matches!(payload, DecisionPayload::Deny),
                    true
                );
                self.set_state(ReqState::Denied);
            } else {
                if result.is_ok() {
                    return Err(Failure::assert(
                        "deny-settled",
                        "a Deny on a settled request succeeded",
                    ));
                }
                self.set_state(ReqState::Invalidated);
            }
            return Ok(self.reply());
        }

        let snapshot_ok = self.target == live.target_item;
        if pending && snapshot_ok {
            let response = mobile(result)?;
            expect_eq!(
                "response-hash",
                response.response.req_hash,
                live.request.request_hash()
            );
            let payload = response
                .open(
                    &live.request,
                    &KemSecret::from_bytes(&live.kem_seed),
                    self.now,
                )
                .map_err(|error| Failure::assert("allow-open", error.to_string()))?;
            match payload {
                DecisionPayload::Allow { lease, grants } => {
                    expect_eq!("grant-lease", lease, allow_session);
                    expect_eq!("grant-count", grants.len(), 1usize);
                    expect_eq!(
                        "grant-field",
                        grants[0].field.clone(),
                        "password".to_owned()
                    );
                    expect_eq!(
                        "grant-secret",
                        grants[0].secret.as_str(),
                        self.secret.as_str()
                    );
                    self.set_state(ReqState::Decided);
                    let mut reply = self.reply();
                    reply.granted = true;
                    reply.lease = lease;
                    return Ok(reply);
                }
                DecisionPayload::Deny => {
                    return Err(Failure::assert(
                        "allow-payload",
                        "an Allow decision sealed a Deny",
                    ));
                }
            }
        }

        match result {
            Err(_) => {
                self.set_state(ReqState::Invalidated);
            }
            Ok(_) => {
                return Err(Failure::assert(
                    "stale-snapshot",
                    "a stale or settled approval snapshot minted a grant",
                ));
            }
        }
        Ok(self.reply())
    }

    fn repeat_decision(&mut self, allow: bool) -> Result<Reply, Failure> {
        let Some(live) = self.live.clone() else {
            return Ok(self.reply());
        };
        let result = self.approver.decide_approval_local(
            live.req_id.clone(),
            allow,
            false,
            Vec::new(),
            true,
            self.now,
        );
        if result.is_ok() {
            return Err(Failure::assert(
                "double-consumption",
                "a settled request minted a second grant",
            ));
        }
        Ok(self.reply())
    }

    fn withdraw(&mut self) -> Result<Reply, Failure> {
        let Some(live) = self.live.clone() else {
            return Ok(self.reply());
        };
        if !self.is_pending(&live) {
            return Ok(self.reply());
        }
        let withdraw = mobile(
            self.origin
                .sign_approval_withdraw(&live.request, WithdrawReason::Cancelled),
        )?;
        let found = mobile(self.approver.ingest_p2p_approval_withdraw(
            self.origin_net,
            withdraw,
            self.now,
        ))?;
        expect_eq!("withdraw-found", found, true);
        self.set_state(ReqState::Withdrawn);
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("withdraw-pending", pending.len(), 0usize);
        // A withdrawn request can never be decided.
        if self
            .approver
            .decide_approval_local(live.req_id, true, false, Vec::new(), true, self.now)
            .is_ok()
        {
            return Err(Failure::assert(
                "withdraw-decide",
                "a withdrawn request was approved",
            ));
        }
        Ok(self.reply())
    }

    fn mutate_secret(&mut self) -> Result<Reply, Failure> {
        self.secret = format!("pw-{}", self.issued.saturating_add(10));
        mobile(self.approver.update_item(
            Some(self.vault.clone()),
            self.target.clone(),
            None,
            vec![secret_field("password", &self.secret)],
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
        ))?;
        Ok(self.reply())
    }

    fn replace_target(&mut self) -> Result<Reply, Failure> {
        let secret = format!("pw-{}", self.issued.saturating_add(20));
        mobile(
            self.approver
                .delete_item(Some(self.vault.clone()), self.target.clone()),
        )?;
        let detail = mobile(self.approver.create_item(
            Some(self.vault.clone()),
            "login".to_owned(),
            Some(TARGET.to_owned()),
            vec![secret_field("password", &secret)],
            false,
            Vec::new(),
        ))?;
        self.target = detail.id;
        self.secret = secret;
        Ok(self.reply())
    }

    fn lock_and_reopen(&mut self) -> Result<Reply, Failure> {
        let had_pending = self.pending_now();
        self.approver.lock();
        if !self.approver.is_locked() {
            return Err(Failure::assert(
                "locked",
                "lock() left the approver unlocked",
            ));
        }
        match self.approver.pending_approvals(self.now) {
            Err(MobileError::Locked) => {}
            other => {
                return Err(Failure::assert(
                    "locked-pending",
                    format!("a locked approver answered pending_approvals with {other:?}"),
                ));
            }
        }
        let reopened = unlock(&self.approver_dir)?;
        self.approver = reopened;
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("reopen-wipes-pending", pending.len(), 0usize);
        if let Some(live) = &self.live {
            let still_live = self.now < live.expires && !self.revoked;
            if still_live {
                // The session cache is gone, but the request is still valid:
                // it must be re-delivered to be presented again.
                self.set_state(ReqState::Wiped);
            } else if had_pending {
                self.set_state(ReqState::Invalidated);
            }
        }
        Ok(self.reply())
    }

    fn revoke_origin(&mut self) -> Result<Reply, Failure> {
        if self.revoked {
            return Ok(self.reply());
        }
        mobile(self.approver.remove_device(
            Some(self.vault.clone()),
            self.origin_id.clone(),
            false,
            None,
        ))?;
        self.revoked = true;
        if self
            .live
            .as_ref()
            .is_some_and(|live| live.state == ReqState::Pending)
        {
            self.set_state(ReqState::Invalidated);
        }
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("revoke-pending", pending.len(), 0usize);
        let members = mobile(self.approver.list_devices(Some(self.vault.clone())))?;
        if members.iter().any(|device| device.id == self.origin_id) {
            return Err(Failure::assert(
                "revoke-membership",
                "the revoked origin is still a member",
            ));
        }
        Ok(self.reply())
    }

    fn assert_pending(&self) -> Result<(), Failure> {
        let pending = mobile(self.approver.pending_approvals(self.now))?;
        expect_eq!("pending-count", pending.len(), self.pending_count());
        if let Some(live) = self.live.as_ref().filter(|live| self.is_pending(live)) {
            expect_eq!("pending-id", pending[0].req_id, live.req_id);
            expect_eq!(
                "pending-origin",
                pending[0].origin_device_id,
                self.origin_id.clone()
            );
            expect_eq!("pending-p2p", pending[0].via_p2p, true);
        }
        if self.revoked {
            expect_eq!("revoked-pending", pending.len(), 0usize);
        }
        Ok(())
    }
}

pub struct ApprovalProtocolTest;

impl Test for ApprovalProtocolTest {
    type App = App;
    type Action = Action;
    type Reply = Reply;
    type State = ();

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "cross-device-approval".to_owned(),
            description: Some(
                "a real approver session gates, seals and single-consumes requests from a real origin device"
                    .to_owned(),
            ),
            max_steps: Some(MAX_STEPS),
            bug: Some(BUG.to_owned()),
            services: None,
            rounds: None,
        }
    }

    fn open(&self, ctx: &mut Ctx<()>) -> Result<App, Failure> {
        let mut app = App::open()?;
        app.bug = Bug::from_context(ctx.bug.as_deref());
        Ok(app)
    }

    fn choices(&self, app: &App, _ctx: &Ctx<()>) -> Vec<Choice<Action>> {
        let mut out = Vec::new();
        if app.pending_now() {
            out.push(
                Choice::exact(Action::Decide {
                    allow: true,
                    allow_session: false,
                    uv_verified: true,
                })
                .weight(3),
            );
            out.push(
                Choice::exact(Action::Decide {
                    allow: true,
                    allow_session: true,
                    uv_verified: true,
                })
                .weight(2),
            );
            out.push(
                Choice::exact(Action::Decide {
                    allow: true,
                    allow_session: false,
                    uv_verified: false,
                })
                .weight(3),
            );
            out.push(
                Choice::exact(Action::Decide {
                    allow: false,
                    allow_session: false,
                    uv_verified: false,
                })
                .weight(2),
            );
            out.push(Choice::exact(Action::WithdrawRequest).weight(2));
            out.push(Choice::exact(Action::RedeliverPendingRequest).weight(1));
            out.push(Choice::exact(Action::MutateSecretMidFlight).weight(2));
            out.push(Choice::exact(Action::ReplaceTargetItem).weight(2));
            out.push(Choice::exact(Action::LockAndReopen).weight(1));
            if !app.revoked {
                out.push(Choice::exact(Action::RevokeOrigin).weight(1));
            }
        } else {
            if app.live.is_some() {
                out.push(Choice::exact(Action::RedeliverPendingRequest).weight(2));
                out.push(Choice::exact(Action::RepeatDecision { allow: false }).weight(1));
                out.push(Choice::exact(Action::RepeatDecision { allow: true }).weight(1));
            }
            out.push(Choice::exact(Action::IssueValidRequest).weight(4));
            out.push(Choice::exact(Action::IssueSelfRequest).weight(2));
            out.push(Choice::exact(Action::IssueSpoofedPeerRequest).weight(2));
            out.push(Choice::exact(Action::LockAndReopen).weight(1));
        }
        for secs in [15u64, 30, 60, 120] {
            out.push(Choice::exact(Action::AdvanceTime { secs }).weight(1));
        }
        out
    }

    fn act(&self, app: &mut App, action: Action, _ctx: &mut Ctx<()>) -> Result<Reply, Failure> {
        app.tick();
        match action {
            Action::IssueValidRequest => app.issue_valid(),
            Action::IssueSelfRequest => app.issue_self(),
            Action::IssueSpoofedPeerRequest => app.issue_spoofed(),
            Action::RedeliverPendingRequest => app.redeliver(),
            Action::Decide {
                allow,
                allow_session,
                uv_verified,
            } => app.decide(allow, allow_session, uv_verified),
            Action::RepeatDecision { allow } => app.repeat_decision(allow),
            Action::WithdrawRequest => app.withdraw(),
            Action::AdvanceTime { secs } => {
                app.now = app.now.saturating_add(secs);
                Ok(app.reply())
            }
            Action::MutateSecretMidFlight => app.mutate_secret(),
            Action::ReplaceTargetItem => app.replace_target(),
            Action::LockAndReopen => app.lock_and_reopen(),
            Action::RevokeOrigin => app.revoke_origin(),
        }
    }

    fn check(&self, app: &App, _ctx: &Ctx<()>) -> Result<(), Failure> {
        app.assert_pending()?;
        expect_eq!("no-unverified-grants", app.unverified_grants, 0u32);
        Ok(())
    }

    fn observe(&self, app: &App) -> Value {
        json!({
            "now": app.now,
            "pending": app.pending_count(),
            "revoked": app.revoked,
            "target": TARGET,
        })
    }
}
