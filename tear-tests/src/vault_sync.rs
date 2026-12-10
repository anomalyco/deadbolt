//! Model 1: `vault-sync-convergence`.
//!
//! Three real `MobileSession`s hold one real v2 vault, joined over the real
//! pairing frames. Items are created, updated, deleted, restored and locked
//! through the mobile core; sync moves the engine's signed frames through the
//! same `deadbolt_net::application` exchange the network handler runs. The
//! planted bug drops a device's newest delete-bearing data frame from every
//! transfer, so convergence cannot hold.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use deadbolt_core::v2::{Frame, FrameKind};
use deadbolt_core::VaultId;
use deadbolt_mobile::{KdfParams, MobileError, MobileSession};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tear_host::{expect_eq, g, Choice, Ctx, Failure, GenDesc, Test, TestInfo};
use tempfile::TempDir;

use crate::util::{copy_dir, mobile, secret_field, unlock};

const BUG: &str = "skip-delete-sync";
const MAX_STEPS: u32 = 14;
const LABELS: [&str; 8] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bug {
    None,
    SkipDeleteSync,
}

impl Bug {
    fn from_context(bug: Option<&str>) -> Self {
        if bug == Some(BUG) {
            Self::SkipDeleteSync
        } else {
            Self::None
        }
    }
}

/// Every move the convergence model may make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Action {
    CreateItem {
        dev: u8,
        item: String,
        secret: String,
    },
    UpdateItem {
        dev: u8,
        item: String,
        secret: String,
    },
    DeleteItem {
        dev: u8,
        item: String,
    },
    RestoreItem {
        dev: u8,
        item: String,
    },
    SyncPair {
        a: u8,
        b: u8,
    },
    FullSync,
    LockAndUnlock {
        dev: u8,
    },
    RemoveDevice {
        remover: u8,
        target: u8,
    },
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    applied: bool,
    live: u32,
    frames: u32,
}

struct Device {
    session: Arc<MobileSession>,
    dir: PathBuf,
    active: bool,
}

pub struct App {
    _dir: TempDir,
    vault: String,
    devs: Vec<Device>,
    ids: Vec<String>,
    now: u64,
    bug: Bug,
    converged: bool,
    used_labels: BTreeSet<String>,
    label_author: BTreeMap<String, usize>,
    label_created: BTreeMap<String, usize>,
    removed_step: BTreeMap<usize, usize>,
    /// A device deleted something: with the planted bug its newest data
    /// frame is dropped from every transfer from now on.
    deleted_since_sync: [bool; 3],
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

/// Builds the shared vault once per host process with real setup, a real
/// vault creation and real pairing frames, then freezes the three device
/// directories. Every trial unlocks its own copy, so a trial still starts
/// from a real three-member vault without paying for pairing 200 times.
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
    sessions[2]
        .pair_local(&sessions[0], key)
        .map_err(|error| error.to_string())?;
    // One real converging exchange per pair, so every device holds every
    // other device's card before the directories are frozen.
    for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
        settle(&sessions[a], &sessions[b])?;
    }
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

/// Both directions of one real sync exchange, for template construction.
fn settle(a: &MobileSession, b: &MobileSession) -> Result<(), String> {
    let error = |error: &dyn std::fmt::Display| error.to_string();
    let a_id = a.device_id().map_err(|e| error(&e))?;
    let b_id = b.device_id().map_err(|e| error(&e))?;
    let heads = b.sync_hello_for(&a_id).map_err(|e| error(&e))?;
    let frames = a.sync_missing_for(&b_id, heads).map_err(|e| error(&e))?;
    b.sync_receive_from(&a_id, frames).map_err(|e| error(&e))?;
    let heads = a.sync_hello_for(&b_id).map_err(|e| error(&e))?;
    let frames = b.sync_missing_for(&a_id, heads).map_err(|e| error(&e))?;
    a.sync_receive_from(&b_id, frames).map_err(|e| error(&e))?;
    Ok(())
}

impl App {
    fn open() -> Result<Self, Failure> {
        let template = template()?;
        let dir = TempDir::new().map_err(|error| Failure::assert("open", error.to_string()))?;
        let mut devs = Vec::with_capacity(3);
        let mut ids = Vec::with_capacity(3);
        for (i, source) in template.dirs.iter().enumerate() {
            let path = dir.path().join(format!("device-{i}"));
            copy_dir(source, &path)
                .map_err(|error| Failure::assert("open-copy", error.to_string()))?;
            let session = unlock(&path)?;
            ids.push(mobile(session.device_id())?);
            devs.push(Device {
                session,
                dir: path,
                active: true,
            });
        }
        Ok(Self {
            _dir: dir,
            vault: template.vault.clone(),
            devs,
            ids,
            now: crate::util::T0,
            bug: Bug::None,
            converged: false,
            used_labels: BTreeSet::new(),
            label_author: BTreeMap::new(),
            label_created: BTreeMap::new(),
            removed_step: BTreeMap::new(),
            deleted_since_sync: [false; 3],
        })
    }

    fn tick(&mut self) {
        self.now = self.now.saturating_add(1);
    }

    // --- reads -----------------------------------------------------------

    fn item_id(&self, dev: usize, label: &str, deleted: bool) -> Result<Option<String>, Failure> {
        let items = mobile(self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            deleted,
        ))?;
        Ok(items
            .into_iter()
            .find(|item| item.label == label)
            .map(|item| item.id))
    }

    fn live_labels(&self, dev: usize) -> Result<Vec<String>, Failure> {
        let items = mobile(self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        ))?;
        Ok(items.into_iter().map(|item| item.label).collect())
    }

    fn deleted_labels(&self, dev: usize) -> Result<BTreeSet<String>, Failure> {
        let items = mobile(self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            true,
        ))?;
        Ok(items.into_iter().map(|item| item.label).collect())
    }

    /// Live labels mapped to the password each device holds.
    fn snapshot(&self, dev: usize) -> Result<BTreeMap<String, String>, Failure> {
        let items = mobile(self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        ))?;
        let mut out = BTreeMap::new();
        for item in items {
            let detail = mobile(self.devs[dev].session.get_item(
                Some(self.vault.clone()),
                item.id,
                false,
            ))?;
            let secret = detail
                .fields
                .iter()
                .find(|field| field.name == "password")
                .map(|field| field.value.clone())
                .unwrap_or_default();
            out.insert(item.label, secret);
        }
        Ok(out)
    }

    /// The exact item ids a device holds, live or deleted.
    fn item_ids(&self, dev: usize, deleted: bool) -> Result<BTreeSet<String>, Failure> {
        let items = mobile(self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            deleted,
        ))?;
        Ok(items.into_iter().map(|item| item.id).collect())
    }

    fn member_ids(&self, dev: usize) -> Result<BTreeSet<String>, Failure> {
        let devices = mobile(
            self.devs[dev]
                .session
                .list_devices(Some(self.vault.clone())),
        )?;
        Ok(devices.into_iter().map(|device| device.id).collect())
    }

    fn reply(&self, dev: usize) -> Result<Reply, Failure> {
        Ok(Reply {
            applied: true,
            live: u32::try_from(self.live_labels(dev)?.len()).unwrap_or(u32::MAX),
            frames: 0,
        })
    }

    fn skipped(&self, dev: usize) -> Result<Reply, Failure> {
        let mut reply = self.reply(dev)?;
        reply.applied = false;
        Ok(reply)
    }

    fn active(&self) -> Vec<usize> {
        (0..self.devs.len())
            .filter(|&dev| self.devs[dev].active)
            .collect()
    }

    // --- invariants ------------------------------------------------------

    fn assert_convergence(&self) -> Result<(), Failure> {
        let active = self.active();
        let first = *active
            .first()
            .ok_or_else(|| Failure::assert("convergence", "no active device is left"))?;
        let reference = self.snapshot(first)?;
        let reference_ids = self.item_ids(first, false)?;
        let reference_gone = self.item_ids(first, true)?;
        for &dev in &active[1..] {
            expect_eq!(
                "live-items-converge",
                self.snapshot(dev)?,
                reference.clone()
            );
            expect_eq!(
                "deleted-items-converge",
                self.deleted_labels(dev)?,
                self.deleted_labels(first)?
            );
            expect_eq!(
                "live-item-ids-converge",
                self.item_ids(dev, false)?,
                reference_ids.clone()
            );
            expect_eq!(
                "deleted-item-ids-converge",
                self.item_ids(dev, true)?,
                reference_gone.clone()
            );
        }
        Ok(())
    }

    /// A removed device must neither receive secrets written after its
    /// removal nor land its own post-removal writes on an active member.
    fn assert_removed_isolation(&self) -> Result<(), Failure> {
        for (&removed, &step) in &self.removed_step {
            let removed_live = self.snapshot(removed)?;
            for label in removed_live.keys() {
                let author = self.label_author.get(label).copied();
                let created = self.label_created.get(label).copied().unwrap_or(0);
                if author != Some(removed) && created > step {
                    return Err(Failure::assert(
                        "removed-device-isolated",
                        format!(
                            "removed device {removed} received {label:?} written after its removal"
                        ),
                    ));
                }
            }
            for &dev in &self.active() {
                for label in self.snapshot(dev)?.keys() {
                    if self.label_author.get(label) == Some(&removed)
                        && self.label_created.get(label).copied().unwrap_or(0) > step
                    {
                        return Err(Failure::assert(
                            "removed-device-writes-rejected",
                            format!(
                                "device {dev} accepted {label:?} from removed device {removed}"
                            ),
                        ));
                    }
                }
                if self.member_ids(dev)?.contains(&self.ids[removed]) {
                    return Err(Failure::assert(
                        "removed-device-absent",
                        format!("device {dev} still lists removed device {removed}"),
                    ));
                }
            }
        }
        Ok(())
    }

    // --- sync ------------------------------------------------------------

    /// Moves every frame `from` owes `to` through the real application
    /// exchange. With the planted bug, a device that has deleted something
    /// has its newest data frame (the tombstone, or a later write) dropped.
    fn sync_dir(&mut self, from: usize, to: usize) -> Result<u32, Failure> {
        let from_id = self.ids[from].clone();
        let to_id = self.ids[to].clone();
        let heads = mobile(self.devs[to].session.sync_hello_for(&from_id))?;
        let mut frames = mobile(self.devs[from].session.sync_missing_for(&to_id, heads))?;
        if self.bug == Bug::SkipDeleteSync && self.deleted_since_sync[from] {
            if let Some(position) = frames
                .iter()
                .rposition(|frame| data_frame_by(frame, &from_id))
            {
                frames.remove(position);
            }
        }
        let sent = u32::try_from(frames.len()).unwrap_or(u32::MAX);
        mobile(self.devs[to].session.sync_receive_from(&from_id, frames))?;
        Ok(sent)
    }

    fn sync_all(&mut self) -> Result<u32, Failure> {
        let mut sent = 0u32;
        for from in 0..self.devs.len() {
            for to in 0..self.devs.len() {
                if from != to {
                    sent = sent.saturating_add(self.sync_dir(from, to)?);
                }
            }
        }
        Ok(sent)
    }

    fn full_sync(&mut self) -> Result<u32, Failure> {
        let sent = self.sync_all()?;
        self.converged = true;
        self.assert_convergence()?;
        self.assert_removed_isolation()?;
        Ok(sent)
    }

    // --- actions ---------------------------------------------------------

    fn create(
        &mut self,
        dev: usize,
        item: String,
        secret: String,
        step: usize,
    ) -> Result<Reply, Failure> {
        if self.used_labels.contains(&item) {
            return self.skipped(dev);
        }
        let created = self.devs[dev].session.create_item(
            Some(self.vault.clone()),
            "login".to_owned(),
            Some(item.clone()),
            vec![secret_field("password", &secret)],
            false,
            Vec::new(),
        );
        let detail = match created {
            Ok(detail) => detail,
            // A removed device may already be refused locally; either way the
            // write must never reach an active member, which the removal
            // isolation check proves.
            Err(_) if !self.devs[dev].active => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        };
        expect_eq!("created-label", detail.label, item);
        self.used_labels.insert(item.clone());
        self.label_author.insert(item.clone(), dev);
        self.label_created.insert(item.clone(), step);
        self.converged = false;
        self.reply(dev)
    }

    fn update(&mut self, dev: usize, item: &str, secret: &str) -> Result<Reply, Failure> {
        let Some(id) = self.item_id(dev, item, false)? else {
            return self.skipped(dev);
        };
        let updated = self.devs[dev].session.update_item(
            Some(self.vault.clone()),
            id,
            None,
            vec![secret_field("password", secret)],
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
        );
        let detail = match updated {
            Ok(detail) => detail,
            Err(_) if !self.devs[dev].active => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        };
        let stored = detail
            .fields
            .iter()
            .find(|field| field.name == "password")
            .map(|field| field.value.clone());
        expect_eq!("updated-secret", stored, Some(secret.to_owned()));
        self.converged = false;
        self.reply(dev)
    }

    fn delete(&mut self, dev: usize, item: &str) -> Result<Reply, Failure> {
        let Some(id) = self.item_id(dev, item, false)? else {
            return self.skipped(dev);
        };
        match self.devs[dev]
            .session
            .delete_item(Some(self.vault.clone()), id)
        {
            Ok(_) => {}
            Err(_) if !self.devs[dev].active => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        }
        self.deleted_since_sync[dev] = true;
        self.converged = false;
        self.reply(dev)
    }

    fn restore(&mut self, dev: usize, item: &str) -> Result<Reply, Failure> {
        let Some(id) = self.item_id(dev, item, true)? else {
            return self.skipped(dev);
        };
        match self.devs[dev]
            .session
            .restore_item(Some(self.vault.clone()), id)
        {
            Ok(_) => {}
            Err(_) if !self.devs[dev].active => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        }
        self.converged = false;
        self.reply(dev)
    }

    /// Locks one real session, proves every read now reports `Locked`, then
    /// unlocks the same directory from disk and proves nothing was lost.
    fn lock_and_unlock(&mut self, dev: usize) -> Result<Reply, Failure> {
        let before_live = self.snapshot(dev)?;
        let before_deleted = self.deleted_labels(dev)?;
        self.devs[dev].session.lock();
        if !self.devs[dev].session.is_locked() {
            return Err(Failure::assert(
                "locked",
                "lock() left the session unlocked",
            ));
        }
        match self.devs[dev].session.list_items(
            Some(self.vault.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        ) {
            Err(MobileError::Locked) => {}
            other => {
                return Err(Failure::assert(
                    "locked-reads",
                    format!("a locked session answered list_items with {other:?}"),
                ));
            }
        }
        match self.devs[dev].session.get_item(
            Some(self.vault.clone()),
            self.ids[dev].clone(),
            false,
        ) {
            Err(MobileError::Locked) => {}
            other => {
                return Err(Failure::assert(
                    "locked-reads",
                    format!("a locked session answered get_item with {other:?}"),
                ));
            }
        }
        let reopened = unlock(&self.devs[dev].dir)?;
        self.devs[dev].session = reopened;
        expect_eq!("unlock-preserves-live", self.snapshot(dev)?, before_live);
        expect_eq!(
            "unlock-preserves-deleted",
            self.deleted_labels(dev)?,
            before_deleted
        );
        self.reply(dev)
    }

    fn remove_device(
        &mut self,
        remover: usize,
        target: usize,
        step: usize,
    ) -> Result<Reply, Failure> {
        if !self.devs[remover].active || !self.devs[target].active || remover == target {
            return self.skipped(remover);
        }
        mobile(self.devs[remover].session.remove_device(
            Some(self.vault.clone()),
            self.ids[target].clone(),
            false,
            None,
        ))?;
        self.devs[target].active = false;
        self.removed_step.insert(target, step);
        self.converged = false;
        self.full_sync()?;
        self.reply(remover)
    }
}

/// True when the frame is a data-log write authored by `author`.
fn data_frame_by(bytes: &[u8], author: &str) -> bool {
    let Ok(frame) = Frame::decode(bytes) else {
        return false;
    };
    let header = frame.header();
    header.kind == FrameKind::Data && header.author.to_string() == author
}

fn create_generator() -> GenDesc {
    g::object([
        ("kind", g::constant("createItem")),
        ("dev", g::int(0, 2)),
        ("item", g::element(LABELS)),
        ("secret", g::alphanumeric().min_len(1).max_len(8)),
    ])
}

pub struct VaultSyncTest;

impl Test for VaultSyncTest {
    type App = App;
    type Action = Action;
    type Reply = Reply;
    type State = ();

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "vault-sync-convergence".to_owned(),
            description: Some(
                "three real mobile sessions converge item writes and tombstones, survive locks, and isolate a removed device"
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

    fn choices(&self, app: &App, ctx: &Ctx<()>) -> Vec<Choice<Action>> {
        let mut out = vec![Choice::generated("create-item", create_generator()).weight(3)];

        for (dev, device) in app.devs.iter().enumerate() {
            let dev_u8 = u8::try_from(dev).unwrap_or(0);
            if let Ok(live) = app.live_labels(dev) {
                for label in live {
                    out.push(
                        Choice::exact(Action::UpdateItem {
                            dev: dev_u8,
                            item: label.clone(),
                            secret: format!("{label}~{}", ctx.step),
                        })
                        .weight(2),
                    );
                    out.push(
                        Choice::exact(Action::DeleteItem {
                            dev: dev_u8,
                            item: label,
                        })
                        .weight(2),
                    );
                }
            }
            if app.deleted_since_sync[dev] {
                if let Ok(deleted) = app.deleted_labels(dev) {
                    for label in deleted {
                        out.push(
                            Choice::exact(Action::RestoreItem {
                                dev: dev_u8,
                                item: label,
                            })
                            .weight(1),
                        );
                    }
                }
            }
            if !device.session.is_locked() {
                out.push(Choice::exact(Action::LockAndUnlock { dev: dev_u8 }).weight(1));
            }
        }

        for a in 0..3u8 {
            for b in 0..3u8 {
                if a != b {
                    out.push(Choice::exact(Action::SyncPair { a, b }).weight(2));
                }
            }
        }
        out.push(Choice::exact(Action::FullSync).weight(4));

        for remover in 0..3u8 {
            if !app.removed_step.is_empty() || !app.devs[remover as usize].active {
                continue;
            }
            let Ok(members) = app.member_ids(remover as usize) else {
                continue;
            };
            for target in 0..3u8 {
                if target == remover || !app.devs[target as usize].active {
                    continue;
                }
                if members.contains(&app.ids[target as usize]) {
                    out.push(Choice::exact(Action::RemoveDevice { remover, target }).weight(1));
                }
            }
        }
        out
    }

    fn act(&self, app: &mut App, action: Action, ctx: &mut Ctx<()>) -> Result<Reply, Failure> {
        app.tick();
        match action {
            Action::CreateItem { dev, item, secret } => {
                app.create(dev as usize, item, secret, ctx.step)
            }
            Action::UpdateItem { dev, item, secret } => app.update(dev as usize, &item, &secret),
            Action::DeleteItem { dev, item } => app.delete(dev as usize, &item),
            Action::RestoreItem { dev, item } => app.restore(dev as usize, &item),
            Action::SyncPair { a, b } => {
                let a = a as usize;
                let b = b as usize;
                let sent = app.sync_dir(a, b)?.saturating_add(app.sync_dir(b, a)?);
                app.converged = false;
                let mut reply = app.reply(a)?;
                reply.frames = sent;
                Ok(reply)
            }
            Action::FullSync => {
                let sent = app.full_sync()?;
                let mut reply = app.reply(0)?;
                reply.frames = sent;
                Ok(reply)
            }
            Action::LockAndUnlock { dev } => app.lock_and_unlock(dev as usize),
            Action::RemoveDevice { remover, target } => {
                app.remove_device(remover as usize, target as usize, ctx.step)
            }
        }
    }

    fn check(&self, app: &App, _ctx: &Ctx<()>) -> Result<(), Failure> {
        for (dev, device) in app.devs.iter().enumerate() {
            if device.session.is_locked() {
                return Err(Failure::assert(
                    "device-unlocked",
                    format!("device {dev} is locked at quiet"),
                ));
            }
        }
        if app.converged {
            app.assert_convergence()?;
            app.assert_removed_isolation()?;
        }
        Ok(())
    }

    fn observe(&self, app: &App) -> Value {
        let active: Vec<bool> = app.devs.iter().map(|device| device.active).collect();
        json!({ "now": app.now, "converged": app.converged, "active": active })
    }
}
