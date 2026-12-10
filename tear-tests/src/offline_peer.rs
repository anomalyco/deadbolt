//! Model: `offline-peer-convergence`.
//!
//! Three real `MobileSession`s hold one real v2 vault. Two are online; the
//! third may be away. Edits are committed through the mobile core, and sync
//! moves the engine's signed frames through the same
//! `deadbolt_net::application` exchange the network handler runs, scheduled by
//! the production per-peer `Schedule` (via `MobileSyncSchedule`).
//!
//! Liveness: a local edit on an online device must reach the other online
//! devices within a small budget, even while a member is away. The planted bug
//! is a loop that blocks on the away peer's dial timeout before running the
//! other peers' sessions, so its live convergence misses the budget.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use deadbolt_core::VaultId;
use deadbolt_mobile::{KdfParams, MobileSession, MobileSyncSchedule};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tear_host::{expect_eq, g, Choice, Ctx, Failure, GenDesc, Test, TestInfo};
use tempfile::TempDir;

use crate::util::{copy_dir, mobile, secret_field, unlock};

const BUG: &str = "block-on-away-peer";
const MAX_STEPS: u32 = 14;
const DEVICES: usize = 3;
const LABELS: [&str; 6] = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
/// A session between two live devices.
const LATENCY_MS: u64 = 50;
/// A dial to a device that isn't there: the whole per-peer timeout.
const AWAY_MS: u64 = 15_000;
/// An away peer must not delay the live devices' convergence past this.
const BUDGET_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bug {
    None,
    BlockOnAwayPeer,
}

impl Bug {
    fn from_context(bug: Option<&str>) -> Self {
        if bug == Some(BUG) {
            Self::BlockOnAwayPeer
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
    SetConnection {
        dev: u8,
        online: bool,
    },
    /// Run the production schedules until the online devices agree.
    Converge,
    /// Let simulated time pass (backoffs, anti-entropy).
    Tick,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    applied: bool,
    live: u32,
    converged: bool,
    elapsed_ms: u64,
}

struct Device {
    session: Arc<MobileSession>,
    online: bool,
    schedule: MobileSyncSchedule,
}

pub struct App {
    _dir: TempDir,
    vault: String,
    ids: [String; DEVICES],
    devs: Vec<Device>,
    now_ms: u64,
    bug: Bug,
    converged: bool,
    used_labels: BTreeSet<String>,
}

struct Template {
    _root: TempDir,
    dirs: [PathBuf; DEVICES],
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
/// directories. Every trial unlocks its own copy.
fn build_template() -> Result<Template, String> {
    let root = tempfile::tempdir().map_err(|error| error.to_string())?;
    let mut dirs = Vec::with_capacity(DEVICES);
    let mut sessions = Vec::with_capacity(DEVICES);
    for i in 0..DEVICES {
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
    let dirs: [PathBuf; DEVICES] = dirs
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
    fn open(seed: u64) -> Result<Self, Failure> {
        let template = template()?;
        let dir = TempDir::new().map_err(|error| Failure::assert("open", error.to_string()))?;
        let mut devs = Vec::with_capacity(DEVICES);
        let mut ids = Vec::with_capacity(DEVICES);
        for (i, source) in template.dirs.iter().enumerate() {
            let path = dir.path().join(format!("device-{i}"));
            copy_dir(source, &path)
                .map_err(|error| Failure::assert("open-copy", error.to_string()))?;
            let session = unlock(&path)?;
            ids.push(mobile(session.device_id())?);
            devs.push(Device {
                session,
                // The third device starts away: the reported Pixel/iPhone
                // case, where a member exists in the vault but isn't running.
                online: i < DEVICES - 1,
                // Each trial gets its own jitter, deterministic under replay.
                schedule: MobileSession::sync_schedule(seed ^ (i as u64 + 1)),
            });
        }
        let ids: [String; DEVICES] = ids
            .try_into()
            .map_err(|_| Failure::assert("open", "expected three device ids"))?;
        Ok(Self {
            _dir: dir,
            vault: template.vault.clone(),
            ids,
            devs,
            now_ms: 0,
            bug: Bug::None,
            converged: false,
            used_labels: BTreeSet::new(),
        })
    }

    fn tick(&mut self) {
        self.now_ms = self.now_ms.saturating_add(1_000);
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

    fn online(&self) -> Vec<usize> {
        (0..self.devs.len())
            .filter(|&dev| self.devs[dev].online)
            .collect()
    }

    fn assert_convergence(&self) -> Result<(), Failure> {
        let online = self.online();
        let Some(&first) = online.first() else {
            return Ok(());
        };
        let reference = self.snapshot(first)?;
        let reference_gone = self.deleted_labels(first)?;
        for &dev in &online[1..] {
            expect_eq!(
                "live-items-converge",
                self.snapshot(dev)?,
                reference.clone()
            );
            expect_eq!(
                "deleted-items-converge",
                self.deleted_labels(dev)?,
                reference_gone.clone()
            );
        }
        Ok(())
    }

    fn reply(&self, elapsed_ms: u64) -> Result<Reply, Failure> {
        let dev = self.online().first().copied().unwrap_or(0);
        Ok(Reply {
            applied: true,
            live: u32::try_from(self.live_labels(dev)?.len()).unwrap_or(u32::MAX),
            converged: self.converged,
            elapsed_ms,
        })
    }

    fn skipped(&self, _dev: usize) -> Result<Reply, Failure> {
        let mut reply = self.reply(0)?;
        reply.applied = false;
        Ok(reply)
    }

    // --- scheduling ------------------------------------------------------

    /// The peers a device schedules, as the mobile node computes them (every
    /// other vault member, online or not).
    fn peers_of(&self, dev: usize) -> Vec<String> {
        self.ids
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != dev)
            .map(|(_, id)| id.clone())
            .collect()
    }

    /// One bidirectional session between two live devices, scheduled by the
    /// caller's `Schedule`.
    fn exchange(&mut self, from: usize, to: usize, at: u64) -> Result<u32, Failure> {
        let from_id = self.ids[from].clone();
        let to_id = self.ids[to].clone();
        let heads = mobile(self.devs[to].session.sync_hello_for(&from_id))?;
        let frames = mobile(self.devs[from].session.sync_missing_for(&to_id, heads))?;
        let sent = u32::try_from(frames.len()).unwrap_or(u32::MAX);
        let added_to = mobile(self.devs[to].session.sync_receive_from(&from_id, frames))?;
        let heads = mobile(self.devs[from].session.sync_hello_for(&to_id))?;
        let frames = mobile(self.devs[to].session.sync_missing_for(&from_id, heads))?;
        let added_from = mobile(self.devs[from].session.sync_receive_from(&to_id, frames))?;

        mobile(self.devs[from].schedule.finished(&to_id, "complete", at))?;
        mobile(self.devs[to].schedule.reachable(&from_id, at))?;
        // Frames received from a peer make every other peer due: the daemon's
        // handler signals exactly this.
        if added_to > 0 {
            mobile(self.devs[to].schedule.forwarded(&from_id, at))?;
        }
        if added_from > 0 {
            mobile(self.devs[from].schedule.forwarded(&to_id, at))?;
        }
        Ok(sent)
    }

    /// Runs one scheduling round at `now_ms`, returning whether a live
    /// session ran. An away peer costs its whole dial timeout; a live one
    /// completes at `now_ms + LATENCY_MS`, side by side with the others.
    fn round(&mut self) -> Result<bool, Failure> {
        let now = self.now_ms;
        let mut due: Vec<(usize, Vec<usize>)> = Vec::new();
        for dev in 0..self.devs.len() {
            if !self.devs[dev].online {
                continue;
            }
            let peers = self.peers_of(dev);
            mobile(self.devs[dev].schedule.set_peers(&peers, now))?;
            let due_ids = mobile(self.devs[dev].schedule.take_due(now))?;
            let due_devs: Vec<usize> = due_ids
                .iter()
                .filter_map(|id| self.ids.iter().position(|known| known == id))
                .collect();
            if !due_devs.is_empty() {
                due.push((dev, due_devs));
            }
        }
        if due.is_empty() {
            return Ok(false);
        }

        if self.bug == Bug::BlockOnAwayPeer
            && due
                .iter()
                .any(|(_, peers)| peers.iter().any(|&peer| !self.devs[peer].online))
        {
            // The bug: the loop awaits the away peer's dial timeout before it
            // runs anyone else's session.
            self.now_ms = self.now_ms.saturating_add(AWAY_MS);
        }

        let live_at = self.now_ms.saturating_add(LATENCY_MS);
        let mut ran = false;
        for (dev, peers) in due {
            for peer in peers {
                if self.devs[peer].online {
                    self.exchange(dev, peer, live_at)?;
                    ran = true;
                } else {
                    mobile(self.devs[dev].schedule.finished(
                        &self.ids[peer],
                        "unreachable",
                        self.now_ms.saturating_add(AWAY_MS),
                    ))?;
                }
            }
        }
        if ran {
            self.now_ms = live_at;
        }
        Ok(ran)
    }

    /// The next time any online device has a session due.
    fn next_due(&self) -> Option<u64> {
        (0..self.devs.len())
            .filter(|&dev| self.devs[dev].online)
            .filter_map(|dev| self.devs[dev].schedule.next_due_ms())
            .min()
    }

    /// Runs the schedules until the online devices agree, within the liveness
    /// budget: an away peer only delays itself.
    fn converge(&mut self) -> Result<Reply, Failure> {
        let start = self.now_ms;
        loop {
            if self.online_converged()? {
                self.converged = true;
                return self.reply(self.now_ms - start);
            }
            let before = self.now_ms;
            let ran = self.round()?;
            let elapsed = self.now_ms - start;
            if self.online_converged()? {
                if elapsed > BUDGET_MS {
                    return Err(away_delayed(elapsed));
                }
                self.converged = true;
                return self.reply(elapsed);
            }
            if elapsed > BUDGET_MS || self.now_ms - start > BUDGET_MS {
                return Err(away_delayed(elapsed));
            }
            if !ran && self.now_ms == before {
                let Some(next) = self.next_due() else {
                    return Err(Failure::assert(
                        "live-peers-converge",
                        "the online devices diverged with no session due",
                    ));
                };
                self.now_ms = next;
            }
        }
    }

    fn online_converged(&self) -> Result<bool, Failure> {
        let online = self.online();
        let Some(&first) = online.first() else {
            return Ok(true);
        };
        let reference = self.snapshot(first)?;
        let gone = self.deleted_labels(first)?;
        for &dev in &online[1..] {
            if self.snapshot(dev)? != reference || self.deleted_labels(dev)? != gone {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // --- actions ---------------------------------------------------------

    fn create(&mut self, dev: usize, item: String, secret: String) -> Result<Reply, Failure> {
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
            Err(_) if !self.devs[dev].online => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        };
        expect_eq!("created-label", detail.label, item);
        self.used_labels.insert(item);
        self.changed(dev);
        self.converged = false;
        self.reply(0)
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
            Err(_) if !self.devs[dev].online => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        };
        let stored = detail
            .fields
            .iter()
            .find(|field| field.name == "password")
            .map(|field| field.value.clone());
        expect_eq!("updated-secret", stored, Some(secret.to_owned()));
        self.changed(dev);
        self.converged = false;
        self.reply(0)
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
            Err(_) if !self.devs[dev].online => return self.skipped(dev),
            Err(error) => return mobile(Err(error)),
        }
        self.changed(dev);
        self.converged = false;
        self.reply(0)
    }

    fn changed(&mut self, dev: usize) {
        // `MobileSyncSchedule::changed` is infallible; the seam keeps a Result
        // only for the parser's sake elsewhere.
        self.devs[dev].schedule.changed(self.now_ms);
    }

    fn set_connection(&mut self, dev: usize, online: bool) -> Result<Reply, Failure> {
        if self.devs[dev].online == online {
            return self.skipped(dev);
        }
        if !online && self.online().len() <= 1 {
            return self.skipped(dev);
        }
        self.devs[dev].online = online;
        let id = self.ids[dev].clone();
        if online {
            // Its node came up: every live peer is reachable again, and its
            // own backoff peers are due now.
            for peer in self.online() {
                mobile(self.devs[peer].schedule.reachable(&id, self.now_ms))?;
                mobile(
                    self.devs[dev]
                        .schedule
                        .reachable(&self.ids[peer], self.now_ms),
                )?;
            }
        }
        self.converged = false;
        self.reply(0)
    }
}

fn away_delayed(elapsed: u64) -> Failure {
    Failure::assert(
        "away-peer-does-not-delay-live-convergence",
        format!("the live devices took {elapsed}ms to converge; an away peer costs {AWAY_MS}ms"),
    )
}

fn create_generator() -> GenDesc {
    g::object([
        ("kind", g::constant("createItem")),
        ("dev", g::int(0, (DEVICES - 1) as i64)),
        ("item", g::element(LABELS)),
        ("secret", g::alphanumeric().min_len(1).max_len(8)),
    ])
}

pub struct OfflinePeerTest;

impl Test for OfflinePeerTest {
    type App = App;
    type Action = Action;
    type Reply = Reply;
    type State = ();

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "offline-peer-convergence".to_owned(),
            description: Some(
                "two live mobile sessions converge through the per-peer schedule while a third member is away"
                    .to_owned(),
            ),
            max_steps: Some(MAX_STEPS),
            bug: Some(BUG.to_owned()),
            services: None,
            rounds: None,
        }
    }

    fn open(&self, ctx: &mut Ctx<()>) -> Result<App, Failure> {
        let mut app = App::open(ctx.seed)?;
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
            if !device.session.is_locked() {
                out.push(
                    Choice::exact(Action::SetConnection {
                        dev: dev_u8,
                        online: !device.online,
                    })
                    .weight(1),
                );
            }
        }
        out.push(Choice::exact(Action::Converge).weight(5));
        out.push(Choice::exact(Action::Tick).weight(1));
        out
    }

    fn act(&self, app: &mut App, action: Action, _ctx: &mut Ctx<()>) -> Result<Reply, Failure> {
        app.tick();
        match action {
            Action::CreateItem { dev, item, secret } => app.create(dev as usize, item, secret),
            Action::UpdateItem { dev, item, secret } => app.update(dev as usize, &item, &secret),
            Action::DeleteItem { dev, item } => app.delete(dev as usize, &item),
            Action::SetConnection { dev, online } => app.set_connection(dev as usize, online),
            Action::Converge => app.converge(),
            Action::Tick => app.reply(0),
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
        }
        Ok(())
    }

    fn observe(&self, app: &App) -> Value {
        let online: Vec<bool> = app.devs.iter().map(|device| device.online).collect();
        json!({ "now": app.now_ms, "converged": app.converged, "online": online })
    }
}
