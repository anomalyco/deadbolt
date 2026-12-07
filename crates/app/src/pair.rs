//! Settings → Devices → **Pair iPhone**: 4-step modal sheet over the vault.
//!
//! 1. **Choose vaults** (defaults to all eligible member vaults, with Select all / None)
//! 2. **Scan QR** (sharp 4-module-quiet-zone QR, `XXXX-XXXX` safety code, live countdown, `listen_hint`)
//! 3. **Confirm** (`"Add <iPhone name>?"`, 8-char safety code, exact selected vaults, Approve / Cancel)
//! 4. **Done / Error** (summary + Done, or error + Try again)

pub mod view;
pub mod worker;

use std::collections::BTreeSet;
use std::time::Duration;

use deadbolt_proto::daemon::{QrPairMode, VaultInfo, sanitize_untrusted_text};
use rune::{Key, KeyEvent, Tx};
use tokio::sync::oneshot;

use crate::daemon::Job;
use crate::keys::{chord, is_letter, plain, step};
use crate::model::{App, Screen};
use crate::view::qr::QrMatrix;

pub use view::view;
pub use worker::Worker;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultOption {
    pub id: String,
    pub name: String,
    pub default: bool,
    pub members: usize,
}

pub enum Step {
    Choose {
        vaults: Vec<VaultOption>,
        selected: BTreeSet<String>,
        cursor: usize,
    },
    Starting,
    Qr {
        qr: QrMatrix,
        fingerprint: String,
        transport_label: String,
        listen_hint: String,
        vaults: Vec<String>,
        left: u32,
        until: Option<f64>,
    },
    Confirm {
        device_id: String,
        device_name: String,
        fingerprint: String,
        vaults: Vec<String>,
        approving: bool,
        decide: Option<oneshot::Sender<bool>>,
    },
    Done {
        device_name: String,
        vaults: Vec<String>,
    },
    Error {
        message: String,
    },
}

pub struct PairIphone {
    pub worker: Worker,
    pub step: Option<Step>,
    last_vault_ids: Vec<String>,
    seq: u64,
}

impl Default for PairIphone {
    fn default() -> Self {
        Self::new(Worker::offline())
    }
}

impl PairIphone {
    pub fn new(worker: Worker) -> Self {
        Self {
            worker,
            step: None,
            last_vault_ids: Vec::new(),
            seq: 0,
        }
    }

    pub fn is_open(&self) -> bool {
        self.step.is_some()
    }

    pub(crate) fn active(&self) -> bool {
        self.step.is_some() || self.worker.is_busy()
    }

    pub fn set_mode(&mut self, mode: QrPairMode) {
        self.worker.set_mode(mode);
    }

    /// Cancels any running pairing request, drops pending confirmation channels,
    /// and wipes any displayed QR code immediately.
    pub fn cancel(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        if let Some(Step::Confirm { decide, .. }) = &mut self.step
            && let Some(tx) = decide.take()
        {
            tx.send(false).ok();
        }
        self.step = None;
        self.worker.cancel();
    }

    /// Cancels and waits for the worker thread to exit when the window closes.
    pub fn stop(&mut self) {
        self.cancel();
        self.worker.stop();
    }
}

/// Formats an 8-char ASCII hex safety fingerprint as `XXXX-XXXX`.
pub fn format_safety_code(fingerprint: &str) -> String {
    let upper = fingerprint.trim().to_ascii_uppercase();
    if upper.is_ascii() && upper.len() == 8 {
        format!("{}-{}", &upper[..4], &upper[4..])
    } else {
        upper
    }
}

fn eligible_vaults(s: &App) -> Vec<VaultOption> {
    let Some(status) = &s.status else {
        return Vec::new();
    };
    let mut active: Vec<&VaultInfo> = status
        .vaults
        .iter()
        .filter(|v| v.member && v.error.is_none())
        .collect();
    active.sort_by(|a, b| (!a.default, &a.name, &a.id).cmp(&(!b.default, &b.name, &b.id)));
    active
        .into_iter()
        .map(|v| VaultOption {
            id: v.id.clone(),
            name: v.name.clone(),
            default: v.default,
            members: v.members,
        })
        .collect()
}

impl App {
    /// Whether this unlocked device holds at least one active member vault to pair.
    pub fn can_pair_iphone(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|st| st.vaults.iter().any(|v| v.member && v.error.is_none()))
    }

    /// Opens the **Pair iPhone** sheet on Step 1 (Choose vaults, all selected by default).
    pub fn open_pair_iphone(&mut self, tx: &mut Tx) {
        if self.screen != Screen::Vault || self.panel.is_some() {
            return;
        }
        let vaults = eligible_vaults(self);
        if vaults.is_empty() {
            return;
        }
        self.pair_iphone.cancel();
        let selected: BTreeSet<String> = vaults.iter().map(|v| v.id.clone()).collect();
        self.pair_iphone.last_vault_ids = vaults.iter().map(|v| v.id.clone()).collect();
        self.pair_iphone.step = Some(Step::Choose {
            vaults,
            selected,
            cursor: 0,
        });
        tx.instant();
    }

    pub fn close_pair_iphone(&mut self) {
        self.pair_iphone.cancel();
    }

    pub fn toggle_pair_vault(&mut self, vault_id: &str, tx: &mut Tx) {
        if let Some(Step::Choose {
            vaults,
            selected,
            cursor,
        }) = &mut self.pair_iphone.step
        {
            if let Some(pos) = vaults.iter().position(|v| v.id == vault_id) {
                *cursor = pos;
            }
            if !selected.remove(vault_id) {
                selected.insert(vault_id.to_owned());
            }
            tx.instant();
        }
    }

    pub fn select_all_pair_vaults(&mut self, all: bool, tx: &mut Tx) {
        if let Some(Step::Choose {
            vaults, selected, ..
        }) = &mut self.pair_iphone.step
        {
            selected.clear();
            if all {
                selected.extend(vaults.iter().map(|v| v.id.clone()));
            }
            tx.instant();
        }
    }

    /// Starts the `Command::QrPair` session for the chosen vaults (in canonical vault order).
    pub fn begin_pair_iphone(&mut self, tx: &mut Tx) {
        let chosen: Vec<String> = match &self.pair_iphone.step {
            Some(Step::Choose {
                vaults, selected, ..
            }) => vaults
                .iter()
                .filter(|v| selected.contains(&v.id))
                .map(|v| v.id.clone())
                .collect(),
            _ => return,
        };
        if chosen.is_empty() {
            return;
        }
        self.start_pair_with_ids(chosen, tx);
    }

    pub fn retry_pair_iphone(&mut self, tx: &mut Tx) {
        if !self.pair_iphone.last_vault_ids.is_empty() {
            let ids = self.pair_iphone.last_vault_ids.clone();
            self.start_pair_with_ids(ids, tx);
        } else {
            self.open_pair_iphone(tx);
        }
    }

    fn start_pair_with_ids(&mut self, vault_ids: Vec<String>, tx: &mut Tx) {
        self.pair_iphone.seq = self.pair_iphone.seq.wrapping_add(1);
        let seq = self.pair_iphone.seq;
        self.pair_iphone.last_vault_ids = vault_ids.clone();
        self.pair_iphone.step = Some(Step::Starting);
        self.pair_iphone.worker.start(seq, vault_ids);
        tx.instant();
    }

    pub fn approve_pair_iphone(&mut self, tx: &mut Tx) {
        if let Some(Step::Confirm {
            approving, decide, ..
        }) = &mut self.pair_iphone.step
            && !*approving
        {
            *approving = true;
            if let Some(sender) = decide.take() {
                sender.send(true).ok();
            }
            tx.instant();
        }
    }

    pub(crate) fn poll_pair_iphone(&mut self, now: f64, tx: &mut Tx) -> bool {
        if !self.pair_iphone.active() {
            return false;
        }
        let mut changed = false;
        for msg in self.pair_iphone.worker.drain() {
            match msg {
                worker::Progress::Ready {
                    seq,
                    qr,
                    fingerprint,
                    transport_label,
                    listen_hint,
                    vaults,
                    ttl_secs,
                } if seq == self.pair_iphone.seq && self.pair_iphone.is_open() => {
                    self.pair_iphone.step = Some(Step::Qr {
                        qr,
                        fingerprint,
                        transport_label: sanitize_untrusted_text(&transport_label, 40),
                        listen_hint: sanitize_untrusted_text(&listen_hint, 96),
                        vaults: vaults
                            .into_iter()
                            .map(|v| sanitize_untrusted_text(&v, 64))
                            .collect(),
                        left: ttl_secs,
                        until: Some(now + f64::from(ttl_secs)),
                    });
                    tx.instant();
                    changed = true;
                }
                worker::Progress::Confirm {
                    seq,
                    device_id,
                    device_name,
                    fingerprint,
                    vaults,
                    decide,
                } if seq == self.pair_iphone.seq && self.pair_iphone.is_open() => {
                    self.pair_iphone.step = Some(Step::Confirm {
                        device_id: sanitize_untrusted_text(&device_id, 64),
                        device_name: sanitize_untrusted_text(&device_name, 64),
                        fingerprint,
                        vaults: vaults
                            .into_iter()
                            .map(|v| sanitize_untrusted_text(&v, 64))
                            .collect(),
                        approving: false,
                        decide: Some(decide),
                    });
                    tx.instant();
                    changed = true;
                }
                worker::Progress::Finished { seq, result }
                    if seq == self.pair_iphone.seq && self.pair_iphone.is_open() =>
                {
                    match result {
                        Ok((device, vaults)) => {
                            let label = device
                                .name
                                .as_deref()
                                .map(|n| sanitize_untrusted_text(n, 64))
                                .filter(|n| !n.is_empty())
                                .unwrap_or_else(|| "iPhone".into());
                            let names = vaults
                                .into_iter()
                                .map(|v| sanitize_untrusted_text(&v.name, 64))
                                .collect();
                            self.pair_iphone.step = Some(Step::Done {
                                device_name: label,
                                vaults: names,
                            });
                            self.daemon.send(Job::Status);
                            tx.instant();
                            changed = true;
                        }
                        Err(failure) if failure.locked() => {
                            self.pair_iphone.cancel();
                            self.on_locked(tx);
                            return true;
                        }
                        Err(failure) if failure.message == "cancelled" => {
                            self.pair_iphone.step = None;
                            tx.instant();
                            changed = true;
                        }
                        Err(failure) => {
                            self.pair_iphone.step = Some(Step::Error {
                                message: crate::onboarding::sentence(&failure.message),
                            });
                            tx.instant();
                            changed = true;
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(Step::Qr { left, until, .. }) = &mut self.pair_iphone.step {
            let target = *until.get_or_insert(now + f64::from(*left));
            let remaining = target - now;
            if remaining <= 0.0 {
                self.pair_iphone.worker.cancel();
                self.pair_iphone.seq = self.pair_iphone.seq.wrapping_add(1);
                self.pair_iphone.step = Some(Step::Error {
                    message: "The pairing QR code expired. Codes work for 5 minutes.".into(),
                });
                tx.instant();
                changed = true;
            } else {
                let next_left = remaining.ceil() as u32;
                if next_left != *left {
                    *left = next_left;
                    changed = true;
                }
                tx.wake_after(Duration::from_secs_f64(
                    remaining - (remaining.ceil() - 1.0) + 1e-3,
                ));
            }
        }
        changed
    }

    pub(crate) fn pair_iphone_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        if !self.pair_iphone.is_open() {
            return None;
        }
        // Locking still locks immediately.
        if chord(ev, 'l') {
            return None;
        }
        if ev.key == Key::Escape {
            if matches!(
                self.pair_iphone.step,
                Some(Step::Confirm {
                    approving: true,
                    ..
                })
            ) {
                return Some(true);
            }
            tx.instant();
            self.close_pair_iphone();
            return Some(true);
        }
        match &mut self.pair_iphone.step {
            Some(Step::Choose {
                vaults,
                selected,
                cursor,
            }) => {
                if let Some(by) = step(ev, true) {
                    if !vaults.is_empty() {
                        *cursor =
                            (*cursor as isize + by).clamp(0, vaults.len() as isize - 1) as usize;
                        tx.instant();
                    }
                    return Some(true);
                }
                if chord(ev, 'a') {
                    selected.extend(vaults.iter().map(|v| v.id.clone()));
                    tx.instant();
                    return Some(true);
                }
                if is_letter(ev, " ") {
                    if let Some(v) = vaults.get(*cursor) {
                        let id = v.id.clone();
                        if !selected.remove(&id) {
                            selected.insert(id);
                        }
                        tx.instant();
                    }
                    return Some(true);
                }
                if plain(ev) && ev.key == Key::Enter {
                    self.begin_pair_iphone(tx);
                    return Some(true);
                }
            }
            Some(Step::Confirm { .. }) => {
                if plain(ev) && ev.key == Key::Enter {
                    self.approve_pair_iphone(tx);
                }
            }
            Some(Step::Done { .. }) => {
                if plain(ev) && ev.key == Key::Enter {
                    tx.instant();
                    self.close_pair_iphone();
                }
            }
            Some(Step::Error { .. }) => {
                if plain(ev) && ev.key == Key::Enter {
                    self.retry_pair_iphone(tx);
                }
            }
            Some(Step::Starting | Step::Qr { .. }) | None => {}
        }
        Some(true)
    }
}
