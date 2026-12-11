//! First run: create a vault on this device, or join one from another device.
//! The state and what each input and reply does to it; `onboarding/view.rs`
//! draws it and `onboarding/worker.rs` talks to the daemon.
//!
//! A join takes the code first; the vault arrives and waits in the daemon's
//! memory while this device's passphrase is chosen, and nothing is saved
//! before it. A device can be set up (it has a key and a passphrase) and still
//! hold no vault, after a cancelled create for example. Onboarding then skips
//! the passphrase.

pub(crate) mod ceremony;
mod recovery;
// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
pub(crate) mod upgrade;
pub mod view;
pub mod worker;

pub use recovery::{KitCopy, Recovery};

use std::time::Duration;

use deadbolt_proto::daemon::VaultInfo;
use rune::{Key, KeyEvent, TextEdit, Tx};

use crate::daemon::{Failure, Job};
use crate::model::{App, Screen};
use crate::view::{Notice, Severity};
use worker::{NewDevice, Progress, RecoveryKit, Stage, Worker};

/// Words in a pairing code (`deadbolt_net::CODE_WORDS`).
pub(crate) const CODE_WORDS: usize = 4;

/// The moment a vault is created or joined, from the bolt throwing to the vault
/// opening. See `onboarding/ceremony.rs` for what happens when.
pub mod moment {
    /// The bolt reaches the strike.
    pub const CONTACT: f64 = 0.11;
    /// The strike starts to cool.
    pub const COOL: f64 = 0.2;
    /// It has cooled to red and fades to rest.
    pub const EMBER: f64 = 0.5;
    /// The vault opens.
    pub const OPEN: f64 = 1.5;
    pub const PHASES: [f64; 4] = [CONTACT, COOL, EMBER, OPEN];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Create,
    Join,
}

impl Flow {
    pub(crate) fn step(self) -> Step {
        match self {
            Flow::Create => Step::Create,
            Flow::Join => Step::Join,
        }
    }
}

/// The vault a first create makes; renamed later in Settings.
pub const FIRST_VAULT: &str = "personal";

#[derive(Debug, PartialEq)]
pub enum Step {
    Welcome,
    /// The create form: a passphrase, unless the device has one.
    Create,
    /// The join's code.
    Join,
    /// Joined: the vault waits in the daemon for this device's passphrase.
    Passphrase,
    /// A request is running; `Onboarding::plan` lists its stages.
    Working(Flow),
    /// Created: the 24 words, shown once, before the vault opens.
    Recovery(Box<Recovery>),
    /// Created or joined: the moment, then the vault. A created vault's
    /// words wait here, held until the save step takes them.
    Done {
        flow: Flow,
        vault: String,
        id: String,
        from: Option<String>,
        kit: Option<RecoveryKit>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    TooShort,
    Weak,
    Fair,
    Strong,
}

/// Where the join's code comes from: the tabs under its field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Source {
    #[default]
    App,
    Mobile,
    Cli,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::App, Source::Mobile, Source::Cli];
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pairing {
    pub vault: String,
    pub inviter: String,
}

pub struct Onboarding {
    pub step: Step,
    /// The stages the running request will report, in order.
    pub plan: Vec<Stage>,
    /// The stage the worker last reported, if it's in the plan.
    pub stage: Option<Stage>,
    pub passphrase: TextEdit,
    pub repeat: TextEdit,
    /// Each passphrase field's eye is on: it shows in the clear.
    pub passphrase_shown: bool,
    pub repeat_shown: bool,
    /// This device already has a key and passphrase.
    pub device_ready: bool,
    /// Submit was pressed with something missing: every problem shows.
    pub attempted: bool,
    pub notice: Option<Notice>,
    /// The code the other device's Add device shows, typed to join it. Kept
    /// through a failed join, so a wrong word can be fixed in place.
    pub code: TextEdit,
    /// Which way to get a code the join step explains.
    pub source: Source,
    /// The recovery words copied on the save step, and its brief check.
    pub copied_kit: Option<recovery::KitCopy>,
    /// The vault joined and the device that invited this one, once paired.
    pub pairing: Option<Pairing>,
    /// When the vault was created or joined, on the app's clock.
    pub done_at: Option<f64>,
    /// How many of `moment::PHASES` have passed.
    pub phase: usize,
    pub worker: Worker,
    /// What this computer calls itself (`default_device_name`), once the
    /// lookup off the main thread lands: the new device's name.
    pub suggested_device: Option<String>,
    /// The person cancelled the join.
    cancelled: bool,
    /// The running request set this device up (it wasn't before).
    set_up_now: bool,
    /// Monotonic generation tagging create/join worker jobs so stale progress
    /// arriving after a lock, reset, or screen change is dropped.
    seq: u64,
}

impl Onboarding {
    pub fn new(worker: Worker) -> Onboarding {
        Onboarding {
            step: Step::Welcome,
            plan: Vec::new(),
            stage: None,
            passphrase: TextEdit::new("").secure(),
            repeat: TextEdit::new("").secure(),
            passphrase_shown: false,
            repeat_shown: false,
            device_ready: false,
            attempted: false,
            notice: None,
            code: TextEdit::new(""),
            source: Source::App,
            copied_kit: None,
            pairing: None,
            done_at: None,
            phase: 0,
            worker,
            suggested_device: None,
            cancelled: false,
            set_up_now: false,
            seq: 0,
        }
    }

    /// Current onboarding job generation, for tagging scripted progress in tests.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Back to the welcome screen with empty fields; keeps the worker. Only
    /// through [`App::reset_onboarding`], which wipes what was typed first.
    fn reset(&mut self, device_ready: bool) {
        let worker = std::mem::replace(&mut self.worker, Worker::offline());
        let seq = self.seq.wrapping_add(1);
        *self = Onboarding {
            device_ready,
            suggested_device: self.suggested_device.take(),
            seq,
            ..Onboarding::new(worker)
        };
    }

    /// The join can still hang up with nothing saved: until the other device
    /// pairs, or, for a device that isn't set up, until its passphrase goes.
    pub fn can_cancel(&self) -> bool {
        match self.step {
            Step::Passphrase => !self.cancelled,
            Step::Working(Flow::Join) => {
                !self.cancelled
                    && (self.pairing.is_none()
                        || (!self.device_ready && self.stage != Some(Stage::Protecting)))
            }
            _ => false,
        }
    }

    /// A cancelled join waits for a device setup already under way.
    pub fn stopping(&self) -> bool {
        self.cancelled && matches!(self.step, Step::Working(Flow::Join))
    }

    /// A request is running or its result is showing: status changes from
    /// elsewhere must not move the screen.
    pub fn busy(&self) -> bool {
        matches!(
            self.step,
            Step::Working(_) | Step::Passphrase | Step::Recovery(_) | Step::Done { .. }
        )
    }

    pub fn strength(&self) -> Strength {
        strength(&self.passphrase.text)
    }

    /// The code has a code's four words, as the other device shows them.
    pub fn code_ready(&self) -> bool {
        code_words(&self.code.text) == CODE_WORDS
    }

    pub fn passphrase_problem(&self) -> Option<&'static str> {
        (self.strength() == Strength::TooShort).then_some("At least 8 characters.")
    }

    /// `Some(true)` when the repeat matches, `Some(false)` when it can't
    /// (or, after submit, doesn't yet), `None` while it's still a prefix.
    pub fn repeat_matches(&self) -> Option<bool> {
        let (first, second) = (self.passphrase.text.as_str(), self.repeat.text.as_str());
        if first == second && (!second.is_empty() || self.attempted) {
            Some(true)
        } else if first.starts_with(second) && !self.attempted {
            None
        } else {
            Some(false)
        }
    }

    /// The passphrase is long enough and repeated.
    pub fn passphrase_ready(&self) -> bool {
        self.passphrase_problem().is_none() && self.repeat_matches() == Some(true)
    }

    /// The new device's details, unless this device is set up already.
    fn needs_device(&self) -> bool {
        !self.device_ready
    }

    fn new_device(&mut self) -> Option<NewDevice> {
        self.needs_device().then(|| NewDevice {
            name: self.suggested_device.clone().unwrap_or_default(),
            passphrase: crate::model::take_secret(&mut self.passphrase),
        })
    }

    /// Focuses the first passphrase field that isn't ready.
    fn focus_passphrase(&mut self) {
        self.blur();
        if self.passphrase_problem().is_some() {
            self.passphrase.focused = true;
        } else {
            self.repeat.focused = true;
        }
    }

    pub fn blur(&mut self) {
        self.passphrase.focused = false;
        self.repeat.focused = false;
        self.code.focused = false;
    }

    /// Wipes both passphrase fields and masks them again.
    pub fn forget(&mut self) {
        self.passphrase.clear();
        self.repeat.clear();
        self.passphrase_shown = false;
        self.repeat_shown = false;
    }
}

/// The words in `code`, split as `deadbolt join` splits them.
pub(crate) fn code_words(code: &str) -> usize {
    code.split(|c: char| c == '-' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .count()
}

/// Passphrase strength via `zxcvbn` (`deadbolt_proto::daemon`), catching
/// dictionary words, keyboard walks, repeats, and predictable patterns.
pub fn strength(passphrase: &str) -> Strength {
    use deadbolt_proto::daemon::PassphraseStrength as P;
    match deadbolt_proto::daemon::passphrase_strength(passphrase) {
        P::TooShort => Strength::TooShort,
        P::Weak => Strength::Weak,
        P::Fair => Strength::Fair,
        P::Strong => Strength::Strong,
    }
}

/// What this computer calls itself: the name people gave it on macOS
/// ("Alex's MacBook Pro"), else the host name without `.local`. Runs
/// `scutil`, so only off the main thread (`Worker::name_device`).
pub fn default_device_name() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        && out.status.success()
    {
        let name = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !name.is_empty() {
            return name;
        }
    }
    #[cfg(windows)]
    if let Ok(name) = deadbolt_os::fs::computer_name() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    #[cfg(unix)]
    {
        let uname = rustix::system::uname();
        let host = uname.nodename().to_string_lossy();
        let host = host.trim();
        let host = host.strip_suffix(".local").unwrap_or(host);
        if !host.is_empty() {
            return host.into();
        }
    }
    "device".into()
}

impl App {
    /// Shows the welcome screen. Leaves a running request alone.
    pub(crate) fn begin_onboarding(&mut self, device_ready: bool) {
        self.show(Screen::Onboarding);
        if self.onboarding.busy() {
            self.onboarding.device_ready |= device_ready;
            return;
        }
        self.reset_onboarding(device_ready);
        if !device_ready && self.onboarding.suggested_device.is_none() {
            self.onboarding.worker.name_device();
        }
    }

    /// Onboarding from scratch, leaving nothing of the last attempt behind.
    fn reset_onboarding(&mut self, device_ready: bool) {
        self.forget_onboarding();
        self.onboarding.reset(device_ready);
    }

    /// Leaving onboarding (or the app): takes a copied recovery kit off the
    /// clipboard if it's still there, wipes it, the passphrases, the code and
    /// any held 24 words, and hangs up a join.
    pub(crate) fn forget_onboarding(&mut self) {
        self.onboarding.seq = self.onboarding.seq.wrapping_add(1);
        self.onboarding.code.clear();
        self.onboarding.worker.cancel();
        self.onboarding.forget();
        // The words live here only until the step closes.
        self.onboarding.forget_recovery();
        self.onboarding.done_at = None;
        self.onboarding.phase = 0;
        self.onboarding.stage = None;
        self.onboarding.pairing = None;
        self.onboarding.cancelled = false;
        self.onboarding.set_up_now = false;
        if self.onboarding.busy() {
            self.onboarding.step = Step::Welcome;
        }
    }

    /// A welcome card: the join's code, or the create form. A device that
    /// is set up has nothing to ask before creating, so it creates at once.
    pub fn choose(&mut self, flow: Flow) {
        let o = &mut self.onboarding;
        o.notice = None;
        o.attempted = false;
        o.step = flow.step();
        o.blur();
        match flow {
            Flow::Join => o.code.focused = true,
            Flow::Create if o.needs_device() => o.passphrase.focused = true,
            Flow::Create => self.submit_create(),
        }
    }

    pub fn onboarding_back(&mut self) {
        let o = &mut self.onboarding;
        if o.busy() {
            return;
        }
        o.forget();
        o.code.clear();
        o.attempted = false;
        o.notice = None;
        o.blur();
        o.step = Step::Welcome;
    }

    /// ⏎ in the first passphrase field: submits once both are ready, else
    /// moves to the repeat.
    pub(crate) fn advance_passphrase(&mut self) {
        let o = &mut self.onboarding;
        if o.passphrase_ready() {
            self.submit_passphrase();
        } else {
            o.blur();
            o.repeat.focused = true;
        }
    }

    /// The passphrase form's button, for whichever flow shows it.
    pub fn submit_passphrase(&mut self) {
        match self.onboarding.step {
            Step::Create => self.submit_create(),
            Step::Passphrase => self.open_joined(),
            _ => {}
        }
    }

    pub fn submit_create(&mut self) {
        let o = &mut self.onboarding;
        if o.step != Step::Create {
            return;
        }
        if o.needs_device() && !o.passphrase_ready() {
            o.attempted = true;
            o.focus_passphrase();
            return;
        }
        o.notice = None;
        o.blur();
        o.set_up_now = false;
        o.plan = if o.needs_device() {
            vec![Stage::Protecting, Stage::CreatingVault]
        } else {
            vec![Stage::CreatingVault]
        };
        // Until the worker reports a stage the first shows as active.
        o.stage = None;
        o.step = Step::Working(Flow::Create);
        let device = o.new_device();
        o.repeat.clear();
        o.seq = o.seq.wrapping_add(1);
        let seq = o.seq;
        o.worker.create(seq, device, FIRST_VAULT.to_owned());
    }

    /// Joins with the code typed. The words stay in the field, so a wrong
    /// one can be fixed if no device shows the code.
    pub fn submit_join(&mut self) {
        let o = &mut self.onboarding;
        if o.step != Step::Join || !o.code_ready() {
            return;
        }
        o.notice = None;
        o.blur();
        o.cancelled = false;
        o.set_up_now = false;
        o.plan = vec![Stage::Joining];
        o.stage = None;
        o.pairing = None;
        o.step = Step::Working(Flow::Join);
        o.seq = o.seq.wrapping_add(1);
        let seq = o.seq;
        let name = o
            .needs_device()
            .then(|| o.suggested_device.clone())
            .flatten();
        let code = o.code.text.trim().to_owned();
        o.worker.join(seq, name, code);
    }

    /// A paste of a whole code into the empty code field joins at once.
    /// True when it took the paste.
    pub fn paste_code(&mut self, pasted: &str) -> bool {
        let o = &mut self.onboarding;
        if !o.code.text.trim().is_empty() || code_words(pasted) != CODE_WORDS {
            return false;
        }
        let words: Vec<&str> = pasted
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .collect();
        o.code.replace_text(words.join(" ").to_lowercase());
        self.submit_join();
        true
    }

    /// Sends the joined vault's waiting passphrase: the daemon sets this
    /// device up with it and stores the vault.
    fn open_joined(&mut self) {
        let o = &mut self.onboarding;
        if o.step != Step::Passphrase {
            return;
        }
        if !o.passphrase_ready() {
            o.attempted = true;
            o.focus_passphrase();
            return;
        }
        o.notice = None;
        o.blur();
        o.plan = vec![Stage::Joining, Stage::Protecting];
        o.stage = Some(Stage::Protecting);
        o.step = Step::Working(Flow::Join);
        let passphrase = crate::model::take_secret(&mut o.passphrase);
        o.repeat.clear();
        o.worker.passphrase(passphrase);
    }

    /// Hangs up the join: while it looks for the device, or while the vault
    /// waits for this device's passphrase. Nothing is saved.
    pub fn cancel_join(&mut self) {
        let o = &mut self.onboarding;
        if !o.can_cancel() {
            return;
        }
        o.cancelled = true;
        if o.step == Step::Passphrase {
            o.forget();
            o.step = Step::Working(Flow::Join);
        }
        o.worker.cancel();
    }

    /// Applies the requests' progress and runs the moment. True when anything changed.
    pub fn poll_onboarding(&mut self, now: f64, tx: &mut Tx) -> bool {
        let (progress, next) = self.onboarding.worker.drain(now);
        let mut changed = self.poll_recovery(now, tx);
        for (seq, p) in progress {
            if self.screen != Screen::Onboarding {
                continue;
            }
            if seq.is_some_and(|id| id != self.onboarding.seq) {
                continue;
            }
            changed = true;
            self.on_progress(p, now, tx);
        }
        if self.screen == Screen::Onboarding
            && let Some(at) = next
        {
            tx.wake_after(Duration::from_secs_f64((at - now).max(0.0)));
        }
        if self.screen == Screen::Onboarding
            && let Some(done) = self.onboarding.done_at
        {
            let age = now - done;
            // The view draws each phase; wake for the next.
            let phase = moment::PHASES.iter().filter(|p| age >= **p).count();
            if age >= moment::OPEN {
                // A created vault with words to save hands off to the step
                // that holds them; the vault opens when they say they're saved.
                if !self.onboarding_unlocked() {
                    self.on_locked(tx);
                } else if matches!(self.onboarding.step, Step::Done { kit: Some(_), .. }) {
                    self.begin_recovery();
                } else {
                    self.open_vault(tx);
                }
                tx.animated();
                return true;
            }
            if let Some(next) = moment::PHASES.get(phase) {
                tx.wake_after(Duration::from_secs_f64(next - age));
            }
            if phase != self.onboarding.phase {
                self.onboarding.phase = phase;
                changed = true;
            }
        }
        if changed {
            tx.animated();
        }
        changed
    }

    /// Whether onboarding may hold a recovery kit or transition into the vault:
    /// requires an unlocked daemon status (or an uninitialized device whose
    /// setup just succeeded in this flow before the fresh `Status` arrived;
    /// offline fixture scenes have no daemon status).
    fn onboarding_unlocked(&self) -> bool {
        match &self.status {
            Some(status) => status.unlocked || (!status.initialized && self.onboarding.set_up_now),
            None => !self.daemon.is_live(),
        }
    }

    fn on_progress(&mut self, progress: Progress, now: f64, tx: &mut Tx) {
        let o = &mut self.onboarding;
        match progress {
            Progress::Stage(stage) => {
                if o.plan.contains(&stage) {
                    o.stage = Some(stage);
                }
            }
            Progress::DeviceName(name) => o.suggested_device = Some(name),
            // Not inferred from `device_ready`: a status refresh may already have set it.
            Progress::DeviceReady { set_up } => {
                o.set_up_now |= set_up;
                o.device_ready = true;
            }
            // A cancel is on its way; its result will say so.
            Progress::Paired { .. } if o.cancelled => {}
            Progress::Paired {
                vault,
                inviter,
                passphrase,
            } => {
                let inviter = inviter.name.unwrap_or_else(|| short(&inviter.id).into());
                o.pairing = Some(Pairing { vault, inviter });
                // Without a passphrase to choose, the vault arrives with the
                // reply, right behind this.
                if passphrase && o.step == Step::Working(Flow::Join) {
                    o.forget();
                    o.attempted = false;
                    o.step = Step::Passphrase;
                    o.blur();
                    o.passphrase.focused = true;
                }
            }
            Progress::Created(result) => match result {
                Ok(created) => {
                    if !self.onboarding_unlocked() {
                        if created.kit.is_some() {
                            self.recovery_lost = true;
                        }
                        drop(created);
                        self.on_locked(tx);
                        return;
                    }
                    self.done(Flow::Create, created.vault, None, created.kit, now);
                }
                Err(failure) => self.onboarding_failed(Flow::Create, failure),
            },
            Progress::Joined(result) => match result {
                Ok(vault) => {
                    if !self.onboarding_unlocked() {
                        self.on_locked(tx);
                        return;
                    }
                    let from = self.onboarding.pairing.take().map(|p| p.inviter);
                    self.done(Flow::Join, vault, from, None, now);
                }
                Err(failure) => self.onboarding_failed(Flow::Join, failure),
            },
        }
    }

    fn done(
        &mut self,
        flow: Flow,
        vault: VaultInfo,
        from: Option<String>,
        kit: Option<RecoveryKit>,
        now: f64,
    ) {
        let o = &mut self.onboarding;
        o.forget();
        o.code.clear();
        o.notice = None;
        o.device_ready = true;
        o.stage = None;
        o.step = Step::Done {
            flow,
            vault: vault.name,
            id: vault.id,
            from,
            kit,
        };
        o.done_at = Some(now);
        o.phase = 0;
    }

    /// A vault created from Devices: its recovery kit goes straight to the
    /// step that saves it, as a first vault's does, and the vault opens once
    /// it's saved.
    pub(crate) fn save_created(&mut self, created: worker::Created, now: f64) {
        self.screen = Screen::Onboarding;
        self.done(Flow::Create, created.vault, None, created.kit, now);
        self.begin_recovery();
    }

    fn open_vault(&mut self, tx: &mut Tx) {
        self.reset_onboarding(true);
        self.daemon.send(Job::Status);
        self.list();
        self.enter_vault(tx);
    }

    fn onboarding_failed(&mut self, flow: Flow, failure: Failure) {
        let o = &mut self.onboarding;
        o.forget();
        o.stage = None;
        o.pairing = None;
        let notice = if flow == Flow::Join && o.cancelled {
            Notice::new(Severity::Neutral, "Join cancelled. Nothing was saved.", "")
        } else {
            failure_notice(flow, &failure)
        };
        o.cancelled = false;
        o.set_up_now = false;
        o.notice = Some(notice);
        o.attempted = false;
        o.step = flow.step();
        o.blur();
        match flow {
            Flow::Join => o.code.focused = true,
            Flow::Create if o.needs_device() => o.passphrase.focused = true,
            Flow::Create => {}
        }
        // Setup may have finished before the failure: ask whether the device is set up now.
        self.daemon.send(Job::Status);
    }
}

/// What a failed request means for the person, from the daemon's message:
/// one calm line under the field.
fn failure_notice(flow: Flow, failure: &Failure) -> Notice {
    let message = failure.message.as_str();
    let (severity, line) = if message.contains(worker::ALREADY_SET_UP) {
        (
            Severity::Caution,
            "This device was set up meanwhile. Unlock it with the passphrase it was set up \
             with."
                .to_owned(),
        )
    } else if message.contains("no device is showing that code") {
        (
            Severity::Neutral,
            "No device is showing that code.".to_owned(),
        )
    } else if message.contains("already used") || message.contains("didn't match") {
        (
            Severity::Caution,
            "That code no longer works. Make a new one with Add device.".to_owned(),
        )
    } else if message.contains("from this device") {
        (
            Severity::Neutral,
            "That code is from this device. Type it on the other one.".to_owned(),
        )
    } else {
        let what = match flow {
            Flow::Create => "Couldn’t create the vault.",
            Flow::Join => "Couldn’t join.",
        };
        let detail = sentence(message);
        (
            Severity::Neutral,
            format!("{what} {detail}").trim_end().to_owned(),
        )
    };
    Notice::new(severity, line, "")
}

/// A message as a sentence: capitalised, with a full stop.
pub(crate) fn sentence(message: &str) -> String {
    let mut chars = message.trim().chars();
    let mut out: String = match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

fn short(id: &str) -> &str {
    &id[..id.len().min(8)]
}

/// Keys while onboarding, before the focused field: ⇧⌘Space opens the quick
/// panel rather than typing a space, and Escape goes back or cancels. True
/// when handled.
pub fn key(s: &mut App, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.panel_shortcut(ev, tx) {
        return true;
    }
    if ev.key != Key::Escape {
        return false;
    }
    match s.onboarding.step {
        Step::Create | Step::Join => s.onboarding_back(),
        Step::Working(Flow::Join) | Step::Passphrase if s.onboarding.can_cancel() => {
            s.cancel_join()
        }
        // The vault exists and its words show once: there is nothing to go
        // back to, so Escape does nothing here.
        Step::Recovery(_) => return true,
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength_asks_for_more_until_it_is_long_and_varied() {
        assert_eq!(strength(""), Strength::TooShort);
        assert_eq!(strength("hunter2"), Strength::TooShort);
        assert_eq!(strength("hunter22"), Strength::Weak);
        assert_eq!(strength("aaaaaaaaaaaaaaaaaaaaaaaa"), Strength::Weak);
        assert_eq!(strength("Hunter22-x"), Strength::Fair);
        assert_eq!(strength("correct horse battery staple"), Strength::Strong);
    }

    #[test]
    fn a_device_set_up_meanwhile_is_a_caution_not_a_failure() {
        let failure = Failure::new(worker::ALREADY_SET_UP);
        let notice = failure_notice(Flow::Create, &failure);
        assert_eq!(notice.severity, Severity::Caution);
        assert!(notice.title.starts_with("This device was set up meanwhile"));
    }

    #[test]
    fn a_code_is_four_words_split_like_the_cli_splits_them() {
        let mut o = Onboarding::new(Worker::offline());
        for (code, ok) in [
            ("violin garden tiger lamp", true),
            ("violin-garden-tiger-lamp", true),
            ("  violin  garden tiger lamp ", true),
            ("violin garden tiger", false),
            ("", false),
        ] {
            o.code = TextEdit::new(code);
            assert_eq!(o.code_ready(), ok, "{code:?}");
        }
    }
}
