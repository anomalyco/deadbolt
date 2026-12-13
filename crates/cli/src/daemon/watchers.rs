//! `watch` subscriptions. Publishing marks what changed in each watcher's
//! pending set and wakes it; it never waits on a watcher. Each watcher's
//! connection drains its set after a short window, so bursts coalesce, and a
//! set that grows past [`MAX_PENDING`] collapses to one `resync`.
//!
//! The desktop app's main window watches as the app. `app-activate` marks
//! the most recent app watcher's set with `activate`; with none it reserves
//! [`STARTING`] for the app its caller now starts, so a second launch in that
//! window waits for that app instead of starting another.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deadbolt_core::VaultId;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::session::Changes;
use crate::lock;
use crate::protocol::{AskPrompt, BrowserLogin, Change};

/// How long a woken watcher gathers changes before sending them.
pub const COALESCE: Duration = Duration::from_millis(25);
/// How long one change may take to reach a watcher before it is dropped.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Most vaults a watcher holds as pending before it gets `resync` instead.
const MAX_PENDING: usize = 64;
/// How long a `no-app` reply holds the place of the app its caller starts.
pub const STARTING: Duration = Duration::from_secs(5);
/// Most sign-in steps a browser watcher holds before the oldest go.
const MAX_LOGINS: usize = 32;

#[derive(Default)]
pub struct Watchers {
    /// In the order they subscribed.
    list: Mutex<Vec<Arc<Watcher>>>,
    /// Set under `list`'s lock, so a late subscriber still hears `stopping`.
    stopped: AtomicBool,
    /// Until when an app being started holds its place; cleared, under
    /// `list`'s lock, when an app watcher subscribes.
    starting: Mutex<Option<Instant>>,
    /// Woken when an app watcher subscribes.
    attached: Notify,
    /// Woken when a browser watcher subscribes.
    browsers: Notify,
    /// The last browser watcher's `conn`.
    conns: AtomicU64,
}

#[derive(Default)]
struct Watcher {
    /// The desktop app's main window.
    app: bool,
    /// A browser agents' sign-ins can reach (`browser-watch`).
    browser: Option<Browser>,
    pending: Mutex<Pending>,
    wake: Notify,
}

/// A browser watcher: its connection's number, which a sign-in pins, and
/// the enrolled profile it watches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Browser {
    pub conn: u64,
    pub profile: [u8; 32],
}

/// What a watcher hasn't been told yet.
#[derive(Debug, Default)]
struct Pending {
    /// The store locked since the last drain.
    locked: bool,
    /// The store unlocked after the last lock.
    unlocked: bool,
    vaults: bool,
    items: BTreeSet<VaultId>,
    devices: BTreeSet<VaultId>,
    /// New Activity entries were stored.
    activity: bool,
    /// Password health memo or breach-check state changed.
    health: bool,
    /// Whether an update is available changed.
    update: bool,
    /// The computer's screen unlocked.
    screen_unlocked: bool,
    resync: bool,
    stopping: bool,
    /// Another launch asked for the window, with the latest token.
    activate: Option<Option<String>>,
    /// Only for an app watcher: a pending `deadbolt ask` prompt.
    ask: Option<AskPrompt>,
    /// Only for an app watcher: a pending `ask` ended.
    ask_gone: Option<String>,
    /// Only for a browser watcher: steps of agents' sign-ins, in order.
    logins: Vec<BrowserLogin>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        !(self.locked
            || self.unlocked
            || self.vaults
            || self.activity
            || self.health
            || self.update
            || self.screen_unlocked
            || self.resync
            || self.stopping)
            && self.items.is_empty()
            && self.devices.is_empty()
            && self.activate.is_none()
            && self.ask.is_none()
            && self.ask_gone.is_none()
            && self.logins.is_empty()
    }

    fn changed(&mut self, changes: &Changes) {
        self.vaults |= changes.vaults;
        self.items.extend(&changes.items);
        self.devices.extend(&changes.devices);
        if self.items.len() + self.devices.len() > MAX_PENDING {
            self.resync = true;
            self.vaults = false;
            self.items.clear();
            self.devices.clear();
        }
    }

    /// Everything pending, in order, leaving it empty.
    fn take(&mut self) -> Vec<Change> {
        let pending = std::mem::take(self);
        let mut out = Vec::new();
        if pending.resync {
            out.push(Change::Resync);
        } else {
            if pending.locked {
                out.push(Change::Locked);
            }
            if pending.unlocked {
                out.push(Change::Unlocked);
            }
            if pending.vaults {
                out.push(Change::Vaults);
            }
            out.extend(pending.devices.iter().map(|v| Change::Devices {
                vault: v.to_string(),
            }));
            out.extend(pending.items.iter().map(|v| Change::Items {
                vault: v.to_string(),
            }));
            if pending.activity {
                out.push(Change::Activity);
            }
            if pending.health {
                out.push(Change::Health);
            }
            if pending.update {
                out.push(Change::Update);
            }
            if pending.screen_unlocked {
                out.push(Change::ScreenUnlocked);
            }
        }
        if let Some(token) = pending.activate {
            out.push(Change::Activate { token });
        }
        if let Some(id) = pending.ask_gone {
            out.push(Change::AskGone { id });
        }
        if let Some(prompt) = pending.ask {
            out.push(Change::Ask {
                prompt: Box::new(prompt),
            });
        }
        out.extend(
            pending
                .logins
                .into_iter()
                .map(|login| Change::BrowserLogin { login }),
        );
        if pending.stopping {
            out.push(Change::Stopping);
        }
        out
    }
}

impl Watchers {
    /// A new watcher; `app` for the desktop app's main window.
    pub fn subscribe(&self, app: bool) -> Subscription<'_> {
        let watcher = Arc::new(Watcher {
            app,
            ..Watcher::default()
        });
        let mut list = lock(&self.list);
        if self.stopped.load(Ordering::SeqCst) {
            lock(&watcher.pending).stopping = true;
            watcher.wake.notify_one();
        }
        list.push(watcher.clone());
        if app {
            *lock(&self.starting) = None;
        }
        drop(list);
        if app {
            self.attached.notify_waiters();
        }
        Subscription {
            watchers: self,
            watcher,
        }
    }

    /// A browser watcher for an enrolled `profile`, with a `conn` of its own.
    pub fn subscribe_browser(&self, profile: [u8; 32]) -> Subscription<'_> {
        let conn = self.conns.fetch_add(1, Ordering::SeqCst) + 1;
        let watcher = Arc::new(Watcher {
            browser: Some(Browser { conn, profile }),
            ..Watcher::default()
        });
        let mut list = lock(&self.list);
        if self.stopped.load(Ordering::SeqCst) {
            lock(&watcher.pending).stopping = true;
            watcher.wake.notify_one();
        }
        list.push(watcher.clone());
        drop(list);
        self.browsers.notify_waiters();
        Subscription {
            watchers: self,
            watcher,
        }
    }

    /// The browser watchers now.
    pub fn browsers(&self) -> Vec<Browser> {
        lock(&self.list).iter().filter_map(|w| w.browser).collect()
    }

    /// Ends every `browser-watch` subscription for a forgotten profile hex id.
    pub fn drop_browser_profile(&self, id_hex: &str) {
        let mut list = lock(&self.list);
        list.retain(|w| {
            let drop_it = w
                .browser
                .is_some_and(|b| deadbolt_engine::hex(&b.profile) == id_hex);
            if drop_it {
                lock(&w.pending).stopping = true;
                w.wake.notify_one();
            }
            !drop_it
        });
    }

    /// Waits up to `timeout` for a browser watcher (an extension waking up
    /// connects), true once there is one.
    pub async fn wait_for_browser(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let attached = self.browsers.notified();
            tokio::pin!(attached);
            attached.as_mut().enable();
            if lock(&self.list).iter().any(|w| w.browser.is_some()) {
                return true;
            }
            tokio::select! {
                () = &mut attached => {}
                () = tokio::time::sleep_until(deadline) => {
                    return lock(&self.list).iter().any(|w| w.browser.is_some());
                }
            }
        }
    }

    /// Sends each browser watcher (just `conn`'s, when named) the step
    /// `login` makes for it. How many it reached.
    pub fn send_login(&self, conn: Option<u64>, login: impl Fn(Browser) -> BrowserLogin) -> usize {
        let list = lock(&self.list);
        let mut sent = 0;
        for watcher in list.iter() {
            let Some(browser) = watcher.browser else {
                continue;
            };
            if conn.is_some_and(|c| c != browser.conn) {
                continue;
            }
            let mut pending = lock(&watcher.pending);
            if pending.logins.len() >= MAX_LOGINS {
                // Drop an older preflight first so a pinned Go or Cancel is never evicted.
                let pos = pending
                    .logins
                    .iter()
                    .position(|l| {
                        matches!(
                            l,
                            BrowserLogin::Preflight { .. }
                                | BrowserLogin::PasswordProbe { .. }
                                | BrowserLogin::Focus { .. }
                        )
                    })
                    .unwrap_or(0);
                pending.logins.remove(pos);
            }
            pending.logins.push(login(browser));
            drop(pending);
            watcher.wake.notify_one();
            sent += 1;
        }
        sent
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        lock(&self.list).len()
    }

    fn publish(&self, mark: impl Fn(&mut Pending)) {
        mark_all(&lock(&self.list), mark);
    }

    pub fn changed(&self, changes: &Changes) {
        if !changes.is_empty() {
            self.publish(|p| p.changed(changes));
        }
    }

    pub fn locked(&self) {
        self.publish(|p| {
            // What changed before the lock is moot; clients refetch on unlock.
            *p = Pending {
                locked: true,
                resync: p.resync,
                update: p.update,
                stopping: p.stopping,
                activate: p.activate.take(),
                ask: p.ask.take(),
                ask_gone: p.ask_gone.take(),
                logins: std::mem::take(&mut p.logins),
                ..Pending::default()
            };
        });
    }

    pub fn unlocked(&self) {
        self.publish(|p| p.unlocked = true);
    }

    pub fn activity(&self) {
        self.publish(|p| p.activity = true);
    }

    pub fn health(&self) {
        self.publish(|p| p.health = true);
    }

    /// A setting changed. Settings are on `status`, so this is the change
    /// that already means "read the status again": every client refetches it.
    pub fn settings(&self) {
        self.publish(|p| p.update = true);
    }

    pub fn update(&self) {
        self.publish(|p| p.update = true);
    }

    pub fn screen_unlocked(&self) {
        self.publish(|p| p.screen_unlocked = true);
    }

    /// Asks the most recent app watcher to bring its window forward, true
    /// once asked. With none, an app being started (a reservation from an
    /// earlier call) is waited for until its reservation runs out; with no
    /// reservation either, this call takes one for the app its caller will
    /// start, and is false.
    pub async fn activate(&self, token: Option<String>) -> bool {
        loop {
            let attached = self.attached.notified();
            tokio::pin!(attached);
            // Before looking, so an app subscribing after the look still wakes it.
            attached.as_mut().enable();
            let until = {
                let list = lock(&self.list);
                if let Some(app) = list.iter().rev().find(|w| w.app) {
                    lock(&app.pending).activate = Some(token);
                    app.wake.notify_one();
                    return true;
                }
                let mut starting = lock(&self.starting);
                let now = Instant::now();
                match *starting {
                    Some(until) if until > now => until,
                    _ => {
                        *starting = Some(now + STARTING);
                        return false;
                    }
                }
            };
            // Woken by an app subscribing, or the reservation ran out: look again.
            tokio::select! {
                () = &mut attached => {}
                () = tokio::time::sleep_until(until) => {}
            }
        }
    }

    /// Sends a pending `ask` prompt to the most recent app watcher.
    /// Returns `true` if an app watcher is attached and received it.
    pub fn send_ask(&self, prompt: AskPrompt) -> bool {
        let list = lock(&self.list);
        if let Some(app) = list.iter().rev().find(|w| w.app) {
            let mut pending = lock(&app.pending);
            pending.ask_gone = None;
            pending.ask = Some(prompt);
            drop(pending);
            app.wake.notify_one();
            true
        } else {
            false
        }
    }

    /// Tells every app watcher that `id` is no longer pending.
    pub fn clear_ask(&self, id: String) {
        let list = lock(&self.list);
        for app in list.iter().filter(|w| w.app) {
            let mut pending = lock(&app.pending);
            if pending.ask.as_ref().is_some_and(|p| p.id == id) {
                pending.ask = None;
            }
            pending.ask_gone = Some(id.clone());
            drop(pending);
            app.wake.notify_one();
        }
    }

    /// Reserves the `STARTING` window for spawning `deadbolt-ui --ask-host`.
    /// Returns `true` if this caller should spawn it, or `false` if another
    /// launch is already in flight.
    pub fn try_reserve_app_start(&self) -> bool {
        let mut starting = lock(&self.starting);
        let now = Instant::now();
        if starting.is_some_and(|until| until > now) {
            return false;
        }
        *starting = Some(now + STARTING);
        true
    }

    /// Waits up to `timeout` for an app watcher to subscribe.
    pub async fn wait_for_app(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let attached = self.attached.notified();
            tokio::pin!(attached);
            attached.as_mut().enable();
            if lock(&self.list).iter().any(|w| w.app) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::select! {
                () = &mut attached => {}
                () = tokio::time::sleep_until(deadline) => return lock(&self.list).iter().any(|w| w.app),
            }
        }
    }

    pub fn stopping(&self) {
        let list = lock(&self.list);
        self.stopped.store(true, Ordering::SeqCst);
        mark_all(&list, |p| p.stopping = true);
    }
}

fn mark_all(list: &[Arc<Watcher>], mark: impl Fn(&mut Pending)) {
    for watcher in list {
        mark(&mut lock(&watcher.pending));
        watcher.wake.notify_one();
    }
}

/// One watcher, removed when dropped.
pub struct Subscription<'a> {
    watchers: &'a Watchers,
    watcher: Arc<Watcher>,
}

impl Subscription<'_> {
    /// Waits for changes, gathers them for [`COALESCE`] and returns them.
    /// Cancel-safe: the pending set, not the wake-up, says whether to send,
    /// and it is only taken at the end.
    pub async fn next(&self) -> Vec<Change> {
        loop {
            let idle = self.pending().is_empty();
            if idle {
                self.watcher.wake.notified().await;
                continue;
            }
            tokio::time::sleep(COALESCE).await;
            let changes = self.pending().take();
            if !changes.is_empty() {
                return changes;
            }
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        lock(&self.watcher.pending)
    }
}

impl Drop for Subscription<'_> {
    fn drop(&mut self) {
        lock(&self.watchers.list).retain(|w| !Arc::ptr_eq(w, &self.watcher));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(n: u8) -> VaultId {
        VaultId::from_bytes([n; 32])
    }

    fn items(vaults: impl IntoIterator<Item = u8>) -> Changes {
        Changes {
            items: vaults.into_iter().map(vault).collect(),
            ..Changes::default()
        }
    }

    #[test]
    fn bursts_coalesce_per_vault_and_a_lock_drops_what_came_before() {
        let watchers = Watchers::default();
        let sub = watchers.subscribe(false);
        let take = || sub.watcher.pending.lock().unwrap().take();
        for _ in 0..100 {
            watchers.changed(&items([1, 2]));
        }
        assert_eq!(
            take(),
            [
                Change::Items {
                    vault: vault(1).to_string()
                },
                Change::Items {
                    vault: vault(2).to_string()
                }
            ]
        );
        watchers.changed(&items([1]));
        watchers.locked();
        assert_eq!(take(), [Change::Locked]);
        watchers.locked();
        watchers.unlocked();
        watchers.changed(&items([3]));
        assert_eq!(
            take(),
            [
                Change::Locked,
                Change::Unlocked,
                Change::Items {
                    vault: vault(3).to_string()
                }
            ]
        );
        watchers.unlocked();
        watchers.locked();
        assert_eq!(take(), [Change::Locked]);
        watchers.stopping();
        assert_eq!(take(), [Change::Stopping]);
        assert!(take().is_empty());
        let late = watchers.subscribe(false);
        assert_eq!(
            late.watcher.pending.lock().unwrap().take(),
            [Change::Stopping]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_next_keeps_the_wake_up() {
        let watchers = Watchers::default();
        let sub = watchers.subscribe(false);
        watchers.changed(&items([1]));
        // Cancelled mid-coalesce, after it took the wake-up.
        let cancelled = tokio::time::timeout(COALESCE / 2, sub.next()).await;
        assert!(cancelled.is_err());
        let changes = tokio::time::timeout(COALESCE * 2, sub.next()).await;
        assert_eq!(
            changes.ok(),
            Some(vec![Change::Items {
                vault: vault(1).to_string()
            }])
        );
        // Nothing pending: it waits.
        assert!(
            tokio::time::timeout(COALESCE * 4, sub.next())
                .await
                .is_err()
        );
    }

    #[test]
    fn a_settings_change_asks_for_the_status() {
        let watchers = Watchers::default();
        let sub = watchers.subscribe(false);
        watchers.settings();
        assert_eq!(sub.watcher.pending.lock().unwrap().take(), [Change::Update]);
    }

    #[test]
    fn a_watcher_that_falls_behind_gets_one_resync_and_unsubscribes_on_drop() {
        let watchers = Watchers::default();
        let sub = watchers.subscribe(false);
        for n in 0..=MAX_PENDING as u8 {
            watchers.changed(&items([n]));
        }
        watchers.changed(&items([1]));
        watchers.locked();
        watchers.stopping();
        let changes = sub.watcher.pending.lock().unwrap().take();
        assert_eq!(changes, [Change::Resync, Change::Stopping]);
        assert_eq!(watchers.len(), 1);
        drop(sub);
        assert_eq!(watchers.len(), 0);
    }

    fn activation(sub: &Subscription<'_>) -> Option<Option<String>> {
        sub.watcher.pending.lock().unwrap().activate.clone()
    }

    #[tokio::test(start_paused = true)]
    async fn activation_waits_out_a_reservation_then_takes_its_own() {
        let watchers = Arc::new(Watchers::default());
        let _other = watchers.subscribe(false);
        assert!(
            !watchers.activate(Some("a".into())).await,
            "no app: start one"
        );
        let start = Instant::now();
        // The app never watches: the second launch waits out the
        // reservation, then is told to start one, and holds its own.
        assert!(!watchers.activate(Some("b".into())).await);
        assert_eq!(start.elapsed(), STARTING);
        let third = tokio::spawn({
            let watchers = watchers.clone();
            async move { watchers.activate(Some("c".into())).await }
        });
        tokio::time::sleep(STARTING / 2).await;
        assert!(!third.is_finished());
        let app = watchers.subscribe(true);
        assert!(third.await.unwrap());
        assert_eq!(activation(&app), Some(Some("c".into())));
        assert_eq!(start.elapsed(), STARTING + STARTING / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_app_watching_clears_the_reservation_and_a_lock_keeps_its_activation() {
        let watchers = Watchers::default();
        assert!(!watchers.activate(None).await);
        let app = watchers.subscribe(true);
        drop(app);
        // That app quit: the next launch starts one straight away.
        let start = Instant::now();
        assert!(!watchers.activate(None).await);
        assert_eq!(start.elapsed(), Duration::ZERO);

        let app = watchers.subscribe(true);
        assert!(watchers.activate(Some("t".into())).await);
        watchers.locked();
        assert_eq!(
            app.pending().take(),
            [
                Change::Locked,
                Change::Activate {
                    token: Some("t".into())
                }
            ]
        );
    }
}
