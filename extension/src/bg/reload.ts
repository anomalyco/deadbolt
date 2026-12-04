// Reloading the extension after Deadbolt updates it.
//
// Two installs, two signals. An unpacked copy (a dev build, or the one
// `deadbolt browser install --extension-dir` registers) is replaced by
// `deadbolt update`; the daemon restarts, hello names the version in that
// directory's manifest, and the extension running the old one reloads to
// load the new files. A Chrome Web Store install is Chrome's to update: it
// runs the store's copy, never a directory on this machine, and
// `onUpdateAvailable` says when a new packed build is ready. Reloading then,
// while nothing waits on the user, is calmer than the browser's own reload
// at a moment it picks.
//
// Never while work waits on the user: a fill menu, a save offer, a passkey
// ceremony or a recording keeps the reload pending, and a short retry takes
// it once they close.
//
// One guard: the version a reload aimed at is kept in chrome.storage.local
// before reloading, so an extension whose manifest still says the old
// version (a different unpacked folder is loaded, say) never reloads twice
// for it. Local, not session: Chromium wipes an extension's
// chrome.storage.session when it unloads it for chrome.runtime.reload, which
// is exactly when the guard has to survive. And a build that is already what
// hello named clears the guard, so a rollback and a re-update can reload to
// that version again.

/** Where the version a reload last aimed at is kept. */
const LAST = "lastReloadedTo"

/** How soon to look again while a reload waits on work. */
export const RETRY_MS = 1_000

/** The parts of chrome.storage.local a reload uses. */
interface Store {
  get: (key: string) => Promise<Record<string, unknown>>
  set: (items: Record<string, unknown>) => Promise<void>
  remove: (key: string) => Promise<void>
}

export interface ReloadOptions {
  /** Whether a fill menu, save offer, passkey ceremony or recording is open. */
  busy: () => boolean
  beforeReload?: () => Promise<void>
  /** This build's manifest: its `version`, and the store's `update_url` when Chrome manages it. */
  manifest?: () => { version?: string; update_url?: string }
  /** Reloads the extension (chrome.runtime.reload). */
  reload?: () => void
  /** Where the last reload's target is kept across reloads. */
  store?: Store
  /** How soon to look again while work waits. */
  retryMs?: number
  /** Waits `fn` for `ms` (setTimeout). */
  later?: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>
}

export class Reloader {
  /** The version to reload for, kept until one happens. */
  private pending: string | undefined
  /**
   * The target this worker wrote the guard for and still owes a reload: a
   * ceremony that starts between the guard and the reload holds it, and the
   * guard then stands as written (see tick).
   */
  private armed: string | undefined
  private working = false
  private timer: ReturnType<typeof setTimeout> | undefined
  private beforeReload?: () => Promise<void>
  private busy: () => boolean
  private manifest: () => { version?: string; update_url?: string }
  private reload: () => void
  private store: Store
  private retryMs: number
  private later: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>

  constructor(options: ReloadOptions) {
    this.busy = options.busy
    this.beforeReload = options.beforeReload
    this.manifest = options.manifest ?? (() => chrome.runtime.getManifest())
    this.reload = options.reload ?? (() => chrome.runtime.reload())
    this.store = options.store ?? chrome.storage.local
    this.retryMs = options.retryMs ?? RETRY_MS
    this.later = options.later ?? ((fn, ms) => setTimeout(fn, ms))
  }

  listen() {
    // A packed install: Chrome has the update, and reloading loads it.
    chrome.runtime.onUpdateAvailable.addListener((details) => void this.available(details.version))
  }

  /**
   * hello's `extensionVersion`: the unpacked copy `deadbolt update` keeps
   * current. Only an unpacked copy reads it: a store install runs Chrome's
   * own, whose updates come from `onUpdateAvailable`.
   */
  async hello(extensionVersion?: string): Promise<void> {
    if (!extensionVersion) return
    const manifest = this.manifest()
    // A store install updates itself: its copy is Chrome's, never a directory here.
    if (manifest.update_url) return
    // Already this build (loaded by hand before the wait ended, say): nothing to
    // reload for, and no guard left to keep a later rollback and re-update from
    // reloading to this version again.
    if (manifest.version === extensionVersion) {
      this.pending = undefined
      this.armed = undefined
      await this.store.remove(LAST).catch(() => {})
      return
    }
    this.pending = extensionVersion
    await this.tick()
  }

  /** Chrome has a newer packed build (a store install): reload when nothing waits. */
  async available(version: unknown): Promise<void> {
    if (typeof version !== "string" || !version) return
    this.pending = version
    await this.tick()
  }

  /** Work ended (a ceremony or menu closed): reload now if one waits. */
  async idle(): Promise<void> {
    await this.tick()
  }

  /** What a reload last aimed at, if one did. */
  async reloadedTo(): Promise<string | undefined> {
    const got = await this.store.get(LAST)
    return typeof got?.[LAST] === "string" ? got[LAST] : undefined
  }

  private async tick(): Promise<void> {
    if (this.working) return
    const target = this.pending
    if (!target) return
    this.working = true
    if (this.timer !== undefined) clearTimeout(this.timer)
    this.timer = undefined
    try {
      // Aimed at before and still not it: nothing to reload to (another folder
      // is loaded). The worker that wrote the guard still owes its reload, so
      // it's the one exception.
      const aimed = (await this.reloadedTo().catch(() => undefined)) === target
      if (aimed && this.armed !== target) {
        if (this.pending === target) this.pending = undefined
        return
      }
      // hello or idle may have named another target while the guard was read.
      if (this.pending !== target) return
      // A ceremony may have started meanwhile: wait for it, and look again.
      if (this.busy()) {
        this.retry()
        return
      }
      // Before the reload, which ends this worker: the next one knows not to try
      // again. A guard that can't be written never reloads, or it could loop.
      if (!aimed) {
        try {
          await this.store.set({ [LAST]: target })
        } catch {
          // No guard, no reload: looking again a moment later, spaced, in case
          // the store came back (a failed write must not spin here).
          this.retry()
          return
        }
        this.armed = target
      }
      // A ceremony that started while the guard was written holds the reload:
      // the guard stands, and this worker still owes it (armed).
      if (this.pending !== target) return
      if (this.busy()) {
        this.retry()
        return
      }
      if (this.beforeReload) {
        let timeout: ReturnType<typeof setTimeout> | undefined
        try {
          await Promise.race([Promise.resolve().then(this.beforeReload), new Promise<void>((resolve) => { timeout = setTimeout(resolve, 500) })])
        } catch { /* A disconnected surface must not hold an update. */ }
        finally { clearTimeout(timeout) }
      }
      if (this.pending !== target) return
      if (this.busy()) { this.retry(); return }
      this.pending = undefined
      this.armed = undefined
      this.reload()
    } finally {
      this.working = false
      // Work ended between the checks above, or a new target arrived while one
      // was in flight: look again, once (a retry timer is left to its own).
      if (this.pending !== undefined && this.timer === undefined) void this.tick()
    }
  }

  /** Looks again `retryMs` from now, unless a look is already coming. */
  private retry() {
    if (this.timer === undefined) this.timer = this.later(() => void this.tick(), this.retryMs)
  }
}
