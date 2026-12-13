// When the extension's own vault locks by itself: after it's gone unused for
// the chosen minutes, when the computer locks, and always when the browser
// quits (its keys live only in the vault worker's memory). The setting is in
// chrome.storage.local; the last use in chrome.storage.session, so a service
// worker that slept still counts from it.

export const LOCK_KEY = "deadbolt.autoLock"
const LAST_USE_KEY = "deadbolt.lastUse"
const ALARM = "deadbolt-idle"

export interface AutoLock {
  /** Minutes unused before it locks; 0 only when the browser quits. */
  idleMinutes: number
  /** Lock when the computer locks or sleeps. */
  withSystem: boolean
}

export const DEFAULT_AUTO_LOCK: AutoLock = { idleMinutes: 15, withSystem: true }
/** The choices Settings offers. */
export const IDLE_CHOICES = [1, 5, 15, 60, 240, 0]

export function cleanAutoLock(raw: unknown): AutoLock {
  const value = (typeof raw === "object" && raw !== null ? raw : {}) as Partial<AutoLock>
  return {
    idleMinutes: IDLE_CHOICES.includes(value.idleMinutes as number) ? (value.idleMinutes as number) : DEFAULT_AUTO_LOCK.idleMinutes,
    withSystem: typeof value.withSystem === "boolean" ? value.withSystem : DEFAULT_AUTO_LOCK.withSystem,
  }
}

export async function readAutoLock(): Promise<AutoLock> {
  return cleanAutoLock((await chrome.storage.local.get(LOCK_KEY))[LOCK_KEY])
}

export async function writeAutoLock(setting: AutoLock): Promise<void> {
  await chrome.storage.local.set({ [LOCK_KEY]: cleanAutoLock(setting) })
}

/** Whether the vault, last used at `lastUse`, should lock at `now`. */
export function idleOver(setting: AutoLock, lastUse: number | undefined, now: number): boolean {
  if (setting.idleMinutes === 0 || lastUse === undefined) return false
  return now - lastUse >= setting.idleMinutes * 60_000
}

/** Locks the vault by the setting's rules. `lock` is the vault's. */
export class AutoLocker {
  constructor(private lock: () => Promise<void>) {}

  listen() {
    void chrome.alarms.create(ALARM, { periodInMinutes: 1 })
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === ALARM) void this.check()
    })
    chrome.idle.onStateChanged.addListener((state) => {
      if (state === "locked") void readAutoLock().then((s) => (s.withSystem ? this.lock() : undefined))
    })
  }

  /** Something used the vault now. */
  used() {
    void chrome.storage.session.set({ [LAST_USE_KEY]: Date.now() }).catch(() => {})
  }

  async check(now = Date.now()) {
    const [setting, stored] = await Promise.all([readAutoLock(), chrome.storage.session.get(LAST_USE_KEY)])
    if (idleOver(setting, stored[LAST_USE_KEY] as number | undefined, now)) await this.lock()
  }
}
