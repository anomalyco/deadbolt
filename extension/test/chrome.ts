// A small stand-in for the chrome.* APIs the background uses, and a fake host,
// for testing the background classes without a browser.

import { HostError, type VaultBackend } from "../src/bg/backend"
import type { PageFacts, Status } from "../src/messages"
import type { Account, FormCard, FormIdentity, RequestBody as Request } from "../src/protocol"

export const ID = "jhocodkhpifjndffenppfmdkmiolngal"
export const MENU_URL = "chrome-extension://0123456789abcdef/menu.html"
export const SITE = "https://www.example.com"
export const POPUP_URL = `chrome-extension://${ID}/popup.html`

/** Web frames only: like Chrome, webNavigation doesn't report extension frames. */
export interface FrameInfo {
  url: string
  documentId: string
  parentFrameId?: number
  errorOccurred?: boolean
}

export interface FakeChrome {
  frames: Record<string, FrameInfo>
  delivered: Array<{ tabId: number; message: { type: string; [k: string]: unknown }; options: unknown }>
  /** What content scripts answer to db:fill. */
  fillAck: (message: unknown) => unknown
  /** What the content script in `documentId` answers to anything else; throwing is no content script there. */
  answer: (message: { type: string; [k: string]: unknown }, documentId: string) => unknown
  /** What the top page's content script answers to db:probe: by default, a signed-in page that shows the account. */
  facts: Partial<PageFacts> | ((documentId: string) => Partial<PageFacts> | null)
  badges: Record<number, string>
  popups: number[]
  session: Record<string, unknown>
  local: Record<string, unknown>
  tabs: Record<number, { active: boolean; windowId: number; discarded?: boolean; status?: string; incognito?: boolean }>
  windows: Record<number, { state?: string; focused?: boolean }>
  updatedTabs: Array<{ tabId: number; update: { active?: boolean } }>
  updatedWindows: Array<{ windowId: number; update: { focused?: boolean; state?: string } }>
  /** chrome.tabs.onUpdated listeners, and the browser saying a tab changed. */
  tabListeners: Array<(tabId: number, change: { status?: string }) => void>
  tabUpdated: (tabId: number, change: { status?: string }) => void
  /** What a tab's probe answers, frame by frame, in place of `needsScript`: none is a top document no script runs in (a PDF viewer). */
  probes?: (tabId: number) => Array<{ documentId: string; frameId: number; result: boolean }>
  /** What chrome.tabs.query was asked. */
  queries: unknown[]
  /** Every chrome.scripting.executeScript: a probe (its `func`'s args) or files, and where. */
  injected: Array<{ tabId: number; allFrames?: boolean; documentIds?: string[]; files?: string[]; probe?: unknown[] }>
  /** The documents of a tab whose probe says they need a content script (bg/reinject.ts); throwing is a tab that can't be scripted. */
  needsScript: (tabId: number) => string[]
  /** Injecting files fails (the documents went meanwhile). */
  injectFails?: boolean
  /** Tabs reloaded with chrome.tabs.reload. */
  reloadedTabs: number[]
  /** Everything sent with chrome.runtime.sendMessage, and what it's answered with (undefined: nobody listens). */
  sent: unknown[]
  runtimeAnswer: (message: unknown) => unknown
  /** chrome.runtime.onMessage listeners; `deliver` calls them as Chrome would. */
  listeners: Array<(message: unknown, sender: chrome.runtime.MessageSender, respond: (reply: unknown) => void) => unknown>
  /** URLs opened with chrome.tabs.create. */
  opened: string[]
  /** chrome.runtime.onInstalled listeners. */
  installedListeners: Array<(details: { reason: string }) => void>
  /** chrome.runtime.onUpdateAvailable listeners (a Chrome Web Store install). */
  updateListeners: Array<(details: { version: string }) => void>
  /** How many times chrome.runtime.reload ran. */
  reloads: number
  /** This build's manifest version. */
  version: string
  /** The store's `update_url` in this build's manifest: a packed install when set (a dev build has none). */
  updateUrl?: string
  /** IndexedDB, as the fake indexedDB keeps it: database, then object store, then key. */
  idb: Record<string, Record<string, Record<string, unknown>>>
}

/** A message to the extension from `sender`, answered by the first listener that responds (null if none does). */
export function deliver(fake: FakeChrome, message: unknown, sender: chrome.runtime.MessageSender): Promise<unknown> {
  return new Promise((resolve) => {
    let waiting = false
    for (const l of fake.listeners) if (l(message, sender, resolve) === true) waiting = true
    if (!waiting) setTimeout(() => resolve(null), 0)
  })
}

/** Lets pending promises and zero-delay timers run. */
export async function settle(rounds = 10) {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setTimeout(r, 0))
}

export function installChrome(): FakeChrome {
  const fake: FakeChrome = {
    frames: { "1:0": { url: "https://www.example.com/login", documentId: "top-doc", parentFrameId: -1 } },
    delivered: [],
    fillAck: () => ({ filled: ["email", "password"] }),
    // Every field may be filled.
    answer: (message, documentId) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["username", "email", "phone", "password", "otp"] }
      if (message.type === "db:probe") {
        const facts = typeof fake.facts === "function" ? fake.facts(documentId) : fake.facts
        return facts && { ...NO_FACTS, ...facts }
      }
      return true
    },
    facts: { account: true },
    badges: {},
    popups: [],
    session: {},
    local: {},
    tabs: { 1: { active: true, windowId: 7 } },
    windows: { 7: { state: "normal", focused: true } },
    updatedTabs: [],
    updatedWindows: [],
    queries: [],
    tabListeners: [],
    tabUpdated: (tabId, change) => {
      if (fake.tabs[tabId] && change.status) fake.tabs[tabId].status = change.status
      for (const l of [...fake.tabListeners]) l(tabId, change)
    },
    injected: [],
    needsScript: () => [],
    reloadedTabs: [],
    sent: [],
    runtimeAnswer: () => undefined,
    listeners: [],
    opened: [],
    installedListeners: [],
    updateListeners: [],
    reloads: 0,
    version: "1.0.0",
    idb: {},
  }
  ;(globalThis as unknown as { indexedDB: unknown }).indexedDB = fakeIndexedDB(fake)
  ;(globalThis as unknown as { chrome: unknown }).chrome = {
    runtime: {
      id: ID,
      getURL: (path: string) => `chrome-extension://${ID}/${path}`,
      sendMessage: async (message: unknown) => {
        fake.sent.push(message)
        return fake.runtimeAnswer(message)
      },
      onMessage: { addListener: (l: FakeChrome["listeners"][number]) => void fake.listeners.push(l) },
      onInstalled: { addListener: (l: (details: { reason: string }) => void) => void fake.installedListeners.push(l) },
      onUpdateAvailable: { addListener: (l: (details: { version: string }) => void) => void fake.updateListeners.push(l) },
      // Chromium wipes an extension's session storage when it unloads it to reload: a guard has to live elsewhere.
      reload: () => {
        fake.reloads++
        for (const k of Object.keys(fake.session)) delete fake.session[k]
      },
      getManifest: () => ({ version: fake.version, ...(fake.updateUrl ? { update_url: fake.updateUrl } : {}) }),
    },
    webNavigation: {
      getFrame: async ({ tabId, frameId }: { tabId: number; frameId: number }) => fake.frames[`${tabId}:${frameId}`] ?? null,
      getAllFrames: async ({ tabId }: { tabId: number }) =>
        Object.entries(fake.frames)
          .filter(([key]) => key.startsWith(`${tabId}:`))
          .map(([key, f]) => ({ frameId: Number(key.split(":")[1]), parentFrameId: f.parentFrameId ?? -1, url: f.url, documentId: f.documentId, errorOccurred: f.errorOccurred })),
    },
    tabs: {
      sendMessage: async (tabId: number, message: { type: string }, options: { documentId: string }) => {
        fake.delivered.push({ tabId, message, options })
        return message.type === "db:fill" ? fake.fillAck(message) : fake.answer(message, options.documentId)
      },
      get: async (tabId: number) => ({ id: tabId, ...fake.tabs[tabId] }),
      query: async (query: { active?: boolean } = {}) => {
        fake.queries.push(query)
        return Object.entries(fake.tabs)
          .filter(([, tab]) => !query.active || tab.active)
          .map(([id, tab]) => ({ id: Number(id), ...tab }))
      },
      update: async (tabId: number, update: { active?: boolean }) => {
        fake.updatedTabs.push({ tabId, update })
        const tab = fake.tabs[tabId]
        if (!tab) throw new Error(`No tab with id: ${tabId}`)
        if (update.active === true) {
          for (const [, other] of Object.entries(fake.tabs)) {
            if (other.windowId === tab.windowId) other.active = false
          }
          tab.active = true
        } else if (update.active === false) {
          tab.active = false
        }
        return { id: tabId, ...tab }
      },
      create: async ({ url }: { url: string }) => void fake.opened.push(url),
      reload: async (tabId: number) => void fake.reloadedTabs.push(tabId),
      onUpdated: {
        addListener: (l: (tabId: number, change: { status?: string }) => void) => void fake.tabListeners.push(l),
        removeListener: (l: (tabId: number, change: { status?: string }) => void) => void (fake.tabListeners = fake.tabListeners.filter((x) => x !== l)),
      },
    },
    scripting: {
      executeScript: async ({ target, files, args }: { target: { tabId: number; allFrames?: boolean; documentIds?: string[] }; files?: string[]; args?: unknown[] }) => {
        fake.injected.push({ ...target, ...(files ? { files } : { probe: args }) })
        if (files) {
          if (fake.injectFails) throw new Error("No document with that id")
          return (target.documentIds ?? []).map((documentId) => ({ documentId, frameId: 0, result: undefined }))
        }
        if (fake.probes) return fake.probes(target.tabId)
        // The first is the top document; with none in need, the top document's live script answers for itself.
        const needs = fake.needsScript(target.tabId)
        return needs.length ? needs.map((documentId, frameId) => ({ documentId, frameId, result: true })) : [{ documentId: "live-doc", frameId: 0, result: false }]
      },
    },
    storage: {
      session: {
        get: async (key: string | string[] | null) =>
          key === null ? { ...fake.session } : Object.fromEntries((Array.isArray(key) ? key : [key]).filter((k) => k in fake.session).map((k) => [k, fake.session[k]])),
        set: async (items: Record<string, unknown>) => void Object.assign(fake.session, items),
        remove: async (key: string | string[]) => void (Array.isArray(key) ? key : [key]).forEach((k) => delete fake.session[k]),
      },
      local: {
        get: async (key: string | string[]) => Object.fromEntries((Array.isArray(key) ? key : [key]).filter((k) => k in fake.local).map((k) => [k, fake.local[k]])),
        set: async (items: Record<string, unknown>) => void Object.assign(fake.local, structuredClone(items)),
        remove: async (key: string | string[]) => void (Array.isArray(key) ? key : [key]).forEach((k) => delete fake.local[k]),
      },
    },
    windows: {
      get: async (windowId: number) => ({
        id: windowId,
        state: fake.windows[windowId]?.state ?? "normal",
        focused: fake.windows[windowId]?.focused ?? false,
      }),
      update: async (windowId: number, update: { focused?: boolean; state?: string }) => {
        fake.updatedWindows.push({ windowId, update })
        const win = (fake.windows[windowId] ??= { state: "normal" })
        if (update.state !== undefined) win.state = update.state
        if (update.focused !== undefined) win.focused = update.focused
        return { id: windowId, ...win }
      },
    },
    action: {
      setBadgeText: async ({ tabId, text }: { tabId: number; text: string }) => void (fake.badges[tabId] = text),
      setBadgeBackgroundColor: async () => {},
      openPopup: async ({ windowId }: { windowId: number }) => void fake.popups.push(windowId),
    },
  }
  return fake
}

/** Just enough IndexedDB for a key-value store: open (with its upgrade), get, put, delete and clear, answered asynchronously. */
function fakeIndexedDB(fake: FakeChrome) {
  const answer = <T>(result: () => T) => {
    const req = { result: undefined as T | undefined, error: null, onsuccess: null as null | (() => void), onerror: null as null | (() => void) }
    queueMicrotask(() => {
      req.result = result()
      req.onsuccess?.()
    })
    return req
  }
  return {
    open(name: string) {
      const req = {
        result: null as unknown,
        error: null as unknown,
        onupgradeneeded: null as null | (() => void),
        onsuccess: null as null | (() => void),
        onerror: null as null | (() => void),
      }
      queueMicrotask(() => {
        const fresh = !fake.idb[name]
        const stores = (fake.idb[name] ??= {})
        req.result = {
          createObjectStore: (store: string) => (stores[store] ??= {}),
          transaction: (store: string) => ({
            objectStore: () => {
              const map = (stores[store] ??= {})
              return {
                get: (key: string) => answer(() => structuredClone(map[key])),
                put: (value: unknown, key: string) => answer(() => ((map[key] = structuredClone(value)), key)),
                delete: (key: string) => answer(() => void delete map[key]),
                clear: () => answer(() => void Object.keys(map).forEach((k) => delete map[k])),
              }
            },
          }),
        }
        if (fresh) req.onupgradeneeded?.()
        req.onsuccess?.()
      })
      return req
    },
  }
}

/** A page that shows nothing either way. */
export const NO_FACTS: PageFacts = { loginForm: false, passwordEmpty: false, mfa: false, error: false, challenge: false, account: false, signOut: false, loginish: false }

export const ACCOUNTS: Account[] = [
  { ref: `${"a".repeat(64)}:${"1".repeat(32)}`, vault: "Personal", title: "Example", username: "alex@example.com", hasPassword: true, hasTotp: true, urls: [] },
  { ref: `${"a".repeat(64)}:${"2".repeat(32)}`, vault: "Work", title: "Example admin", username: "admin", hasPassword: true, hasTotp: false, urls: [] },
]

/** The vault's identity and card for forms: Home, and a Visa ending 4242 (which `forms` lists without its number). */
export const HOME_REF = `${"c".repeat(64)}:${"1".repeat(32)}`
export const VISA_REF = `${"c".repeat(64)}:${"3".repeat(32)}`
export const HOME_VALUES: Record<string, string> = {
  "given-name": "Alex", "family-name": "Mercer", email: "alex@example.com", phone: "+14155550123",
  "address-line1": "123 Main St", city: "Brooklyn", region: "NY", "postal-code": "11201", country: "US",
}
export const IDENTITIES: FormIdentity[] = [{ ref: HOME_REF, vault: "Personal", title: "Home", summary: "Alex Mercer · 123 Main St, Brooklyn", fields: Object.keys(HOME_VALUES) as FormIdentity["fields"] }]
export const CARDS: FormCard[] = [{ ref: VISA_REF, vault: "Personal", title: "Visa •••• 4242", brand: "Visa", last4: "4242", expiry: "2028-08", cardholder: "Alex Mercer", fields: ["number", "expiry", "cardholder", "brand"] }]

export interface FakeHost {
  host: VaultBackend
  requests: Request[]
  /** Each time the status was asked for again: "hello", or "reconnect" for a port that had gone. */
  asked: string[]
  setStatus(status: Status): void
  /** Holds the host's fill replies until the returned function is called. */
  holdFills(): () => void
}

/** A host with two saved logins: alex@example.com / "correct horse" (with a code) and admin / "hunter2". */
export function fakeHost(): FakeHost {
  const requests: Request[] = []
  const asked: string[] = []
  const listeners: Array<(s: Status) => void> = []
  let held: Promise<void> | null = null
  const host = {
    status: { state: "ready", version: "0.0.0" } as Status,
    capabilities: ["list", "fill", "check", "save", "generate", "forms", "save-form", "learn", "agent-login"],
    onChange: (l: (s: Status) => void) => void listeners.push(l),
    connect: async () => {},
    reconnectNow: async () => void asked.push("reconnect"),
    hello: async () => void asked.push("hello"),
    // Through `send` as it is when called, which a test may have replaced.
    unlockPrompt: () => host.send({ type: "unlock-prompt" }),
    send: async (req: Request) => {
      requests.push(req)
      switch (req.type) {
        case "list":
          return { type: "list", site: "example.com", accounts: ACCOUNTS }
        case "fill":
          await held
          return { type: "fill", username: "alex@example.com", password: "correct horse", totp: "492039" }
        case "check": {
          // Without a username, by password alone: "same" or nothing.
          if (req.username === undefined) return { type: "check", status: req.password === "hunter2" ? "same" : "new", matches: req.password === "hunter2" ? [ACCOUNTS[1].ref] : [] }
          const known = req.username === "admin" ? [ACCOUNTS[1].ref] : []
          const status = known.length ? (req.password === "hunter2" ? "same" : "update") : "new"
          return { type: "check", status, matches: known }
        }
        case "generate": {
          const n = requests.filter((r) => r.type === "generate").length
          return { type: "generate", password: `generated ${n}`, generated: `g${n}` }
        }
        // Fewer than twelve characters is weak here.
        case "generate-check":
          if ((req.maxLength ?? 99) < 12) throw new HostError("weak", "Only weak passwords fit.")
          return { type: "generate-check" }
        case "generate-keep":
        case "generate-drop":
          return { type: req.type }
        case "save":
          return { type: "save", ref: req.ref ?? "b", created: !req.ref }
        case "forms":
          return { type: "forms", canVerify: true, identities: IDENTITIES, cards: CARDS }
        case "fill-form": {
          await held
          const values = req.ref === HOME_REF ? HOME_VALUES : {}
          return { type: "fill-form", verified: false, values: Object.fromEntries(req.fields.filter((f) => f in values).map((f) => [f, values[f]])) }
        }
        case "save-form":
          return { type: "save-form", ref: req.ref ?? `${"d".repeat(64)}:${"9".repeat(32)}`, created: !req.ref }
        case "unlock-prompt":
          return { type: "unlock-prompt", app: false }
        case "login-report":
          return { type: "login-report" }
      }
      throw new Error("unexpected")
    },
  }
  return {
    host: host as unknown as VaultBackend,
    requests,
    asked,
    setStatus(status) {
      host.status = status
      for (const l of listeners) l(status)
    },
    holdFills() {
      let release = () => {}
      held = new Promise<void>((resolve) => (release = resolve))
      return () => {
        held = null
        release()
      }
    },
  }
}

/** A content script's message from the top frame of tab 1. */
export function pageSender(over: Partial<chrome.runtime.MessageSender> = {}): chrome.runtime.MessageSender {
  return {
    id: ID,
    tab: { id: 1, incognito: false } as chrome.tabs.Tab,
    frameId: 0,
    url: "https://www.example.com/login",
    origin: "https://www.example.com",
    documentId: "top-doc",
    ...over,
  }
}

/** The inline menu frame (frame 5) in tab 1. */
export function menuSender(over: Partial<chrome.runtime.MessageSender> = {}): chrome.runtime.MessageSender {
  return { id: ID, tab: { id: 1, incognito: false } as chrome.tabs.Tab, frameId: 5, url: MENU_URL, origin: "chrome-extension://0123456789abcdef", documentId: "menu-doc", ...over }
}
