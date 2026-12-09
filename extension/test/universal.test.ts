import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { HostError } from "../src/bg/backend"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UNLOCK_WAIT_MS } from "../src/bg/unlock"
import { UniversalSignIn } from "../src/bg/universal"
import type { Account, RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, menuSender, pageSender, settle, SITE, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome, host: FakeHost, universal: UniversalSignIn
let report: AuthReport
/** The background's storage listeners (the setting going off and on). */
let storageChanged: Array<(changes: Record<string, { newValue?: unknown }>, area: string) => void> = []
/** What the vault lists for each origin; the page's own site has one login unless a test says otherwise. */
let lists: Record<string, Account[]> = {}

/** A signed-out page with a login form, and a handed-out entry: the corner offer opens. */
const SIGNED_OUT: AuthReport = { loginForm: true, loginRoute: false, entry: false, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false, action: "login" }

beforeEach(() => {
  fake = installChrome()
  storageChanged = []
  Object.assign(chrome.storage, { onChanged: { addListener: (l: (typeof storageChanged)[number]) => void storageChanged.push(l) } })
  lists = {}
  fake.local[SIGNIN_SETTING] = true
  host = fakeHost()
  const send = host.host.send.bind(host.host)
  // One login saved for the page exactly: the corner offer has something to show.
  host.host.send = (async (req: RequestBody) =>
    req.type === "list" ? { type: "list", site: "example.com", accounts: lists[req.origin] ?? [{ ...ACCOUNTS[0], urls: [SITE] }] } : send(req)) as typeof host.host.send
  report = SIGNED_OUT
  fake.answer = (message) => (message.type === "db:auth-probe" ? report : true)
  const keys = new Passkeys(host.host)
  const providers = new ProviderChain(host.host, keys, new SignInWith(host.host))
  const autofill = new Autofill(host.host)
  universal = new UniversalSignIn(host.host, autofill, () => false, providers)
})

afterEach(() => {
  universal.unlocker.clear()
})

describe("what a reload waits for", () => {
  test("a passive offer never blocks reload", async () => {
    expect(universal.busy()).toBe(false)
    expect(await universal.check(pageSender())).toBeUndefined()
    expect(fake.delivered.some((d) => d.message.type === "db:signin-offer")).toBe(true)
    expect(universal.busy()).toBe(false)
    await universal.closeTab(1)
    expect(universal.busy()).toBe(false)
  })
})

/** Each corner offer delivered so far. */
const offers = () => fake.delivered.filter((d) => d.message.type === "db:signin-offer")
const lastToken = () => offers().at(-1)?.message.token as string
const closedMenus = () => fake.delivered.filter((d) => d.message.type === "db:close-menu").map((d) => d.message.token)
/** The top page at `url`, in document `doc`. */
const at = (url: string, doc = "top-doc") => {
  fake.frames["1:0"] = { ...fake.frames["1:0"], url, documentId: doc }
  return pageSender({ url, origin: new URL(url).origin, documentId: doc })
}
/** The offer's frame loads it, and its × puts it away. */
async function dismissLast() {
  const token = lastToken()
  expect(await universal.load(token, menuSender(), "https://www.example.com")).not.toBeNull()
  await universal.dismiss(token, menuSender())
  expect(closedMenus()).toContain(token)
}

describe("one offer per page load", () => {
  test("the × puts it away for this page load only, with no cooldown kept for the site", async () => {
    await universal.check(at(SITE + "/login"))
    expect(offers().length).toBe(1)
    await dismissLast()
    expect(universal.busy()).toBe(false)
    // The same page load asking again (its sign-in changed in place): nothing.
    await universal.check(at(SITE + "/login"), "changed")
    expect(offers().length).toBe(1)
    const all = await chrome.storage.session.get(null)
    expect(Object.keys(all).filter((key) => key.startsWith("signin-memory:"))).toEqual([])
    // Reloaded: the browser says so, and the new document is offered again at once.
    await universal.navigated(1)
    await universal.check(at(SITE + "/login", "top-doc-2"))
    expect(offers().length).toBe(2)
  })

  test("an app's move to another path or query is a new page; a #fragment or the same URL is not", async () => {
    await universal.check(at(SITE + "/login"))
    await dismissLast()
    // An in-page jump, reported or not: the same page.
    await universal.navigated(1, SITE + "/login#help")
    await universal.check(at(SITE + "/login#help"), "hash")
    await universal.check(at(SITE + "/login"), "same")
    expect(offers().length).toBe(1)
    // Another path, with no document loading: offered again.
    await universal.navigated(1, SITE + "/signin")
    await universal.check(at(SITE + "/signin"), "path")
    expect(offers().length).toBe(2)
    await dismissLast()
    // Another query, asked before the browser reports the move.
    await universal.check(at(SITE + "/signin?next=%2Fbilling"), "query")
    expect(offers().length).toBe(3)
  })

  test("a check that beats the browser's word of an app's move ends the page before it, and the move then leaves the new offer be", async () => {
    await universal.check(at(SITE + "/login"))
    const first = lastToken()
    await universal.check(at(SITE + "/signin"), "moved")
    expect(closedMenus()).toEqual([first])
    const second = lastToken()
    expect(second).not.toBe(first)
    await universal.navigated(1, SITE + "/signin")
    expect(closedMenus()).toEqual([first])
    expect(universal.owns(second)).toBe(true)
  })

  test("a page back from the back/forward cache keeps its document, and is offered again", async () => {
    await universal.check(at(SITE + "/login"))
    await dismissLast()
    await universal.check(at(SITE + "/login"), "again")
    expect(offers().length).toBe(1)
    // Back, then Forward: the browser commits the same document.
    await universal.navigated(1)
    await universal.check(at(SITE + "/login"), "restored")
    expect(offers().length).toBe(2)
  })

  test("a word from a document the tab no longer shows ends nothing", async () => {
    await universal.check(at(SITE + "/login", "top-doc-2"))
    const open = lastToken()
    fake.frames["1:0"].documentId = "top-doc-2"
    await universal.check(pageSender({ url: SITE + "/login", documentId: "old-doc" }), "late")
    expect(universal.owns(open)).toBe(true)
    expect(offers().length).toBe(1)
  })

  test("a closed tab keeps nothing", async () => {
    await universal.check(at(SITE + "/login"))
    const token = lastToken()
    universal.forgetTab(1)
    await Bun.sleep(0)
    expect(closedMenus()).toContain(token)
    expect(universal.busy()).toBe(false)
    // A tab with that id again starts afresh.
    await universal.check(at(SITE + "/login"))
    expect(offers().length).toBe(2)
  })

  test("closed in the page itself, its page load stays offered", async () => {
    await universal.check(at(SITE + "/login"))
    await universal.closeTab(1)
    await universal.check(at(SITE + "/login"), "again")
    expect(offers().length).toBe(1)
  })

  test("put away by a lock, the page load is offered again once unlocked", async () => {
    await universal.check(at(SITE + "/login"))
    host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
    await Bun.sleep(0)
    expect(universal.busy()).toBe(false)
    host.setStatus({ ...host.host.status, state: "ready" } as typeof host.host.status)
    await universal.check(at(SITE + "/login"), "unlocked")
    expect(offers().length).toBe(2)
  })

  test("locked while the offer was on its way, it's taken down again as it arrives, and offered once unlocked", async () => {
    const answer = fake.answer
    fake.answer = (message, doc) => {
      // The vault locks between the offer leaving and the page taking it.
      if (message.type === "db:signin-offer") host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
      return answer(message, doc)
    }
    await universal.check(at(SITE + "/login"))
    const token = lastToken()
    expect(closedMenus()).toContain(token)
    expect(universal.busy()).toBe(false)
    fake.answer = answer
    host.setStatus({ ...host.host.status, state: "ready" } as typeof host.host.status)
    await universal.check(at(SITE + "/login"), "unlocked")
    expect(offers().length).toBe(2)
  })

  test("put away by the setting going off, the page load is offered again once it's back on", async () => {
    const setting = (on: boolean) => {
      fake.local[SIGNIN_SETTING] = on
      for (const l of storageChanged) l({ [SIGNIN_SETTING]: { newValue: on } }, "local")
    }
    // An offer still open when the setting goes off: closed, and given back.
    await universal.check(at(SITE + "/login"))
    const open = lastToken()
    setting(false)
    await Bun.sleep(0)
    expect(closedMenus()).toContain(open)
    expect(universal.busy()).toBe(false)
    setting(true)
    await universal.check(at(SITE + "/login"), "on again")
    expect(offers().length).toBe(2)
    // One the person had already put away: the setting's going off forgets that too.
    await dismissLast()
    setting(false)
    setting(true)
    await universal.check(at(SITE + "/login"), "on once more")
    expect(offers().length).toBe(3)
  })
})

describe("a site's provider buttons", () => {
  const google: Account = { ...ACCOUNTS[0], ref: `${"b".repeat(64)}:${"1".repeat(32)}`, title: "Google", username: "alex@gmail.com", urls: ["https://accounts.google.com/signin/"] }
  const github: Account = { ...ACCOUNTS[0], ref: `${"b".repeat(64)}:${"2".repeat(32)}`, title: "GitHub", username: "alex-gh", urls: ["https://github.com/login"] }
  /** The titles the last offer lists. */
  const rows = async (origin = "https://www.example.com") => ((await universal.load(lastToken(), menuSender(), origin)) as { accounts: Account[] } | null)?.accounts.map((a) => a.title) ?? []

  beforeEach(() => {
    // Nothing saved for the site itself: only the person's provider accounts could be offered.
    lists = { "https://www.example.com": [], "https://login.example.com": [], "https://accounts.google.com": [google], "https://github.com": [github] }
  })

  test("are pinned for the site as first shown: a reload or a subdomain can't rotate through others", async () => {
    report = { ...SIGNED_OUT, providers: ["google"] }
    await universal.check(at(SITE + "/login"), undefined, true)
    expect(offers().length).toBe(1)
    expect(await rows()).toEqual(["Google"])
    // Reloaded, the page shows only GitHub's button: nothing is asked about it.
    await universal.navigated(1)
    report = { ...SIGNED_OUT, providers: ["github"] }
    await universal.check(at(SITE + "/login", "top-doc-2"), undefined, true)
    expect(offers().length).toBe(1)
    expect(host.requests.some((r) => r.type === "list" && r.origin === "https://github.com")).toBe(false)
    // Another subdomain of the same site, showing both: only the pinned one.
    await universal.navigated(1)
    report = { ...SIGNED_OUT, providers: ["github", "google"] }
    await universal.check(at("https://login.example.com/", "top-doc-3"), undefined, true)
    expect(offers().length).toBe(2)
    expect(await rows("https://login.example.com")).toEqual(["Google"])
  })

  test("a page that leaves out any of the buttons first shown gets none: it can't narrow them down one at a time", async () => {
    report = { ...SIGNED_OUT, providers: ["google", "github"] }
    await universal.check(at(SITE + "/login"), undefined, true)
    expect(await rows()).toEqual(["Google", "GitHub"])
    // The vault changed meanwhile: nothing listed before is cached.
    host.setStatus({ ...host.host.status })
    const githubLists = () => host.requests.filter((r) => r.type === "list" && r.origin === "https://github.com").length
    const before = githubLists()
    // Reloaded with only GitHub's button: nothing is asked about, and nothing is offered.
    await universal.navigated(1)
    report = { ...SIGNED_OUT, providers: ["github"] }
    await universal.check(at(SITE + "/login", "top-doc-2"), undefined, true)
    expect(githubLists()).toBe(before)
    expect(offers().length).toBe(1)
    // An app's move to another route showing only Google's: the same.
    report = { ...SIGNED_OUT, providers: ["google"] }
    await universal.check(at(SITE + "/signin", "top-doc-2"), undefined, true)
    expect(offers().length).toBe(1)
    // Both again: offered as before.
    await universal.navigated(1)
    report = { ...SIGNED_OUT, providers: ["google", "github"] }
    await universal.check(at(SITE + "/login", "top-doc-3"), undefined, true)
    expect(offers().length).toBe(2)
    expect(await rows()).toEqual(["Google", "GitHub"])
  })

  test("sign-ins remembered on a hundred subdomains never evict the site's pin", async () => {
    const real = Date.now
    let now = real()
    Date.now = () => now
    try {
      report = { ...SIGNED_OUT, providers: ["google"] }
      await universal.check(at(SITE + "/login"), undefined, true)
      expect(offers().length).toBe(1)
      // Six minutes on, the pin has four left; each subdomain's sign-in outlasts it.
      now += 6 * 60_000
      report = { ...SIGNED_OUT, signOut: true, providers: ["google"] }
      for (let i = 0; i < 105; i++) {
        await universal.navigated(1)
        await universal.check(at(`https://s${i}.example.com/`, `sub-${i}`), undefined, true)
      }
      expect(offers().length).toBe(1)
      const all = await chrome.storage.session.get(null)
      expect(Object.keys(all).filter((k) => k.startsWith("signin-memory:")).length).toBe(101)
      // Still pinned: a page showing only GitHub's button gets nothing.
      await universal.navigated(1)
      report = { ...SIGNED_OUT, providers: ["github"] }
      await universal.check(at(SITE + "/login", "top-doc-2"), undefined, true)
      expect(offers().length).toBe(1)
    } finally {
      Date.now = real
    }
  })

  test("another site has a pin of its own", async () => {
    report = { ...SIGNED_OUT, providers: ["google"] }
    await universal.check(at(SITE + "/login"), undefined, true)
    await universal.navigated(1)
    lists["https://www.other.test"] = []
    report = { ...SIGNED_OUT, providers: ["github"] }
    await universal.check(at("https://www.other.test/login", "top-doc-2"), undefined, true)
    expect(offers().length).toBe(2)
    expect(await rows("https://www.other.test")).toEqual(["GitHub"])
  })
})

test("Escape spends only this page load; navigation offers again without a cooldown", async () => {
  await universal.check(pageSender())
  await universal.navigated(1)
  await universal.check(pageSender())
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toHaveLength(2)
  const token = fake.delivered.filter((d) => d.message.type === "db:signin-offer").at(-1)!.message.token as string
  universal.closed(token, pageSender(), true)
  await settle()
  await universal.check(pageSender())
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toHaveLength(2)
  await universal.navigated(1)
  await universal.check(pageSender())
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toHaveLength(3)
})

test("locked login offers unlock once, reserves reload while prompting, then swaps in place", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  // Bind the extension frame to the owning page origin.
  expect(await universal.load(token, menuSender(), SITE)).toMatchObject({ kind: "status", universal: true, unlock: true })
  expect(universal.busy()).toBe(false)
  await universal.menuUnlock(token, menuSender())
  expect(universal.busy()).toBe(true)
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(universal.busy()).toBe(false)
  expect(fake.delivered.filter((d) => d.message.type === "db:menu-resumed")).toHaveLength(1)
  expect(await universal.load(token, menuSender(), SITE)).toMatchObject({ kind: "accounts", universal: true })
})

test("a locked ambiguous page stays quiet but gets a retry after unlock", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: false }
  await universal.check(pageSender())
  expect(fake.delivered.some((d) => d.message.type === "db:signin-offer")).toBe(false)
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(fake.delivered.some((d) => d.message.type === "db:signin-retry")).toBe(true)
})

test("provider-button rotation cannot probe a second provider during the turn", async () => {
  const listed: string[] = []
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected")
    listed.push(req.origin)
    return { type: "list", site: "app.test", accounts: [] }
  }) as typeof host.host.send
  report = { ...SIGNED_OUT, loginForm: false, entry: true, providers: ["google"] }
  await universal.check(pageSender(), "first", true)
  report = { ...report, providers: ["github"] }
  await universal.check(pageSender(), "second", true)
  expect(listed).toContain("https://accounts.google.com")
  expect(listed).not.toContain("https://github.com")
})

test("concurrent tabs cannot establish different provider enumeration turns", async () => {
  const listed: string[] = []
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected")
    listed.push(req.origin)
    return { type: "list", site: "app.test", accounts: [] }
  }) as typeof host.host.send
  fake.frames["2:0"] = { url: SITE, documentId: "other-doc" }
  fake.answer = (m, target) => m.type === "db:auth-probe"
    ? { ...SIGNED_OUT, loginForm: false, entry: true, providers: [target === "top-doc" ? "google" : "github"] }
    : true
  await Promise.all([
    universal.check(pageSender(), "first", true),
    universal.check(pageSender({ tab: { ...pageSender().tab!, id: 2 }, documentId: "other-doc" }), "second", true),
  ])
  expect(listed.includes("https://accounts.google.com") && listed.includes("https://github.com")).toBe(false)
})

test("a passive locked offer remains unlockable after the ready-account renewal window", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  const now = Date.now
  const at = now()
  Date.now = () => at + 61_000
  try {
    expect(await universal.load(token, menuSender(), SITE)).toMatchObject({ kind: "status", unlock: true })
    expect((await universal.menuUnlock(token, menuSender())).ok).toBe(true)
  } finally { Date.now = now }
})

test("an empty provider signal cannot spend the allowance before /login shows its SSO button", async () => {
  await universal.check(pageSender(), "home")
  await universal.navigated(1)
  report = { ...SIGNED_OUT, providers: ["google"] }
  const queried: string[] = []
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected")
    queried.push(req.origin)
    return { type: "list", site: "app.test", accounts: [] }
  }) as typeof host.host.send
  await universal.check(pageSender(), "login", true)
  expect(queried).toContain("https://accounts.google.com")
})

test("popup provider enumeration is disabled with Offer to sign in", async () => {
  fake.local[SIGNIN_SETTING] = false
  report = { ...SIGNED_OUT, providers: ["google"] }
  expect(await universal.popupProviderAccounts(1, SITE, [])).toEqual([])
  expect(fake.delivered.some((d) => d.message.type === "db:auth-probe")).toBe(false)
})

test.each([false, true])("unlock waits for fresh rows without an empty flash; explicit=%s", async (explicit) => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true, providers: ["google"] }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  await universal.load(token, menuSender(), SITE)
  if (explicit) await universal.menuUnlock(token, menuSender())
  let release!: () => void, entered!: () => void
  const blocked = new Promise<void>((resolve) => { release = resolve })
  const listing = new Promise<void>((resolve) => { entered = resolve })
  const queries: string[] = []
  // The button changed while locked: only the freshly observed provider may be enumerated.
  report = { ...SIGNED_OUT, loginRoute: true, providers: ["github"] }
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected")
    queries.push(req.origin)
    if (req.origin === SITE) { entered(); await blocked }
    return { type: "list", site: "app.test", accounts: req.origin === SITE ? [{ ...ACCOUNTS[0], urls: [SITE] }] : [] }
  }) as typeof host.host.send
  host.setStatus({ state: "ready", version: "1" })
  await listing
  let answered = false
  const loading = universal.load(token, menuSender(), SITE).then((reply) => { answered = true; return reply })
  await settle()
  expect(answered).toBe(false)
  release()
  expect(await loading).toMatchObject({ kind: "accounts", accounts: [{ ref: ACCOUNTS[0].ref }] })
  await settle()
  expect(queries).toContain("https://github.com")
  expect(queries).not.toContain("https://accounts.google.com")
  expect(fake.delivered.filter((d) => d.message.type === "db:menu-resumed")).toHaveLength(explicit ? 1 : 0)
})

test("popup Sign in uses saved site rows without probing provider accounts", async () => {
  const linked = { ...ACCOUNTS[0], hasPassword: false, urls: [SITE], signIn: { provider: "google", account: "alex@gmail.com" } }
  const queried: string[] = []
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected")
    queried.push(req.origin)
    return { type: "list", site: "example.com", accounts: [linked] }
  }) as typeof host.host.send
  report = { ...SIGNED_OUT, providers: ["google"] }
  expect((await universal.popupSignIn(1, linked.ref)).ok).toBe(true)
  expect(queried).toEqual([SITE])
})

test("popup Sign in reports a failed fresh list", async () => {
  host.host.send = (async () => { throw new HostError("locked", "Vault locked") }) as typeof host.host.send
  expect(await universal.popupSignIn(1, ACCOUNTS[0].ref)).toEqual({ ok: false, message: "Vault locked" })
})

test("a locked offer survives locked/started notifications and reconnecting during its unlock", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  await universal.load(token, menuSender(), SITE)
  // A started notification's hello can still report locked before unlock finishes.
  host.setStatus({ state: "locked" })
  expect(universal.owns(token)).toBe(true)
  expect(await universal.menuUnlock(token, menuSender())).toMatchObject({ ok: true })
  for (const state of ["connecting", "locked"] as const) {
    host.setStatus({ state })
    expect(universal.owns(token)).toBe(true)
    expect(universal.unlocker.pending?.token).toBe(token)
  }
  expect(fake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === token)).toBe(false)
  host.setStatus({ state: "ready", version: "1" })
  expect(await universal.load(token, menuSender(), SITE)).toMatchObject({ kind: "accounts", universal: true })
  await settle()
  expect(fake.delivered.filter((d) => d.message.type === "db:menu-resumed")).toHaveLength(1)
})

test("a new lock episode can offer unlock on the same site again", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const first = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  host.setStatus({ state: "locked" })
  await settle()
  expect(universal.owns(first)).toBe(false)
  await universal.check(pageSender())
  const offers = fake.delivered.filter((d) => d.message.type === "db:signin-offer")
  expect(offers).toHaveLength(2)
  expect(await universal.load(offers[1].message.token as string, menuSender(), SITE)).toMatchObject({ kind: "status", unlock: true })
})

test("a failed locked offer delivery does not spend the site's offer", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  fake.answer = (m) => m.type === "db:auth-probe" ? report : false
  await universal.check(pageSender())
  const first = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  expect(universal.owns(first)).toBe(false)
  fake.answer = (m) => m.type === "db:auth-probe" ? report : true
  await universal.check(pageSender())
  const offers = fake.delivered.filter((d) => d.message.type === "db:signin-offer")
  expect(offers).toHaveLength(2)
  expect(universal.owns(offers[1].message.token as string)).toBe(true)
})

test("closing an unprompted locked offer during disconnect preserves its ready retry", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  host.setStatus({ state: "connecting" })
  await settle()
  expect(universal.owns(token)).toBe(false)
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(fake.delivered.some((d) => d.message.type === "db:signin-retry")).toBe(true)
})

test("closing a locked corner offer or letting its unlock prompt expire clears busy()", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  await universal.load(token, menuSender(), SITE)
  expect(await universal.menuUnlock(token, menuSender())).toMatchObject({ ok: true })
  expect(universal.busy()).toBe(true)
  // Closing the menu via page Escape/focus clears the pending unlock wait.
  universal.closed(token, pageSender(), true)
  expect(universal.unlocker.pending).toBeNull()
  expect(universal.busy()).toBe(false)
  // An ignored/expired unlock prompt also drops out of busy() and disconnect protection.
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  host.setStatus({ state: "locked" })
  await universal.navigated(1)
  await universal.check(pageSender())
  const second = fake.delivered.filter((d) => d.message.type === "db:signin-offer").at(-1)!.message.token as string
  await universal.load(second, menuSender(), SITE)
  expect(await universal.menuUnlock(second, menuSender())).toMatchObject({ ok: true })
  universal.unlocker.pending!.at = Date.now() - UNLOCK_WAIT_MS - 1
  expect(universal.busy()).toBe(false)
  expect(universal.unlocker.pending).toBeNull()
})

test("a failed list RPC during locked-offer unlock closes cleanly without flashing empty accounts", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(pageSender())
  const token = fake.delivered.find((d) => d.message.type === "db:signin-offer")!.message.token as string
  host.host.send = (async () => { throw new HostError("disconnected", "busy") }) as typeof host.host.send
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(universal.owns(token)).toBe(false)
  expect(await universal.load(token, menuSender(), SITE)).toBeNull()
})

test.each(["open", "in-flight", "dismissed"])("a locked offer gives its page back when the setting goes off; %s", async (mode) => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  const setting = (on: boolean) => {
    fake.local[SIGNIN_SETTING] = on
    for (const listener of storageChanged) listener({ [SIGNIN_SETTING]: { newValue: on } }, "local")
  }
  const answer = fake.answer
  if (mode === "in-flight") fake.answer = (message, doc) => {
    if (message.type === "db:signin-offer") setting(false)
    return answer(message, doc)
  }
  await universal.check(pageSender())
  const first = lastToken()
  if (mode === "dismissed") {
    await universal.load(first, menuSender(), SITE)
    await universal.dismiss(first, menuSender())
  }
  if (mode !== "in-flight") setting(false)
  await settle()
  expect(universal.owns(first)).toBe(false)
  expect(closedMenus()).toContain(first)
  fake.answer = answer
  setting(true)
  await universal.check(pageSender())
  expect(offers()).toHaveLength(2)
  expect(await universal.load(lastToken(), menuSender(), SITE)).toMatchObject({ kind: "status", unlock: true })
})

test("a locked offer removed during delivery is closed on arrival and retries after unlock", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginRoute: true }
  const answer = fake.answer
  fake.answer = (message, doc) => {
    if (message.type === "db:signin-offer") host.setStatus({ state: "connecting" })
    return answer(message, doc)
  }
  await universal.check(pageSender())
  expect(universal.owns(lastToken())).toBe(false)
  expect(closedMenus()).toContain(lastToken())
  fake.answer = answer
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(fake.delivered.some((d) => d.message.type === "db:signin-retry")).toBe(true)
  await universal.check(pageSender())
  expect(offers()).toHaveLength(2)
})

test.each([["https://accounts.google.com", "https://google.com"], ["https://login.microsoftonline.com", "https://live.com"]])("a provider's own chooser offers saved first-party accounts without provider buttons: %s", async (origin, saved) => {
  lists[origin] = [{ ...ACCOUNTS[0], urls: [saved] }]
  report = { ...SIGNED_OUT, loginForm: false, loginRoute: true, entry: true, action: "chooser", providers: [] }
  await universal.check(at(origin + "/chooser"), "chooser", false)
  expect(offers()).toHaveLength(1)
  expect(await universal.load(lastToken(), menuSender(), origin)).toMatchObject({ kind: "accounts", accounts: [{ ref: ACCOUNTS[0].ref }] })
})

test.each(["https://www.icloud.com", "https://icloud.com"])("a first-party Apple page offers no Apple provider button: %s", async (origin) => {
  lists[origin] = []
  lists["https://appleid.apple.com"] = [{ ...ACCOUNTS[0], urls: ["https://icloud.com"] }]
  report = { ...SIGNED_OUT, providers: ["apple"] }
  await universal.check(at(origin))
  expect(offers()).toHaveLength(0)
})

test.each(["locked", "not-set-up", "not-installed", "disconnected"] as const)("while %s, check never asks content scripts to poll and wakes via push once ready", async (state) => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus(state === "disconnected" ? { state, message: "stopped" } : { state })
  report = { ...SIGNED_OUT, loginForm: false, loginRoute: false, entry: true }
  expect(await universal.check(at("https://news.ycombinator.com/item?id=1"), "https://news.ycombinator.com/item?id=1|entry")).toBeUndefined()
  host.setStatus({ state: "ready", version: "1" })
  await settle()
  expect(fake.delivered.some((d) => d.message.type === "db:signin-retry")).toBe(true)
})

test("a check during initial connecting wakes immediately when hello settles to locked with unlock-prompt", async () => {
  const cold = fakeHost()
  cold.host.status = { state: "connecting" }
  cold.host.capabilities.push("unlock-prompt")
  const u = new UniversalSignIn(cold.host, new Autofill(cold.host), () => false, new ProviderChain(cold.host, new Passkeys(cold.host), new SignInWith(cold.host)))
  report = { ...SIGNED_OUT, loginRoute: true }
  expect(await u.check(at(SITE + "/login"), SITE + "/login|path")).toBeUndefined()
  expect(offers()).toHaveLength(0)
  cold.setStatus({ state: "locked", touchId: true })
  await settle()
  expect(fake.delivered.some((d) => d.message.type === "db:signin-retry")).toBe(true)
  expect(await u.check(at(SITE + "/login"), SITE + "/login|path")).toBeUndefined()
  expect(offers()).toHaveLength(1)
})

test("locked non-login pages memoize negative probes across DOM mutations until navigation or unlock", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginForm: false, loginRoute: false, entry: true }
  const probes = () => fake.delivered.filter((d) => d.message.type === "db:auth-probe").length
  await universal.check(at("https://news.ycombinator.com/item?id=1"), "sig-1")
  expect(probes()).toBe(1)
  // Changing signals or #fragments on the same non-login page load do not re-probe 800 DOM controls.
  await universal.check(at("https://news.ycombinator.com/item?id=1"), "sig-2")
  await universal.check(at("https://news.ycombinator.com/item?id=1#up_42"), "sig-3")
  expect(probes()).toBe(1)
  // Navigating to /login probes immediately and offers Unlock Deadbolt.
  report = { ...SIGNED_OUT, loginRoute: true }
  await universal.check(at("https://news.ycombinator.com/login"), "sig-login")
  expect(probes()).toBe(2)
  expect(offers()).toHaveLength(1)
})

test("locked provider hosts offer Unlock Deadbolt only on their sign-in pages, never on public repos or product pages", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ state: "locked" })
  report = { ...SIGNED_OUT, loginForm: false, loginRoute: false, entry: true }
  await universal.check(at("https://github.com/anomalyco/deadbolt"), "gh-repo")
  await universal.check(at("https://www.amazon.com/dp/B08N5WRWNW"), "amz-dp")
  await universal.check(at("https://github.com/settings/security"), "gh-settings")
  expect(offers()).toHaveLength(0)
  await universal.navigated(1)
  await universal.check(at("https://github.com/login", "gh-login-doc"), "gh-login")
  expect(offers()).toHaveLength(1)
})

test("transient Turnstile or uncertainty never poisons the 10-minute nothing cache, even on the same signal key", async () => {
  const sigChallenge = SITE + "/login|login:1,path,provider,challenge"
  const sigClean = SITE + "/login|login:1,path,provider"
  // 1. Signal carries ,challenge while Turnstile runs, then clears 1s later.
  report = { ...SIGNED_OUT, challenge: true }
  expect(await universal.check(at(SITE + "/login"), sigChallenge, true)).toBe("retry")
  expect(offers()).toHaveLength(0)
  report = SIGNED_OUT
  expect(await universal.check(at(SITE + "/login"), sigClean, true)).toBeUndefined()
  expect(offers()).toHaveLength(1)

  // 2. Race where Turnstile mounts between signInSignal (clean key) and db:auth-probe: clean key is not poisoned.
  await universal.navigated(1)
  report = { ...SIGNED_OUT, challenge: true }
  expect(await universal.check(at(SITE + "/login", "top-doc-2"), sigClean, true)).toBe("retry")
  expect(offers()).toHaveLength(1)
  report = SIGNED_OUT
  expect(await universal.check(at(SITE + "/login", "top-doc-2"), sigClean, true)).toBeUndefined()
  expect(offers()).toHaveLength(2)

  // 3. Transient uncertain state also avoids poisoning nothing.
  await universal.navigated(1)
  report = { ...SIGNED_OUT, uncertain: true }
  expect(await universal.check(at(SITE + "/login", "top-doc-3"), sigClean, true)).toBeUndefined()
  expect(offers()).toHaveLength(2)
  report = SIGNED_OUT
  expect(await universal.check(at(SITE + "/login", "top-doc-3"), sigClean, true)).toBeUndefined()
  expect(offers()).toHaveLength(3)
})

test("providerOnly pages skip dead password rows while still offering provider sign-in, and offer password rows once an email entry exists", async () => {
  const google: Account = { ...ACCOUNTS[0], ref: `${"b".repeat(64)}:${"9".repeat(32)}`, title: "Google", username: "alex@gmail.com", urls: ["https://accounts.google.com/signin/"] }
  // Only a password login saved for SITE, no Google account: providerOnly page must NOT open a dead corner offer.
  lists = { [SITE]: [{ ...ACCOUNTS[0], urls: [SITE], hasPassword: true }], "https://accounts.google.com": [] }
  report = { ...SIGNED_OUT, loginForm: false, entry: true, providerOnly: true, providers: ["google"] }
  await universal.check(at(SITE + "/login"), SITE + "/login|path,provider", true)
  expect(offers()).toHaveLength(0)

  // Once "Continue with email" is present (providerOnly cleared), the password login is offered.
  report = { ...SIGNED_OUT, loginForm: false, entry: true, providers: ["google"] }
  await universal.check(at(SITE + "/login"), SITE + "/login|path,provider,entry", true)
  expect(offers()).toHaveLength(1)

  // On a true provider-only page where a Google account IS saved (plus a dual password+linked site item), only provider rows are offered.
  await universal.navigated(1)
  const dual: Account = { ...ACCOUNTS[0], urls: [SITE], hasPassword: true, hasTotp: true, signIn: { provider: "okta", account: "alex@acme.test" } }
  lists = { [SITE]: [dual], "https://accounts.google.com": [google] }
  host.setStatus({ ...host.host.status })
  report = { ...SIGNED_OUT, loginForm: false, entry: true, providerOnly: true, providers: ["google"] }
  await universal.check(at(SITE + "/login", "top-doc-2"), SITE + "/login|path,provider", true)
  expect(offers()).toHaveLength(2)
  const loaded = await universal.load(lastToken(), menuSender(), SITE)
  expect(loaded).toMatchObject({
    kind: "accounts",
    accounts: [
      { ref: dual.ref, hasPassword: false, hasTotp: false, signIn: { provider: "okta" } },
      { ref: google.ref, hasPassword: false, signIn: { provider: "google" } },
    ],
  })
})
