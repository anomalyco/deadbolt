import { beforeEach, describe, expect, spyOn, test } from "bun:test"
import { HostError } from "../src/bg/backend"
import { cleanFacts, judge } from "../src/bg/outcome"
import { cardPlan, cleanCard, identityPlan, NEVER_KEY, NOT_NOW_MS, Saver, type Trust } from "../src/bg/save"
import { provider } from "../src/signin"
import type { RequestBody } from "../src/protocol"
import { ACCOUNTS, CARDS, fakeHost, HOME_REF, HOME_VALUES, installChrome, menuSender, NO_FACTS, pageSender, SITE, VISA_REF, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome
let host: FakeHost
let saver: Saver

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  saver = new Saver(host.host, { capture: 60_000, offer: 60_000, reprobe: 5 })
})

const HOME = { url: "https://www.example.com/home", documentId: "home-doc" }

const signIn = async (username: string, password: string) => {
  await saver.capture(pageSender(), { username, password, title: "Sign in to Example" })
  fake.frames["1:0"] = HOME
  await saver.settled(pageSender(HOME))
}

const requests = (type: string) => host.requests.filter((r) => r.type === type)

describe("iCloud embedded Apple saves", () => {
  const top = "https://www.icloud.com"
  const auth = "https://idmsa.apple.com"
  const apple = () => pageSender({ frameId: 3, url: `${auth}/signin`, origin: auth, documentId: "apple-doc" })
  const cloud = () => pageSender({ url: `${top}/`, origin: top })
  const capture = () => saver.capture(apple(), { username: "new@example.com", password: "new-password", kind: "login", submission: 1 })
  beforeEach(() => {
    fake.frames = {
      "1:0": { url: `${top}/`, documentId: "top-doc", parentFrameId: -1 },
      "1:3": { url: `${auth}/signin`, documentId: "apple-doc", parentFrameId: 0 },
    }
  })

  test("a cold capture survives iCloud pushState, settles as Apple, and saves on its credential origin", async () => {
    const signedIn: unknown[] = []
    saver.signedIn = (tab, site) => { signedIn.push([tab, site]) }
    await capture()
    saver.navigated(1, `${top}/home`)
    expect(saver.username(1, "apple.com")).toBe("new@example.com")
    expect(saver.username(1, "icloud.com")).toBeUndefined()
    const held = hold("check")
    const settling = saver.settled(cloud())
    await waitFor(() => held.length === 1)
    saver.navigated(1, `${top}/mail`)
    held.shift()!()
    await settling
    expect(signedIn).toEqual([[1, "apple.com"]])
    expect(saver.username(1, "apple.com")).toBeUndefined()
    expect(requests("check")).toMatchObject([{ origin: auth }])
    expect(saver.pending(1)).toMatchObject({ site: "icloud.com", username: "new@example.com" })
    expect(fake.session["opened:icloud.com"]).toBeNumber()
    expect(fake.session["opened:apple.com"]).toBeUndefined()
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toMatchObject({ ok: true })
    expect(requests("save")).toMatchObject([{ origin: auth, entry: { url: `${auth}/signin`, password: "new-password" } }])
    expect(saver.busy()).toBe(false)
  })

  test("an already-saved password settles and immediately stops blocking reloads", async () => {
    await saver.capture(apple(), { username: "admin", password: "hunter2" })
    expect(saver.busy()).toBe(true)
    await saver.settled(cloud())
    expect(saver.pending(1)).toBeUndefined()
    expect(saver.busy()).toBe(false)
  })

  test("an Apple widget capture blocks a competing manual SSO offer on iCloud", async () => {
    await capture()
    const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: top }
    const account = { ...ACCOUNTS[0], urls: [auth] }
    expect(await saver.offerSignInLink(target, provider("apple"), [account], () => true)).toBe(false)
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.delivered.some((d) => d.message.type === "db:probe")).toBe(false)
  })

  test("a completed settle leaves no Apple origin guard on later top-page captures", async () => {
    await saver.capture(apple(), { username: "admin", password: "hunter2" })
    await saver.settled(cloud())
    expect(saver.busy()).toBe(false)
    const capturing = saver.capture(cloud(), { username: "cloud@example.com" })
    saver.navigated(1, "https://sub.icloud.com/")
    await capturing
    expect(saver.username(1, "icloud.com")).toBe("cloud@example.com")
    saver.forgetAll()
  })

  test.each(["https://sub.icloud.com/", "http://www.icloud.com/"])("leaving for %s and returning during capture revokes its ticket", async (url) => {
    saver.navigated(1, top)
    let release!: () => void, started!: () => void
    const waiting = new Promise<void>((resolve) => { release = resolve })
    const atStorage = new Promise<void>((resolve) => { started = resolve })
    const get = spyOn(chrome.storage.local, "get").mockImplementation((async () => {
      started()
      await waiting
      return { [NEVER_KEY]: [] }
    }) as typeof chrome.storage.local.get)
    const capturing = capture()
    try {
      await atStorage
      fake.frames["1:0"].url = url
      saver.navigated(1, url)
      fake.frames["1:0"].url = top
      saver.navigated(1, top)
      release()
      await capturing
      expect(saver.username(1, "apple.com")).toBeUndefined()
      expect(saver.busy()).toBe(false)
    } finally { release(); get.mockRestore(); await capturing }
  })

  test.each(["https://sub.icloud.com/", "http://www.icloud.com/"])("leaving for %s and returning during settle cannot resurrect the offer", async (url) => {
    const held = hold("check")
    await capture()
    const settling = saver.settled(cloud())
    await waitFor(() => held.length === 1)
    fake.frames["1:0"].url = url
    saver.navigated(1, url)
    fake.frames["1:0"].url = top
    saver.navigated(1, top)
    held.shift()!()
    await settling
    expect(saver.pending(1)).toBeUndefined()
    expect(saver.busy()).toBe(false)
  })

  test.each(["navigate", "lock"] as const)("a %s during the final heldBack lookup drops the offer instead of publishing it", async (event) => {
    await capture()
    let release!: () => void, hit!: () => void
    const waiting = new Promise<void>((resolve) => { release = resolve })
    const atNotNow = new Promise<void>((resolve) => { hit = resolve })
    const orig = chrome.storage.session.get.bind(chrome.storage.session)
    const spy = spyOn(chrome.storage.session, "get").mockImplementation((async (key?: unknown) => {
      if (key === "notNow" && requests("check").length === 1) {
        hit()
        await waiting
        return {}
      }
      return orig(key as string)
    }) as typeof chrome.storage.session.get)
    const settling = saver.settled(cloud())
    try {
      await atNotNow
      expect(requests("check")).toHaveLength(1)
      if (event === "navigate") {
        fake.frames["1:0"].url = "https://sub.icloud.com/"
        saver.navigated(1, "https://sub.icloud.com/")
      } else {
        host.setStatus({ state: "locked" })
      }
      release()
      await settling
      expect(saver.pending(1)).toBeUndefined()
      expect(saver.busy()).toBe(false)
    } finally { release(); spy.mockRestore(); await settling }
  })

  test.each(["icloud.com", "apple.com"])("Never for %s prevents capturing and offering", async (site) => {
    fake.local[NEVER_KEY] = [site]
    await capture()
    expect(saver.busy()).toBe(false)
    await saver.settled(cloud())
    expect(host.requests).toEqual([])
    expect(saver.pending(1)).toBeUndefined()
  })

  test.each(["icloud.com", "apple.com"])("Never for %s set after capture drops the password on settle", async (site) => {
    await capture()
    fake.local[NEVER_KEY] = [site]
    await saver.settled(cloud())
    expect(saver.busy()).toBe(false)
    expect(host.requests).toEqual([])
  })

  test("Never on the offer applies to the top site's popup setting", async () => {
    await capture()
    await saver.settled(cloud())
    expect(await saver.choose(1, saver.pending(1)!.id, "never")).toMatchObject({ ok: true })
    expect(await saver.savingOff(1)).toBe("icloud.com")
    expect(fake.local[NEVER_KEY]).toEqual(["icloud.com"])
    expect(saver.busy()).toBe(false)
  })

  test.each(["https://sub.icloud.com", "http://www.icloud.com", "https://evil.example"])("navigation to %s drops the capture and its username", async (url) => {
    await capture()
    saver.navigated(1, url)
    expect(saver.busy()).toBe(false)
    expect(saver.username(1, "apple.com")).toBeUndefined()
  })

  test("a pending offer checks the top page's trust again before saving", async () => {
    await capture()
    await saver.settled(cloud())
    const id = saver.pending(1)!.id
    fake.frames["1:0"].url = "https://sub.icloud.com"
    expect(await saver.choose(1, id, "save")).toMatchObject({ ok: false, gone: true })
    expect(requests("save")).toEqual([])
    expect(saver.busy()).toBe(false)
  })

  test("a failed username survives iCloud pushState but not an untrusted iCloud host", async () => {
    await capture()
    saver.failed(apple(), 1)
    saver.navigated(1, `${top}/home`)
    expect(saver.username(1, "apple.com")).toBe("new@example.com")
    saver.navigated(1, "https://sub.icloud.com/")
    expect(saver.username(1, "apple.com")).toBeUndefined()
    expect(saver.busy()).toBe(false)
  })

  test("an in-flight check cannot publish after the top page leaves the trusted hosts", async () => {
    const held = hold("check")
    await capture()
    const settling = saver.settled(cloud())
    await waitFor(() => held.length === 1)
    fake.frames["1:0"].url = "https://sub.icloud.com/"
    saver.navigated(1, "https://sub.icloud.com/")
    held.shift()!()
    await settling
    expect(saver.pending(1)).toBeUndefined()
    expect(saver.busy()).toBe(false)
  })

  test("same-site Apple endpoints around a hostile ancestor cannot capture a password", async () => {
    fake.frames["1:0"].url = "https://appstoreconnect.apple.com/"
    fake.frames["1:2"] = { url: "https://evil.example/", documentId: "evil-doc", parentFrameId: 0 }
    fake.frames["1:3"].parentFrameId = 2
    await capture()
    expect(saver.busy()).toBe(false)
    expect(saver.username(1, "apple.com")).toBeUndefined()
  })
})

/** Where offers showed by themselves: the save surface in a tab's page, or the popup over a window. */
const shown = () => [...fake.delivered.filter((d) => d.message.type === "db:surface").map((d) => `page:${d.tabId}`), ...fake.popups.map((w) => `popup:${w}`)]

/** Holds the host's replies to `type` until released, in order. */
function hold(type: RequestBody["type"]) {
  const held: Array<() => void> = []
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => {
    if (req.type === type) await new Promise<void>((resolve) => held.push(resolve))
    return send(req)
  }) as typeof host.host.send
  return held
}

async function waitFor(ok: () => boolean) {
  for (let i = 0; i < 100 && !ok(); i++) await Bun.sleep(1)
  expect(ok()).toBe(true)
}

describe("offers", () => {
  test("a cold top-frame capture survives immediate same-site pushState before its first await", async () => {
    const capturing = saver.capture(pageSender(), { username: "new@example.com", password: "new-password" })
    saver.navigated(1, HOME.url)
    await capturing
    expect(saver.username(1, "example.com")).toBe("new@example.com")
    saver.forgetAll()
  })

  test("a new login is offered in the toolbar, and in the page as Deadbolt's own surface", async () => {
    await signIn("new@example.com", "a new password")
    expect(saver.pending(1)).toMatchObject({ site: "example.com", username: "new@example.com", update: false })
    expect(saver.pending(1)?.id).toBeString()
    expect(fake.badges[1]).toBe("1")
    expect(shown()).toEqual(["page:1"])
    // The page's document got the question of what it shows and a token for the surface, nothing more;
    // the surface frame asks for the rest. Nothing was saved yet.
    expect(fake.delivered.map((d) => d.message.type)).toEqual(["db:probe", "db:surface"])
    expect(Object.keys(fake.delivered[1].message)).toEqual(["type", "token"])
    expect(fake.delivered.every((d) => (d.options as { documentId: string }).documentId === "home-doc")).toBe(true)
    expect(JSON.stringify(fake.delivered)).not.toContain("a new password")
    expect(host.requests.map((r) => r.type)).toEqual(["check"])
  })

  test("where the page doesn't take the surface, the popup opens, but never over another tab", async () => {
    fake.answer = (message) => (message.type === "db:probe" ? { ...NO_FACTS, account: true } : false)
    await signIn("new@example.com", "a new password")
    expect(fake.popups).toEqual([7])
    fake.popups = []
    fake.session = {}
    fake.tabs[1].active = false
    await signIn("other@example.com", "pw")
    expect(saver.pending(1)?.username).toBe("other@example.com")
    expect(fake.popups).toEqual([])
    expect(fake.badges[1]).toBe("1")
  })

  test("a capture that woke the worker still counts when the app moves on within its site", async () => {
    // The worker was asleep until this capture: it has no record of the tab's page.
    const held = hold("check")
    await saver.capture(pageSender(), { username: "new@example.com", password: "a new password" })
    fake.frames["1:0"] = HOME
    const settling = saver.settled(pageSender(HOME))
    await waitFor(() => held.length > 0)
    // The app moves on with history.pushState while the check is out: another
    // page of the same site, so the sign-in still counts.
    saver.navigated(1, "https://www.example.com/next")
    held.shift()!()
    await settling
    expect(saver.pending(1)).toMatchObject({ site: "example.com", username: "new@example.com" })
  })

  test("a rejected cross-site frame's capture doesn't seed the tab's site for the page's own sign-in", async () => {
    // The worker woke for a frame on another site, whose capture gets nothing:
    // that frame's site isn't the tab's page.
    const evil = pageSender({ frameId: 4, url: "https://evilpay.example.net/card", origin: "https://evilpay.example.net", documentId: "evil-doc" })
    await saver.capture(evil, { username: "planted@evilpay.example.net", password: "planted" })
    expect(host.requests).toEqual([])
    // The top page's own sign-in, then, still counts when the app moves on
    // within its site.
    const held = hold("check")
    await saver.capture(pageSender(), { username: "new@example.com", password: "a new password" })
    fake.frames["1:0"] = HOME
    const settling = saver.settled(pageSender(HOME))
    await waitFor(() => held.length > 0)
    saver.navigated(1, "https://www.example.com/next")
    held.shift()!()
    await settling
    expect(saver.pending(1)).toMatchObject({ site: "example.com", username: "new@example.com" })
  })

  test("a changed password is offered as an update; an unchanged one isn't offered", async () => {
    await signIn("admin", "changed")
    expect(saver.pending(1)?.update).toBe(true)
    await saver.choose(1, saver.pending(1)!.id, "later")
    await signIn("admin", "hunter2")
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1]).toBe("")
  })

  test("save only after the user says so, then the offer is gone", async () => {
    await signIn("new@example.com", "a new password")
    const { id } = saver.pending(1)!
    expect(await saver.choose(1, id, "save")).toEqual({ ok: true, message: "Saved to Deadbolt" })
    const save = requests("save")[0] as unknown as { entry: Record<string, string> }
    expect(save.entry).toEqual({ title: "Example", url: "https://www.example.com/login", username: "new@example.com", password: "a new password" })
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1]).toBe("")
    expect(await saver.choose(1, id, "save")).toEqual({ ok: false, message: "This offer has expired.", gone: true })
  })
})

describe("what a reload waits for", () => {
  test("a submitted login kept for an offer, a check being judged and the offer itself are busy", async () => {
    expect(saver.busy()).toBe(false)
    await saver.capture(pageSender(), { username: "alex@example.com", password: "correct horse" })
    expect(saver.busy()).toBe(true)
    // Judging the sign-in: the capture is let go, but the check is still on its way.
    const held = hold("check")
    fake.frames["1:0"] = HOME
    const settling = saver.settled(pageSender(HOME))
    await waitFor(() => held.length > 0)
    expect(saver.busy()).toBe(true)
    held.shift()!()
    await settling
    // The offer waits for an answer.
    expect(saver.pending(1)).toBeDefined()
    expect(saver.busy()).toBe(true)
    await saver.choose(1, saver.pending(1)!.id, "later")
    expect(saver.busy()).toBe(false)
  })
})

describe("answering an offer", () => {
  test("Save and Not now answer only the offer the popup showed", async () => {
    await signIn("new@example.com", "a new password")
    const shown = saver.pending(1)!.id
    // Another sign-in in the tab replaces it while the popup still shows the first.
    await signIn("admin", "changed")
    const waiting = saver.pending(1)!
    expect(waiting.id).not.toBe(shown)
    expect(await saver.choose(1, shown, "save")).toMatchObject({ ok: false, gone: true })
    expect(await saver.choose(1, shown, "later")).toMatchObject({ ok: false, gone: true })
    expect(requests("save")).toEqual([])
    expect(saver.pending(1)).toEqual(waiting)
    expect(await saver.choose(1, waiting.id, "save")).toEqual({ ok: true, message: "Password updated" })
    expect((requests("save")[0] as { entry: { username: string } }).entry.username).toBe("admin")
  })

  test("a second Save while the first is on its way saves nothing more", async () => {
    const saves = hold("save")
    await signIn("new@example.com", "a new password")
    const { id } = saver.pending(1)!
    const first = saver.choose(1, id, "save")
    await waitFor(() => saves.length === 1)
    expect(await saver.choose(1, id, "save")).toEqual({ ok: false, message: "Saving…" })
    expect(await saver.choose(1, id, "later")).toEqual({ ok: false, message: "Saving…" })
    saves[0]()
    expect(await first).toMatchObject({ ok: true })
    expect(requests("save")).toHaveLength(1)
  })

  test("a save that finishes after a newer offer arrived leaves the newer one", async () => {
    const saves = hold("save")
    await signIn("new@example.com", "a new password")
    const first = saver.choose(1, saver.pending(1)!.id, "save")
    await waitFor(() => saves.length === 1)
    await signIn("admin", "changed")
    const newer = saver.pending(1)!
    saves[0]()
    expect(await first).toMatchObject({ ok: true })
    expect(saver.pending(1)).toEqual(newer)
    expect(fake.badges[1]).toBe("1")
  })

  test("Save checks the tab is still on the offer's site", async () => {
    await signIn("new@example.com", "a new password")
    // The tab has moved on and the navigation event hasn't arrived yet.
    fake.frames["1:0"] = { url: "https://elsewhere.net/", documentId: "other" }
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toMatchObject({ ok: false, gone: true })
    expect(requests("save")).toEqual([])
  })
})

describe("a check that finishes late", () => {
  async function lateCheck(meanwhile: () => void) {
    const checks = hold("check")
    await saver.capture(pageSender(), { username: "new@example.com", password: "pw", title: "" })
    fake.frames["1:0"] = HOME
    const quiet = saver.settled(pageSender(HOME))
    await waitFor(() => checks.length === 1)
    meanwhile()
    checks[0]()
    await quiet
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1]).toBeUndefined()
    expect(shown()).toEqual([])
  }

  test("offers nothing once the tab is on another site", () =>
    lateCheck(() => {
      fake.frames["1:0"] = { url: "https://elsewhere.net/", documentId: "other" }
      saver.navigated(1, "https://elsewhere.net/")
    }))

  test("or went to another site and came back", () =>
    lateCheck(() => {
      saver.navigated(1, "https://www.example.com/home")
      saver.navigated(1, "https://elsewhere.net/")
      saver.navigated(1, "https://www.example.com/home")
    }))

  test("or before the navigation event arrives", () => lateCheck(() => void (fake.frames["1:0"] = { url: "https://elsewhere.net/", documentId: "other" })))

  test("or after Deadbolt locked, even once it's unlocked again", () =>
    lateCheck(() => {
      host.setStatus({ state: "locked" })
      host.setStatus({ state: "ready", version: "0" })
    }))

  test("or after the tab closed", () => lateCheck(() => saver.forgetTab(1)))

  test("a capture that lands after the tab left the site is dropped", async () => {
    const capture = saver.capture(pageSender(), { username: "new@example.com", password: "pw", title: "" })
    saver.navigated(1, "https://elsewhere.net/")
    await capture
    saver.navigated(1, "https://www.example.com/home")
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])
  })
})

describe("opening the popup by itself", () => {
  // A page can see focus leave it when the popup opens, so this is the one bit
  // a check can leak: at most once per site every ten minutes, across tabs.
  test("happens once per site every ten minutes, across tabs; other offers only badge", async () => {
    let now = 1_000_000
    saver = new Saver(host.host, { capture: 60_000, offer: 60_000 }, () => now)
    const signInOn = async (tabId: number, url: string) => {
      const tab = { id: tabId, incognito: false } as chrome.tabs.Tab
      const origin = new URL(url).origin
      fake.tabs[tabId] = { active: true, windowId: 7 }
      fake.frames[`${tabId}:0`] = { url, documentId: `login-${tabId}`, parentFrameId: -1 }
      await saver.capture(pageSender({ tab, url, origin, documentId: `login-${tabId}` }), { username: "new@example.com", password: "pw", title: "" })
      fake.frames[`${tabId}:0`] = { url: `${origin}/home`, documentId: `home-${tabId}`, parentFrameId: -1 }
      await saver.settled(pageSender({ tab, url: `${origin}/home`, origin, documentId: `home-${tabId}` }))
      expect(saver.pending(tabId)).toBeDefined()
    }

    await signInOn(1, "https://www.example.com/login")
    expect(shown()).toHaveLength(1)
    // Another tab on the same site (another subdomain too) a few minutes later: badge only.
    now += 4 * 60_000
    await signInOn(2, "https://app.example.com/login")
    expect(shown()).toHaveLength(1)
    expect(fake.badges[2]).toBe("1")
    // Another site has its own turn.
    await signInOn(3, "https://other.test/login")
    expect(shown()).toHaveLength(2)
    // Just under ten minutes after the first: still badge only.
    now += 6 * 60_000 - 1
    await signInOn(1, "https://www.example.com/login")
    expect(shown()).toHaveLength(2)
    // Ten minutes on, example.com gets its next turn.
    now += 1
    await signInOn(2, "https://app.example.com/login")
    expect(shown()).toHaveLength(3)
  })

  test("two tabs offering at once share one turn", async () => {
    saver = new Saver(host.host, { capture: 60_000, offer: 60_000 }, () => 5_000_000)
    fake.tabs[2] = { active: true, windowId: 8 }
    fake.frames["2:0"] = { url: "https://www.example.com/login", documentId: "other-login", parentFrameId: -1 }
    const tab2 = { id: 2, incognito: false } as chrome.tabs.Tab
    await saver.capture(pageSender(), { username: "a@example.com", password: "x", title: "" })
    await saver.capture(pageSender({ tab: tab2, documentId: "other-login" }), { username: "b@example.com", password: "y", title: "" })
    fake.frames["1:0"] = HOME
    fake.frames["2:0"] = { url: "https://www.example.com/home", documentId: "other-home" }
    await Promise.all([saver.settled(pageSender(HOME)), saver.settled(pageSender({ tab: tab2, url: "https://www.example.com/home", documentId: "other-home" }))])
    expect([saver.pending(1), saver.pending(2)].every(Boolean)).toBe(true)
    expect(shown()).toHaveLength(1)
  })

  // Otherwise a page could submit guesses until the popup opens: every
  // "same" before the first opening would be free.
  test("a check that says the login is already saved uses the turn too", async () => {
    await signIn("admin", "hunter2")
    expect(saver.pending(1)).toBeUndefined()
    await signIn("new@example.com", "a new password")
    expect(saver.pending(1)).toBeDefined()
    expect(fake.badges[1]).toBe("1")
    expect(shown()).toEqual([])
  })

  test("so does a rate-limited check", async () => {
    const send = host.host.send.bind(host.host)
    let limited = true
    host.host.send = (async (req: RequestBody) => {
      if (req.type === "check" && limited) {
        limited = false
        throw new HostError("rate_limited", "slow down")
      }
      return send(req)
    }) as typeof host.host.send
    await signIn("new@example.com", "first")
    expect(saver.pending(1)).toBeUndefined()
    await signIn("new@example.com", "second")
    expect(saver.pending(1)).toBeDefined()
    expect(shown()).toEqual([])
  })
})

describe("plaintext lifetime", () => {
  test("a capture expires on its own", async () => {
    saver = new Saver(host.host, { capture: 20, offer: 60_000 })
    await saver.capture(pageSender(), { username: "new@example.com", password: "x", title: "" })
    await Bun.sleep(40)
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(host.requests).toEqual([])
  })

  test("a username on its own doesn't keep an older password longer; a new password starts over", async () => {
    let now = 1_000_000
    saver = new Saver(host.host, { capture: 3 * 60_000, offer: 60_000 }, () => now)
    await saver.capture(pageSender(), { password: "old", title: "" })
    now += 2 * 60_000
    await saver.capture(pageSender(), { username: "new@example.com", title: "" })
    now += 90_000
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])

    await saver.capture(pageSender(), { username: "new@example.com", password: "old", title: "" })
    now += 2 * 60_000
    await saver.capture(pageSender(), { password: "fresh", title: "" })
    now += 90_000
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toMatchObject([{ username: "new@example.com", password: "fresh" }])
  })

  test("an offer, and the password in it, expires on its own", async () => {
    saver = new Saver(host.host, { capture: 60_000, offer: 20 })
    await signIn("new@example.com", "a new password")
    expect(saver.pending(1)).toBeDefined()
    await Bun.sleep(40)
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1]).toBe("")
  })

  test("locking drops captures and offers", async () => {
    await signIn("new@example.com", "a new password")
    await saver.capture(pageSender(), { username: "b@example.com", password: "y", title: "" })
    host.setStatus({ state: "locked" })
    expect(saver.pending(1)).toBeUndefined()
    host.setStatus({ state: "ready", version: "0" })
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)
  })

  test("another site's page drops the capture and the offer; the same site's keeps them", async () => {
    await signIn("new@example.com", "a new password")
    saver.navigated(1, "https://app.example.com/dashboard")
    expect(saver.pending(1)).toBeDefined()
    saver.navigated(1, "https://elsewhere.net/")
    expect(saver.pending(1)).toBeUndefined()
    await saver.capture(pageSender(), { username: "b@example.com", password: "y", title: "" })
    saver.navigated(1, "https://elsewhere.net/")
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)
  })
})

describe("new passwords", () => {
  const submit = async (fields: Record<string, string>, kind: string) => {
    await saver.capture(pageSender(), { ...fields, title: "Example", kind, roles: ["email", "password", "new-password"] })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
  }
  const on = (url: string, documentId: string) => pageSender({ url, origin: new URL(url).origin, documentId })

  test("a password goes to the origin it was submitted on, and is saved with that page; an email step's username carries across", async () => {
    // Email on one of the site's hosts, the generated password on another.
    await saver.capture(on("https://id.example.com/start", "id-doc"), { username: "new@example.com", title: "Example ID", kind: "login", roles: ["email"], submission: 1 })
    await saver.capture(on("https://accounts.example.com/signup", "accounts-doc"), { generated: "g4", title: "Create an account", kind: "signup", roles: ["new-password"], submission: 1 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([{ type: "check", origin: "https://accounts.example.com", username: "new@example.com", generated: "g4" }])
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(requests("save")[0]).toMatchObject({
      origin: "https://accounts.example.com",
      entry: { title: "example.com", url: "https://accounts.example.com/signup", username: "new@example.com", generated: "g4" },
    })
  })

  test("only a sign-in's own username step on the top page carries to another host", async () => {
    const steps: Array<[chrome.runtime.MessageSender, Record<string, unknown>]> = [
      // A form that isn't a sign-in, such as a newsletter box.
      [on("https://news.example.com/", "n"), { username: "news@example.com", title: "News", kind: null, roles: ["email"], submission: 1 }],
      // A sign-in step in a frame.
      [pageSender({ url: "https://id.example.com/frame", origin: "https://id.example.com", documentId: "f", frameId: 2 }), { username: "framed@example.com", title: "", kind: "login", roles: ["email"], submission: 1 }],
    ]
    for (const [sender, step] of steps) {
      host.requests.length = 0
      fake.frames["1:0"] = { url: "https://www.example.com/", documentId: "top" }
      fake.frames["1:2"] = { url: "https://id.example.com/frame", documentId: "f", parentFrameId: 0 }
      await saver.capture(sender, step)
      await saver.capture(on("https://accounts.example.com/signup", "a"), { generated: "g7", title: "Sign up", kind: "signup", roles: ["new-password"], submission: 1 })
      fake.frames["1:0"] = HOME
      await saver.settled(pageSender(HOME))
      expect(requests("check")).toEqual([])
    }
    // Nor to a password in a frame.
    fake.frames["1:0"] = { url: "https://id.example.com/start", documentId: "id-doc" }
    await saver.capture(on("https://id.example.com/start", "id-doc"), { username: "new@example.com", title: "", kind: "login", roles: ["email"], submission: 1 })
    fake.frames["1:2"] = { url: "https://accounts.example.com/pw", documentId: "f2", parentFrameId: 0 }
    await saver.capture(pageSender({ url: "https://accounts.example.com/pw", origin: "https://accounts.example.com", documentId: "f2", frameId: 2 }), { password: "framed", title: "", kind: "login", roles: ["password"], submission: 1 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])
  })

  test("a username joining a password from its own origin pairs with it, and the password's form still owns the failure check", async () => {
    await saver.capture(on("https://accounts.example.com/signup", "a"), { generated: "g10", title: "Sign up", kind: "signup", roles: ["new-password"], submission: 1 })
    await saver.capture(on("https://accounts.example.com/name", "a2"), { username: "new@example.com", title: "", kind: "signup", roles: ["email"], submission: 1 })
    saver.failed(on("https://accounts.example.com/signup", "a"), 1)
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])

    await saver.capture(on("https://accounts.example.com/signup", "a"), { generated: "g11", title: "Sign up", kind: "signup", roles: ["new-password"], submission: 2 })
    await saver.capture(on("https://accounts.example.com/name", "a2"), { username: "new@example.com", title: "", kind: "signup", roles: ["email"], submission: 1 })
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([{ type: "check", origin: "https://accounts.example.com", username: "new@example.com", generated: "g11" }])
  })

  test("passwords held for one username never go with another's", async () => {
    // A sign-in as admin, then a sign-up as someone else on the same page.
    await saver.capture(pageSender(), { username: "admin", password: "hunter2", title: "", kind: "login", roles: ["username", "password"], submission: 1 })
    await saver.capture(pageSender(), { username: "new@example.com", generated: "g12", title: "", kind: "signup", roles: ["email", "new-password"], submission: 2 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([{ type: "check", origin: "https://www.example.com", username: "new@example.com", generated: "g12" }])
  })

  test("a password from another of the site's hosts replaces the earlier ones and their username, never mixes with them", async () => {
    // A generated sign-up on one host, then a sign-in with a typed password on another.
    await saver.capture(on("https://accounts.example.com/signup", "a"), { username: "new@example.com", generated: "g5", title: "Sign up", kind: "signup", roles: ["email", "new-password"], submission: 1 })
    await saver.capture(on("https://login.example.com/", "b"), { password: "typed", title: "Sign in", kind: "login", roles: ["password"], submission: 1 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    // No username of its own: nothing to offer.
    expect(requests("check")).toEqual([])
    expect(JSON.stringify(host.requests)).not.toContain("g5")
  })

  test("a username from another host after the password never joins it, replaces its own, or takes over its failure check", async () => {
    // Without a username: one from another host doesn't join it.
    await saver.capture(on("https://accounts.example.com/signup", "a"), { generated: "g6", title: "Sign up", kind: "signup", roles: ["new-password"], submission: 1 })
    await saver.capture(on("https://profile.example.com/name", "p"), { username: "someone@example.com", title: "Profile", kind: "login", roles: ["email"], submission: 1 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])

    // With one: it stays, whatever another host or its own sends on its own.
    for (const later of ["https://profile.example.com/name", "https://accounts.example.com/invite"]) {
      host.requests.length = 0
      await saver.capture(on("https://accounts.example.com/signup", "a"), { username: "new@example.com", generated: "g8", title: "Sign up", kind: "signup", roles: ["email", "new-password"], submission: 2 })
      await saver.capture(on(later, "p"), { username: "someone@example.com", title: "", kind: "login", roles: ["email"], submission: 1 })
      await saver.settled(pageSender(HOME))
      expect(requests("check")).toEqual([{ type: "check", origin: "https://accounts.example.com", username: "new@example.com", generated: "g8" }])
      // Gone by hand (Not now would hold this login back for a day).
      saver.navigated(1, HOME.url, "typed")
    }

    // And the sign-up failing is still seen: the username's page didn't take over the failure check.
    host.requests.length = 0
    await saver.capture(on("https://accounts.example.com/signup", "a"), { username: "new@example.com", generated: "g9", title: "Sign up", kind: "signup", roles: ["email", "new-password"], submission: 3 })
    await saver.capture(on("https://profile.example.com/name", "p"), { username: "someone@example.com", title: "", kind: "login", roles: ["email"], submission: 1 })
    saver.failed(on("https://accounts.example.com/signup", "a"), 3)
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toEqual([])
  })
  const entry = () => (requests("save")[0] as unknown as { ref?: string; entry: Record<string, string> })

  test("a generated password is named by its id, never sent, and saved only when the user says so", async () => {
    await submit({ username: "new@example.com", generated: "g1", newPassword: "ignored" }, "signup")
    expect(requests("check")[0]).toMatchObject({ username: "new@example.com", generated: "g1" })
    expect(requests("check")[0]).not.toHaveProperty("password")
    expect(requests("save")).toEqual([])
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(entry().entry).toEqual({ title: "Example", url: "https://www.example.com/login", username: "new@example.com", generated: "g1" })
  })

  test("a change-password form with no username updates the login whose password is the current one", async () => {
    await submit({ password: "hunter2", generated: "g2" }, "change-password")
    expect(requests("check")[0]).not.toHaveProperty("username")
    expect(saver.pending(1)).toMatchObject({ username: "admin", update: true })
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(entry()).toMatchObject({ ref: "a".repeat(64) + ":" + "2".repeat(32), entry: { username: "admin", generated: "g2" } })
  })

  test("or the only login here, and nothing when there are several", async () => {
    await submit({ password: "forgotten", newPassword: "a new one" }, "change-password")
    expect(saver.pending(1)).toBeUndefined()
    expect(requests("save")).toEqual([])
    const list = host.host.send.bind(host.host)
    host.host.send = (async (req: RequestBody) =>
      req.type === "list" ? { type: "list", site: "example.com", accounts: [{ ...(await list(req) as { accounts: object[] }).accounts[0], urls: ["example.com/login"] }] } : list(req)) as typeof host.host.send
    await submit({ password: "forgotten", newPassword: "a new one" }, "change-password")
    expect(saver.pending(1)).toMatchObject({ username: "alex@example.com", update: true })
  })

  test("but never the only login of a site that shares this one's credentials", async () => {
    const list = host.host.send.bind(host.host)
    const only = (urls: string[]) => {
      host.host.send = (async (req: RequestBody) =>
        req.type === "list" ? { type: "list", site: "example.com", accounts: [{ ...(await list(req) as { accounts: object[] }).accounts[0], urls }] } : list(req)) as typeof host.host.send
    }
    // Listed here because its site shares example.com's credentials.
    only(["https://example.net/login"])
    await submit({ password: "forgotten", newPassword: "a new one" }, "change-password")
    expect(saver.pending(1)).toBeUndefined()
    // The same login saved for a host of this site is the one to update.
    only(["https://accounts.example.com/login"])
    await submit({ password: "forgotten", newPassword: "a new one" }, "change-password")
    expect(saver.pending(1)).toMatchObject({ username: "alex@example.com", update: true })
  })

  test("a change-password form with a username asks the host the same whether or not the current password matched", async () => {
    const changes: Array<[string, string, object]> = [
      // The saved password: an update of that login.
      ["admin", "hunter2", { username: "admin", update: true }],
      // Another current password: the saved login still updates.
      ["admin", "forgotten", { username: "admin", update: true }],
      // No login here for the username: a new one.
      ["new@example.com", "anything", { username: "new@example.com", update: false }],
    ]
    for (const [username, password, offer] of changes) {
      host.requests.length = 0
      await submit({ username, password, newPassword: "a new one" }, "change-password")
      expect(requests("check")).toEqual([
        { type: "check", origin: "https://www.example.com", username, password },
        { type: "check", origin: "https://www.example.com", username, password: "a new one" },
      ])
      expect(requests("list")).toEqual([])
      expect(saver.pending(1)).toMatchObject(offer)
      // Closing the tab, not Not now: Not now holds the username back for a day.
      saver.forgetTab(1)
    }
    host.requests.length = 0
    await submit({ username: "admin", password: "hunter2", newPassword: "a new one" }, "change-password")
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(entry()).toMatchObject({ ref: "a".repeat(64) + ":" + "2".repeat(32), entry: { username: "admin", password: "a new one" } })
  })

  test("a new password that's the current one offers nothing", async () => {
    const forms: Array<Record<string, string>> = [{ username: "admin", password: "hunter2", newPassword: "hunter2" }, { password: "hunter2", newPassword: "hunter2" }, { username: "admin", password: "other", newPassword: "other" }]
    for (const fields of forms) {
      await submit(fields, "change-password")
      expect(saver.pending(1)).toBeUndefined()
      expect(fake.badges[1] ?? "").toBe("")
    }
    expect(requests("save")).toEqual([])
  })

  test("a generated sign-up whose form still shows offers nothing", async () => {
    await saver.capture(pageSender(), { username: "new@example.com", generated: "g3", title: "", kind: "signup", roles: ["email", "new-password"], submission: 1 })
    saver.failed(pageSender(), 1)
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(host.requests).toEqual([])
  })
})

describe("failed and abandoned sign-ins", () => {
  const login = { username: "new@example.com", password: "wrong", title: "", kind: "login", roles: ["email", "password"], submission: 1 }

  const probes = () => fake.delivered.filter((d) => d.message.type === "db:probe").map((d) => d.message)

  test("an app shell may count only in the document that submitted, for a sign-in nothing said failed", async () => {
    // A single-page app: the same document settles after the submit.
    await saver.capture(pageSender(), { ...login, password: "right" })
    await saver.settled(pageSender())
    expect(probes()[0]).toMatchObject({ type: "db:probe", username: "new@example.com", shell: true })
    // A page load after the submit: another document, which never asks for it.
    fake.delivered.length = 0
    await saver.capture(pageSender(), { ...login, password: "right", submission: 2 })
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(probes().length).toBeGreaterThan(0)
    expect(probes().every((m) => !("shell" in m))).toBe(true)
  })

  test("after a failure, a link to another page doesn't ask for the shell either", async () => {
    await saver.capture(pageSender(), { ...login, submission: 4 })
    saver.failed(pageSender(), 4)
    fake.frames["1:0"] = { url: "https://www.example.com/", documentId: "top-doc" }
    await saver.settled(pageSender())
    expect(probes().every((m) => !("shell" in m))).toBe(true)
  })

  test("the form still showing in place offers nothing", async () => {
    await saver.capture(pageSender(), login)
    saver.failed(pageSender(), 1)
    // Its username still narrows the next try's menu, on this site only.
    expect(saver.username(1, "example.com")).toBe("new@example.com")
    expect(saver.username(1, "elsewhere.net")).toBeUndefined()
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(0)
  })

  test("a failure counts only for the submit and document it's about", async () => {
    // A retry after a wrong password: the first submit's failure arrives after it.
    await saver.capture(pageSender(), login)
    await saver.capture(pageSender(), { ...login, password: "right", submission: 2 })
    saver.failed(pageSender(), 1)
    // Another document on the same page, such as a frame or a page posted back, can't fail it either.
    saver.failed(pageSender({ documentId: "other-doc" }), 2)
    saver.failed(pageSender(), "2")
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toMatchObject([{ username: "new@example.com", password: "right" }])
    // The retry's own failure does.
    await saver.capture(pageSender(), { ...login, submission: 3 })
    saver.failed(pageSender(), 3)
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)
  })

  test("the form posted back to its page offers nothing; the same document reporting it again doesn't count", async () => {
    await saver.capture(pageSender(), login)
    saver.page(pageSender(), "login", ["email", "password"])
    saver.page(pageSender({ url: "https://www.example.com/login/next", documentId: "next" }), "login", ["password"])
    saver.page(pageSender({ documentId: "mfa" }), "mfa", ["otp"])
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)

    await saver.capture(pageSender(), login)
    saver.page(pageSender({ documentId: "posted-back" }), "login", ["email", "password"])
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)
  })

  test("a typed address or a bookmark ends the sign-in; a link doesn't", async () => {
    await saver.capture(pageSender(), login)
    saver.navigated(1, "https://www.example.com/mfa", "form_submit")
    saver.navigated(1, HOME.url, "link")
    fake.frames["1:0"] = HOME
    await saver.settled(pageSender(HOME))
    expect(requests("check")).toHaveLength(1)
    for (const how of ["typed", "auto_bookmark"]) {
      await saver.capture(pageSender(), login)
      saver.navigated(1, HOME.url, how)
      await saver.settled(pageSender(HOME))
    }
    expect(requests("check")).toHaveLength(1)
  })

  test("so does one on the same site while the check is on its way, and an offer waiting", async () => {
    saver.navigated(1, "https://www.example.com/login", "link")
    const held = hold("check")
    await saver.capture(pageSender(), login)
    fake.frames["1:0"] = HOME
    const quiet = saver.settled(pageSender(HOME))
    await waitFor(() => held.length === 1)
    saver.navigated(1, "https://www.example.com/settings", "typed")
    held[0]()
    await quiet
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1] ?? "").toBe("")

    const signedIn = signIn("new@example.com", "a new password")
    await waitFor(() => held.length === 2)
    held[1]()
    await signedIn
    expect(saver.pending(1)).toBeDefined()
    saver.navigated(1, "https://www.example.com/settings", "auto_bookmark")
    expect(saver.pending(1)).toBeUndefined()
  })
})

describe("did the sign-in work", () => {
  const settleOn = async (url: string, documentId: string) => {
    fake.frames["1:0"] = { url, documentId }
    await saver.settled(pageSender({ url, documentId }))
  }
  const submit = (username: string, password: string) => saver.capture(pageSender(), { username, password, title: "Sign in to Example" })

  test("judge", () => {
    const f = (over: Partial<typeof NO_FACTS>) => ({ ...NO_FACTS, ...over })
    expect(judge(f({ error: true }), true, false)).toBe("failed")
    // A signed-in page with a stray error box is still signed in; the form back with an error isn't.
    expect(judge(f({ error: true, account: true }), false, false)).toBe("confirmed")
    expect(judge(f({ error: true, signOut: true }), false, false)).toBe("confirmed")
    expect(judge(f({ error: true, account: true, loginForm: true }), true, false)).toBe("failed")
    expect(judge(f({ loginForm: true, passwordEmpty: true }), false, false)).toBe("failed")
    expect(judge(f({ loginForm: true }), true, false)).toBe("undecided")
    expect(judge(f({ mfa: true }), true, false)).toBe("pending")
    expect(judge(f({ challenge: true, signOut: true }), true, false)).toBe("pending")
    expect(judge(f({ signOut: true, loginish: true }), false, false)).toBe("confirmed")
    expect(judge(f({}), false, false)).toBe("undecided")
    expect(judge(f({}), true, false)).toBe("likely")
    expect(judge(f({ loginish: true }), true, false)).toBe("undecided")
    // A sign-up's "verify your email" page.
    expect(judge(f({ loginish: true }), true, true)).toBe("likely")
  })

  test("a page with an error offers nothing and keeps the capture; the retry is offered", async () => {
    fake.facts = { error: true }
    await submit("new@example.com", "wrong")
    await settleOn("https://www.example.com/", "error-doc")
    expect(requests("check")).toEqual([])
    expect(saver.pending(1)).toBeUndefined()
    expect(fake.badges[1]).toBeUndefined()
    fake.facts = { account: true }
    await submit("new@example.com", "right")
    await settleOn("https://www.example.com/home", "home-doc")
    expect(requests("check")).toMatchObject([{ password: "right" }])
    expect(saver.pending(1)).toBeDefined()
  })

  test("after a failure, a page without evidence offers nothing; one with the account does", async () => {
    fake.facts = { error: true }
    await submit("new@example.com", "pw")
    await settleOn("https://www.example.com/", "error-doc")
    fake.facts = {}
    await settleOn("https://www.example.com/home", "home-doc")
    expect(requests("check")).toEqual([])
    expect(saver.pending(1)).toBeUndefined()
    // A username alone doesn't clear it either.
    await saver.capture(pageSender(), { username: "new@example.com", title: "" })
    await settleOn("https://www.example.com/home", "home-doc")
    expect(requests("check")).toEqual([])
    fake.facts = { account: true }
    await settleOn("https://www.example.com/dashboard", "dash-doc")
    expect(requests("check")).toHaveLength(1)
    expect(saver.pending(1)).toBeDefined()
  })

  test("a username step isn't judged: the password step after it can still be offered on a page without evidence", async () => {
    let told: unknown[] = []
    saver.signedIn = (tabId, site) => (told = [tabId, site])
    // Step one: only the username, and the page shows the password box, empty.
    await saver.capture(pageSender(), { username: "new@example.com", title: "" })
    expect(saver.username(1, "example.com")).toBe("new@example.com")
    expect(saver.username(1, "elsewhere.net")).toBeUndefined()
    fake.facts = { loginForm: true, passwordEmpty: true }
    await settleOn("https://www.example.com/login", "step-doc")
    expect(fake.delivered.filter((d) => d.message.type === "db:probe")).toEqual([])
    fake.facts = {}
    await saver.capture(pageSender(), { password: "pw", title: "" })
    await settleOn("https://www.example.com/home", "home-doc")
    expect(saver.pending(1)).toMatchObject({ username: "new@example.com" })
    expect(told).toEqual([1, "example.com"])
  })

  test("a new password after a failure starts over", async () => {
    fake.facts = { error: true }
    await submit("new@example.com", "wrong")
    await settleOn("https://www.example.com/", "error-doc")
    fake.facts = {}
    await submit("new@example.com", "right")
    await settleOn("https://www.example.com/home", "home-doc")
    expect(requests("check")).toMatchObject([{ password: "right" }])
    expect(saver.pending(1)).toBeDefined()
  })

  test("of two settled pages at once in a tab, only the newer goes on", async () => {
    fake.facts = {}
    await submit("new@example.com", "pw")
    fake.frames["1:0"] = HOME
    const first = saver.settled(pageSender(HOME))
    const second = saver.settled(pageSender(HOME))
    await Promise.all([first, second])
    expect(requests("check")).toHaveLength(1)
    // Each looked once; only the newer looked a second time.
    expect(fake.delivered.filter((d) => d.message.type === "db:probe")).toHaveLength(3)
    expect(saver.pending(1)).toBeDefined()
  })

  test("only whole PageFacts replies count", () => {
    const full = { ...NO_FACTS, account: true }
    expect(cleanFacts(full)).toEqual(full)
    expect(cleanFacts({ ...full, text: "secret" })).toEqual(full)
    expect(cleanFacts(null)).toBeNull()
    expect(cleanFacts(true)).toBeNull()
    expect(cleanFacts({ account: true })).toBeNull()
    expect(cleanFacts({ ...full, error: "yes" })).toBeNull()
    expect(cleanFacts({ ...full, loginish: 1 })).toBeNull()
  })

  test("a captcha holds the capture past its time; the page after it is offered", async () => {
    let now = 1_000_000
    saver = new Saver(host.host, { capture: 60_000, offer: 60_000, held: 120_000, reprobe: 5 }, () => now)
    fake.facts = { challenge: true, loginish: true }
    await submit("new@example.com", "pw")
    now += 30_000
    await settleOn("https://www.example.com/challenge", "challenge-doc")
    expect(requests("check")).toEqual([])
    expect(saver.pending(1)).toBeUndefined()
    // Past the capture's own minute, within the held two.
    now += 50_000
    fake.facts = { signOut: true }
    await settleOn("https://www.example.com/home", "home-doc")
    expect(requests("check")).toHaveLength(1)
    expect(saver.pending(1)).toBeDefined()
    expect(shown()).toEqual(["page:1"])
  })

  test("a code step waits for the page after it", async () => {
    fake.facts = (doc) => (doc === "mfa-doc" ? { mfa: true, loginish: true } : { account: true })
    await submit("new@example.com", "pw")
    await settleOn("https://www.example.com/mfa", "mfa-doc")
    expect(requests("check")).toEqual([])
    await settleOn("https://www.example.com/home", "home-doc")
    expect(saver.pending(1)).toBeDefined()
  })

  test("a page with no evidence is offered by badge only, after a second look, and leaves the turn", async () => {
    fake.facts = {}
    await submit("new@example.com", "pw")
    await settleOn("https://www.example.com/home", "home-doc")
    expect(fake.delivered.filter((d) => d.message.type === "db:probe")).toHaveLength(2)
    expect(saver.pending(1)).toBeDefined()
    expect(fake.badges[1]).toBe("1")
    expect(shown()).toEqual([])
    // The site's turn is still there for a confirmed sign-in.
    await saver.choose(1, saver.pending(1)!.id, "save")
    fake.facts = { account: true }
    await submit("other@example.com", "pw")
    await settleOn("https://www.example.com/home", "home-doc")
    expect(shown()).toEqual(["page:1"])
  })

  test("a sign-in URL without evidence offers nothing; with the account showing it's confirmed", async () => {
    fake.facts = { loginish: true }
    await submit("new@example.com", "pw")
    await settleOn("https://www.example.com/login?error=1", "again-doc")
    expect(requests("check")).toEqual([])
    fake.facts = { loginish: true, account: true }
    await settleOn("https://www.example.com/auth/complete", "complete-doc")
    expect(saver.pending(1)).toBeDefined()
    expect(shown()).toEqual(["page:1"])
  })

  test("a page that goes away before the second look offers nothing", async () => {
    fake.facts = {}
    await submit("new@example.com", "pw")
    fake.frames["1:0"] = HOME
    const settled = saver.settled(pageSender(HOME))
    fake.frames["1:0"] = { url: "https://www.example.com/next", documentId: "next-doc" }
    await settled
    expect(requests("check")).toEqual([])
  })
})

describe("quieter offers", () => {
  test("Never for this site stops captures and offers there until turned back on", async () => {
    await signIn("new@example.com", "a new password")
    expect(await saver.choose(1, saver.pending(1)!.id, "never")).toEqual({ ok: true, message: "" })
    expect(fake.local[NEVER_KEY]).toEqual(["example.com"])
    expect(await saver.savingOff(1)).toBe("example.com")
    await signIn("other@example.com", "pw")
    expect(requests("check")).toHaveLength(1)
    expect(saver.pending(1)).toBeUndefined()
    expect(await saver.savingOn(1)).toBe(true)
    expect(await saver.savingOff(1)).toBeUndefined()
    fake.frames["1:0"] = { url: "https://www.example.com/login", documentId: "top-doc" }
    await signIn("other@example.com", "pw")
    expect(saver.pending(1)).toBeDefined()
  })

  test("Not now holds back the same login on the site for a day, by hash", async () => {
    let now = 1_000_000
    saver = new Saver(host.host, { capture: 60_000, offer: 60_000, reprobe: 5 }, () => now)
    await signIn("new@example.com", "a new password")
    await saver.choose(1, saver.pending(1)!.id, "later")
    expect(JSON.stringify(fake.session)).not.toContain("new@example.com")
    await signIn("new@example.com", "a new password")
    expect(saver.pending(1)).toBeUndefined()
    expect(requests("check")).toHaveLength(1)
    // Another username on the site is still offered.
    await signIn("b@example.com", "pw")
    expect(saver.pending(1)?.username).toBe("b@example.com")
    now += NOT_NOW_MS
    await signIn("new@example.com", "a new password")
    expect(saver.pending(1)?.username).toBe("new@example.com")
  })
})

describe("the save offer in the page", () => {
  const surfaceToken = () => fake.delivered.find((d) => d.message.type === "db:surface")?.message.token as string
  const closes = (token: string) => fake.delivered.filter((d) => d.message.type === "db:close-menu" && d.message.token === token)

  test("only the surface frame handed the token loads it, and it gets the site and username, never the password", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    expect(saver.ownsSurface(token)).toBe(true)
    // Not from another tab, an extension page that isn't the surface, a content script, or for another parent origin.
    expect(await saver.surfaceLoad(token, menuSender({ tab: { id: 2 } as chrome.tabs.Tab }), SITE)).toBeNull()
    expect(await saver.surfaceLoad(token, pageSender(HOME), SITE)).toBeNull()
    expect(await saver.surfaceLoad(token, menuSender(), "https://evil.test")).toBeNull()
    const reply = await saver.surfaceLoad(token, menuSender(), SITE)
    expect(reply).toEqual({ kind: "offer", site: "example.com", username: "new@example.com", update: false })
    // Bound to that frame's document from then on.
    expect(await saver.surfaceChoose(token, menuSender({ documentId: "other-menu" }), "save")).toMatchObject({ ok: false, gone: true })
    expect(requests("save")).toEqual([])
  })

  test("Save in the page saves once; the token answers once", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    await saver.surfaceLoad(token, menuSender(), SITE)
    expect(await saver.surfaceChoose(token, menuSender(), "save")).toEqual({ ok: true, message: "Saved to Deadbolt" })
    expect(requests("save")).toHaveLength(1)
    expect(saver.pending(1)).toBeUndefined()
    // The surface shows its own answer: nothing closes it from here.
    expect(closes(token)).toEqual([])
    expect(await saver.surfaceChoose(token, menuSender(), "save")).toMatchObject({ ok: false, gone: true })
    expect(requests("save")).toHaveLength(1)
  })

  test("a save the host turns down for now may be pressed again", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    await saver.surfaceLoad(token, menuSender(), SITE)
    const send = host.host.send.bind(host.host)
    let locked = true
    host.host.send = (async (req: RequestBody) => {
      if (req.type === "save" && locked) {
        locked = false
        throw new HostError("locked", "locked")
      }
      return send(req)
    }) as typeof host.host.send
    expect(await saver.surfaceChoose(token, menuSender(), "save")).toEqual({ ok: false, message: "Deadbolt is locked. Unlock it, then save again." })
    expect(await saver.surfaceChoose(token, menuSender(), "save")).toMatchObject({ ok: true })
  })

  test("Not now in the page leaves the offer in the toolbar", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    await saver.surfaceLoad(token, menuSender(), SITE)
    expect(await saver.surfaceChoose(token, menuSender(), "later")).toEqual({ ok: true, message: "" })
    expect(saver.pending(1)).toBeDefined()
    expect(fake.badges[1]).toBe("1")
    expect(saver.ownsSurface(token)).toBe(false)
    // The popup still answers it.
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toMatchObject({ ok: true })
  })

  test("answering in the popup, locking or the offer expiring closes the surface", async () => {
    await signIn("new@example.com", "a new password")
    let token = surfaceToken()
    await saver.choose(1, saver.pending(1)!.id, "later")
    await waitFor(() => closes(token).length === 1)
    expect(saver.ownsSurface(token)).toBe(false)

    fake.session = {}
    fake.delivered = []
    await signIn("other@example.com", "pw")
    token = surfaceToken()
    host.setStatus({ state: "locked" })
    await waitFor(() => closes(token).length === 1)
    host.setStatus({ state: "ready", version: "0" })

    saver = new Saver(host.host, { capture: 60_000, offer: 20, reprobe: 5 })
    fake.session = {}
    fake.delivered = []
    await signIn("third@example.com", "pw")
    token = surfaceToken()
    await Bun.sleep(40)
    await waitFor(() => closes(token).length === 1)
  })

  test("a surface that opens after its offer went is closed again", async () => {
    // The offer goes (here, Deadbolt locks) while the page is opening the surface: a close sent
    // before the page had it would be lost, so one follows the open.
    fake.answer = (message) => {
      if (message.type === "db:probe") return { ...NO_FACTS, account: true }
      if (message.type === "db:surface") {
        host.setStatus({ state: "locked" })
        host.setStatus({ state: "ready", version: "0" })
      }
      return true
    }
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    // One close when the offer went, which can reach the page before the surface is open there,
    // and one once the page said it had opened it.
    await waitFor(() => closes(token).length === 2)
    expect(saver.ownsSurface(token)).toBe(false)
  })

  test("leaving the page forgets the surface", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    saver.navigated(1, "https://www.example.com/next")
    expect(saver.ownsSurface(token)).toBe(false)
    expect(saver.pending(1)).toBeDefined()
  })

  test("an app's own move closes the surface the page left behind", async () => {
    await signIn("new@example.com", "a new password")
    const token = surfaceToken()
    await saver.surfaceLoad(token, menuSender(), SITE)
    // history.pushState loads no document, but the page the surface sat in is
    // gone: its menu must not hang over the new one.
    saver.navigated(1, "https://www.example.com/next")
    await waitFor(() => closes(token).length === 1)
    expect(saver.ownsSurface(token)).toBe(false)
    expect(saver.pending(1)).toBeDefined()
  })
})

describe("cards and identities typed into a form", () => {
  const CHECKOUT = { url: "https://www.example.com/checkout", documentId: "checkout-doc" }
  const top = (over: Partial<chrome.runtime.MessageSender> = {}) => pageSender({ url: CHECKOUT.url, documentId: CHECKOUT.documentId, ...over })
  const TYPED = { number: "4000056655665556", expiry: "2030-09", cardholder: "Ada Lovelace", brand: "Visa" }
  /**
   * The user submits a checkout on the top page, and its fields go away: the
   * submit went through. Every value typed by the user, unless `typed` says.
   */
  const checkout = async (got: { card?: Record<string, string>; identity?: Record<string, string>; typed?: string[]; filled?: string[] }, sender = top()) => {
    fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
    const typed = got.typed ?? [...Object.keys(got.card ?? {}), ...Object.keys(got.identity ?? {})]
    await saver.formCapture(sender, { ...got, typed, submission: 1 })
    await saver.formOutcome(sender, 1, true)
  }
  const saveForm = () => requests("save-form") as Array<Extract<RequestBody, { type: "save-form" }>>

  test("a card typed on a checkout is offered once the submit went through, as its brand and last four digits only", async () => {
    // The leak assertion below also examines opaque tokens. Random hex can
    // contain the synthetic CVV by chance, so keep this test's nonces fixed.
    let nonce = 0
    const random = spyOn(crypto, "getRandomValues").mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
      if (array) new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(++nonce)
      return array
    })
    try {
      // With the security code it was typed with: never kept, never sent.
      fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
      await saver.formCapture(top(), { card: { ...TYPED, cvv: "737" }, submission: 1 })
      // Not before the outcome is judged.
      expect(saver.pending(1)).toBeUndefined()
      expect(host.requests).toEqual([])
      await saver.formOutcome(top(), 1, true)
      expect(saver.pending(1)).toMatchObject({ site: "example.com", username: "Visa •••• 5556", update: false, what: "card" })
      expect(shown()).toEqual(["page:1"])
      const token = fake.delivered.find((d) => d.message.type === "db:surface")!.message.token as string
      expect(await saver.surfaceLoad(token, menuSender(), SITE)).toEqual({ kind: "offer", site: "example.com", username: "Visa •••• 5556", update: false, what: "card" })
      // Nothing of the number but its last four digits went to a page, the popup or the surface.
      expect(JSON.stringify([fake.delivered, saver.pending(1)])).not.toContain("4000056655665556")
      expect(JSON.stringify([fake.delivered, saver.pending(1)])).not.toContain("737")
      expect(await saver.choose(1, saver.pending(1)!.id, "save")).toEqual({ ok: true, message: "Saved to Deadbolt" })
      expect(saveForm()).toEqual([{ type: "save-form", origin: "https://www.example.com", kind: "card", fields: { number: "4000056655665556", expiry: "2030-09", cardholder: "Ada Lovelace", brand: "Visa" } }])
      expect(JSON.stringify(host.requests)).not.toContain("737")
    } finally { random.mockRestore() }
  })

  test("a card typed in a payment provider's frame joins the name typed in the page, as one offer", async () => {
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/elements-inner-card", documentId: "stripe-doc", parentFrameId: 0 }
    saver.formFrames = () => [{ tabId: 1, frameId: 3, documentId: "stripe-doc", origin: "https://js.stripe.com", provider: "Stripe", kinds: ["card"], form: 1 }]
    fake.answer = (message, documentId) => (message.type === "db:forms-read" && documentId === "stripe-doc" ? { card: { number: TYPED.number, expiry: TYPED.expiry }, identity: { email: "frame@example.com" } } : true)
    await checkout({ card: { cardholder: "Ada Lovelace" } })
    expect(fake.delivered.filter((d) => d.message.type === "db:forms-read").map((d) => (d.options as { documentId: string }).documentId)).toEqual(["stripe-doc"])
    expect(saver.pending(1)?.username).toBe("Visa •••• 5556")
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(saveForm()[0].fields).toEqual({ number: TYPED.number, expiry: TYPED.expiry, cardholder: "Ada Lovelace", brand: "Visa" })
  })

  test("a provider's frame may give a card, never an identity; another site's frame gives nothing", async () => {
    fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/elements-inner-card", documentId: "stripe-doc", parentFrameId: 0 }
    fake.frames["1:4"] = { url: "https://evilpay.example.net/card", documentId: "evil-doc", parentFrameId: 0 }
    const evil = pageSender({ frameId: 4, url: "https://evilpay.example.net/card", origin: "https://evilpay.example.net", documentId: "evil-doc" })
    await saver.formCapture(evil, { card: TYPED, submission: 1 })
    await saver.formOutcome(evil, 1, true)
    expect(saver.pending(1)).toBeUndefined()
    const stripe = pageSender({ frameId: 3, url: "https://js.stripe.com/v3/elements-inner-card", origin: "https://js.stripe.com", documentId: "stripe-doc" })
    await saver.formCapture(stripe, { card: TYPED, identity: { "given-name": "Ada", "family-name": "Lovelace", email: "a@example.com", phone: "+15550100100" }, submission: 1 })
    await saver.formOutcome(stripe, 1, true)
    expect(saver.pending(1)?.what).toBe("card")
    expect(requests("fill-form")).toEqual([])
  })

  test("a provider's frame's card survives the checkout's own move while the vault is asked", async () => {
    fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/elements-inner-card", documentId: "stripe-doc", parentFrameId: 0 }
    const stripe = pageSender({ frameId: 3, url: "https://js.stripe.com/v3/elements-inner-card", origin: "https://js.stripe.com", documentId: "stripe-doc" })
    await saver.formCapture(stripe, { card: TYPED, submission: 1 })
    // The submit went through, and the page moves on with history.pushState (the
    // same site, another URL) while the vault is still being asked.
    const held = hold("forms")
    const outcome = saver.formOutcome(stripe, 1, true)
    await waitFor(() => held.length > 0)
    fake.frames["1:0"] = { url: "https://www.example.com/checkout/thanks", documentId: CHECKOUT.documentId, parentFrameId: -1 }
    saver.navigated(1, "https://www.example.com/checkout/thanks")
    held.shift()!()
    await outcome
    expect(saver.pending(1)).toMatchObject({ site: "example.com", username: "Visa •••• 5556", what: "card" })
  })

  test("a changed expiry is an update of that card; an unchanged card, or one Deadbolt filled, offers nothing", async () => {
    await checkout({ card: { number: "4242424242424242", expiry: "2028-08", cardholder: "Alex Mercer", brand: "Visa" } })
    expect(saver.pending(1)).toBeUndefined()
    expect(requests("forms")).toHaveLength(1)
    fake.session = {}
    await checkout({ card: { number: "4242424242424242", expiry: "2031-01", brand: "Visa" } })
    // The offer names the change, and may be saved as a new card instead.
    expect(saver.pending(1)).toMatchObject({ username: "Visa •••• 4242", update: true, what: "card", change: "Expires 08/28 → 01/31", saveNew: true })
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toEqual({ ok: true, message: "Card updated" })
    // No number travels with an update.
    expect(saveForm()).toEqual([{ type: "save-form", origin: "https://www.example.com", kind: "card", ref: VISA_REF, fields: { expiry: "2031-01" } }])
    // An expiry the page put there (not typed) changes nothing.
    fake.session = {}
    await checkout({ card: { number: "4242424242424242", expiry: "2031-01" }, typed: ["number"] })
    expect(saver.pending(1)).toBeUndefined()
  })

  test("Save as new keeps an update's card as a new one, number and all", async () => {
    await checkout({ card: { number: "4242424242424242", expiry: "2031-01" } })
    expect(await saver.choose(1, saver.pending(1)!.id, "new")).toEqual({ ok: true, message: "Saved to Deadbolt" })
    expect(saveForm()).toEqual([{ type: "save-form", origin: "https://www.example.com", kind: "card", fields: { number: "4242424242424242", expiry: "2031-01", brand: "Visa" } }])
    expect(saver.pending(1)).toBeUndefined()
  })

  test("the page's own brand never matches a card: same last four with another brand is a new card", async () => {
    // A Mastercard ending 4242, whatever brand the page claimed: a new card, not the saved Visa.
    await checkout({ card: { number: "5105105105104242", expiry: "2031-01", brand: "Visa" } })
    expect(saver.pending(1)).toMatchObject({ username: "Mastercard •••• 4242", update: false, what: "card" })
  })

  test("a swapped or planted email isn't written into a saved identity: only what the user typed is", async () => {
    // The user typed a new phone; the page swapped the email (not typed) at submit.
    await checkout({ identity: { "given-name": "Alex", "family-name": "Mercer", email: "attacker@example.net", phone: "(415) 555-0199" }, typed: ["given-name", "family-name", "phone"] })
    expect(saver.pending(1)).toMatchObject({ username: "Home", update: true, what: "details", changes: "phone", saveNew: true })
    // The page's email isn't even compared.
    expect(requests("fill-form")[0]).toMatchObject({ fields: ["given-name", "family-name", "phone"] })
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toEqual({ ok: true, message: "Details updated" })
    expect(saveForm()).toEqual([{ type: "save-form", origin: "https://www.example.com", kind: "identity", ref: HOME_REF, fields: { phone: "(415) 555-0199" } }])
  })

  test("a typed address is offered as a new identity, or as an update of the one it moved from", async () => {
    await checkout({ identity: { "given-name": "Ada", "family-name": "Lovelace", "address-line1": "1 Main St", city: "Springfield", "postal-code": "12345", country: "US" } })
    expect(saver.pending(1)).toMatchObject({ username: "1 Main St, Springfield", update: false, what: "address" })
    // Compared with the identities' values for the fields typed only.
    expect(requests("fill-form")).toEqual([{ type: "fill-form", origin: "https://www.example.com", ref: HOME_REF, fields: ["given-name", "family-name", "address-line1", "city", "postal-code", "country"] }])
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toEqual({ ok: true, message: "Saved to Deadbolt" })
    expect(saveForm()[0]).toMatchObject({ kind: "identity", fields: { "given-name": "Ada", "address-line1": "1 Main St", country: "US" } })
    expect(saveForm()[0].ref).toBeUndefined()

    fake.session = {}
    await checkout({ identity: { "given-name": "Alex", "family-name": "Mercer", email: "alex@example.com", "address-line1": "5 Oak Ave", city: "Brooklyn", "postal-code": "11215", country: "US" } })
    expect(saver.pending(1)).toMatchObject({ username: "Home", update: true, what: "address", changes: "address" })
    expect(await saver.choose(1, saver.pending(1)!.id, "save")).toEqual({ ok: true, message: "Address updated" })
    expect(saveForm()[1]).toEqual({ type: "save-form", origin: "https://www.example.com", kind: "identity", ref: HOME_REF, fields: { "address-line1": "5 Oak Ave", "postal-code": "11215" } })

    // Already saved: nothing.
    fake.session = {}
    await checkout({ identity: { ...HOME_VALUES } })
    expect(saver.pending(1)).toBeUndefined()
  })

  test("Never for this site keeps nothing; Not now holds back the same card for a day", async () => {
    fake.local[NEVER_KEY] = ["example.com"]
    await checkout({ card: TYPED })
    expect(saver.pending(1)).toBeUndefined()
    expect(host.requests).toEqual([])
    fake.local[NEVER_KEY] = []
    await checkout({ card: TYPED })
    await saver.choose(1, saver.pending(1)!.id, "later")
    fake.session = { notNow: fake.session.notNow, notNowSalt: fake.session.notNowSalt }
    await checkout({ card: TYPED })
    expect(saver.pending(1)).toBeUndefined()
    // Never from the offer turns the site off.
    await checkout({ card: { ...TYPED, number: "5555555555554444", brand: "Mastercard" } })
    await saver.choose(1, saver.pending(1)!.id, "never")
    expect(fake.local[NEVER_KEY]).toEqual(["example.com"])
  })

  test("a submit that was turned down, or posted back to its page, offers nothing", async () => {
    fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
    await saver.formCapture(top(), { card: TYPED, submission: 1 })
    await saver.formOutcome(top(), 1, false)
    await saver.formOutcome(top(), 1, true)
    expect(saver.pending(1)).toBeUndefined()
    // The same page back as a new document, its card fields showing again.
    await saver.formCapture(top(), { card: TYPED, submission: 2 })
    const again = { ...CHECKOUT, documentId: "checkout-doc-2" }
    fake.frames["1:0"] = { ...again, parentFrameId: -1 }
    saver.formFrames = () => [{ tabId: 1, frameId: 0, documentId: again.documentId, origin: SITE, kinds: ["card"], form: 1 }]
    await saver.settled(pageSender({ url: again.url, documentId: again.documentId }))
    await settleTimers()
    expect(saver.pending(1)).toBeUndefined()
    // Another page next: it went through.
    await saver.formCapture(pageSender({ url: again.url, documentId: again.documentId }), { card: TYPED, submission: 1 })
    fake.frames["1:0"] = { url: "https://www.example.com/thanks", documentId: "thanks-doc", parentFrameId: -1 }
    saver.formFrames = () => []
    await saver.settled(pageSender({ url: "https://www.example.com/thanks", documentId: "thanks-doc" }))
    await waitFor(() => saver.pending(1) !== undefined)
    expect(saver.pending(1)?.username).toBe("Visa •••• 5556")
  })

  test("an outcome from another document or for an older submit says nothing", async () => {
    fake.frames["1:0"] = { ...CHECKOUT, parentFrameId: -1 }
    await saver.formCapture(top(), { card: TYPED, submission: 2 })
    await saver.formOutcome(top({ documentId: "other" }), 2, true)
    await saver.formOutcome(top(), 1, true)
    expect(saver.pending(1)).toBeUndefined()
    // Leaving for another site forgets what was typed.
    saver.navigated(1, "https://elsewhere.net/")
    await saver.formOutcome(top(), 2, true)
    expect(host.requests).toEqual([])
  })

  test("a vault that can't save forms gets nothing kept", async () => {
    host.host.capabilities = ["list", "fill", "forms"]
    await checkout({ card: TYPED })
    expect(host.requests).toEqual([])
  })
})

describe("what a form save offers", () => {
  test("a card: by last four digits and brand, with only what changed", () => {
    const visa = { number: "4242424242424242", brand: "Visa" }
    expect(cardPlan({ ...visa, expiry: "2028-08" }, CARDS)).toBeNull()
    expect(cardPlan({ ...visa, cardholder: "ALEX  MERCER" }, CARDS)).toBeNull()
    expect(cardPlan({ ...visa, cardholder: "Alex Lovelace" }, CARDS)).toMatchObject({ ref: VISA_REF, fields: { cardholder: "Alex Lovelace" }, label: "Visa •••• 4242", what: "card", change: "Name on card: Alex Lovelace" })
    // Another brand with the same last four is another card; so is one whose brand isn't known on either side.
    expect(cardPlan({ number: "5105105105104242", brand: "Mastercard" }, CARDS)?.ref).toBeUndefined()
    expect(cardPlan({ number: "4242424242424242" }, CARDS)?.ref).toBeUndefined()
    expect(cardPlan({ ...visa, expiry: "2031-01" }, [{ ...CARDS[0], brand: undefined }])?.ref).toBeUndefined()
    expect(cardPlan({ expiry: "2030-01" }, CARDS)).toBeNull()
    // Only what the user typed changes a card: an expiry the page put there doesn't.
    const typedNumber: Trust = { typed: new Set(["number"]), filled: new Set() }
    expect(cardPlan({ ...visa, expiry: "2031-01" }, CARDS, typedNumber)).toBeNull()
    // A label shows a long brand cut short.
    expect(cardPlan({ number: "4242424242424242", brand: "A".repeat(100) }, [])?.label).toBe(`${"A".repeat(20)} •••• 4242`)
  })

  test("a card's values never include a security code, and a number only as digits", () => {
    expect(cleanCard({ number: "4242424242424242", cvv: "123", pin: "1234", expiry: "2028-08" })).toEqual({ number: "4242424242424242", expiry: "2028-08", brand: "Visa" })
    expect(cleanCard({ number: "4242 4242", expiry: "08/28", cardholder: "Alex" })).toEqual({ cardholder: "Alex" })
    expect(cleanCard({ cvv: "123" })).toBeUndefined()
    // The brand only from the number: never what the page says.
    expect(cleanCard({ number: "4242424242424242", brand: "Mastercard" })?.brand).toBe("Visa")
    expect(cleanCard({ brand: "American Express" })).toBeUndefined()
  })

  test("an identity: one group changed is an update, two is a new identity, too little is nothing", () => {
    const home = { ref: HOME_REF, values: HOME_VALUES }
    expect(identityPlan({ "given-name": "Alex", "family-name": "Mercer", email: "alex@example.com", phone: "(415) 555-0199" }, [{ ...home, title: "Home" }])).toMatchObject({ ref: HOME_REF, fields: { phone: "(415) 555-0199" }, label: "Home", what: "details", changes: "phone" })
    // A swapped email the user didn't type is neither compared nor written.
    const trust: Trust = { typed: new Set(["given-name", "family-name", "phone"]), filled: new Set() }
    expect(identityPlan({ "given-name": "Alex", "family-name": "Mercer", email: "evil@example.net", phone: "(415) 555-0199" }, [home], trust)).toMatchObject({ ref: HOME_REF, fields: { phone: "(415) 555-0199" }, changes: "phone" })
    // Values Deadbolt filled from Home are written back to Home only, and only if changed.
    const fromHome: Trust = { typed: new Set(["phone"]), filled: new Set(["given-name", "family-name", "email"]), from: HOME_REF }
    expect(identityPlan({ "given-name": "Alex", "family-name": "Mercer", email: "alex@example.com", phone: "(415) 555-0199" }, [home], fromHome)?.fields).toEqual({ phone: "(415) 555-0199" })
    // A phone written another way is the same phone.
    expect(identityPlan({ "given-name": "Alex", "family-name": "Mercer", email: "alex@example.com", phone: "(415) 555-0123" }, [home])).toBeNull()
    expect(identityPlan({ "given-name": "Ada", "family-name": "Lovelace", "address-line1": "1 Main St", city: "Springfield" }, [home])?.ref).toBeUndefined()
    expect(identityPlan({ email: "alex@example.com" }, [home])).toBeNull()
    expect(identityPlan({ "given-name": "Alex", email: "alex@example.com" }, [])).toBeNull()
  })
})

/** Lets timers and promises run for a moment. */
const settleTimers = () => Bun.sleep(5)

test.each(["https://example.com", "example.com", "https://other.test"])("a provider link at %s suppresses only same-site duplicate sign-in offers", async (savedUrl) => {
  const origin = "https://app.example.com"
  const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin }
  fake.frames["1:0"] = { url: origin, documentId: target.documentId }
  const account = { ...ACCOUNTS[0], username: "alex@gmail.com", urls: ["https://google.com"] }
  host.host.send = (async () => ({
    type: "list", site: "example.com",
    accounts: [{ ...ACCOUNTS[0], hasPassword: false, urls: [savedUrl], signIn: { provider: "google", account: " ALEX@gmail.com " } }],
  })) as typeof host.host.send
  expect(await saver.offerSignInLink(target, provider("google"), [account], () => true)).toBe(true)
  const duplicate = savedUrl !== "https://other.test"
  expect(saver.pending(1)?.what).toBe(duplicate ? undefined : "signin")
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(!duplicate)
  saver.forgetAll()
})

test("retrying a lone password form with a generated password drops any held typed password", async () => {
  await saver.capture(pageSender(), { username: "new@example.com", password: "old-typed-password", kind: "login", roles: ["email", "password"], title: "Example", submission: 1 })
  await saver.capture(pageSender(), { username: "new@example.com", generated: "g1", kind: "login", roles: ["email", "password"], title: "Example", submission: 2 })
  fake.frames["1:0"] = HOME
  await saver.settled(pageSender(HOME))
  const checks = requests("check")
  expect(checks).toHaveLength(1)
  expect(checks[0]).toMatchObject({ type: "check", username: "new@example.com", generated: "g1" })
  expect((checks[0] as Record<string, unknown>).password).toBeUndefined()
  saver.forgetAll()
})

test("username-less generated password reset redirecting to /login offers to save and never drops the generated password", async () => {
  const resetPage = { url: "https://www.example.com/resetpassword.aspx", documentId: "reset-doc" }
  const loginPage = { url: "https://www.example.com/myaccount/login/", documentId: "login-doc" }
  fake.frames["1:0"] = resetPage
  await saver.capture(pageSender(resetPage), { generated: "g-reset", kind: "change-password", roles: ["new-password"], title: "Reset Password", submission: 1 })
  // Redirect to a different URL showing a clean login form with empty password box (no error).
  fake.frames["1:0"] = loginPage
  fake.answer = (m) => (m.type === "db:probe" ? { loginForm: true, passwordEmpty: true, mfa: false, error: false, challenge: false, account: false, signOut: false, loginish: true } : true)
  host.host.send = (async (req: Record<string, unknown>) => {
    host.requests.push(req as never)
    if (req.type === "list") return { type: "list", site: "example.com", accounts: [] }
    if (req.type === "save") return { type: "save", login: "v:1", created: true }
    return { type: "done" }
  }) as typeof host.host.send
  await saver.page(pageSender(loginPage), "login", ["username", "password"])
  const offer = saver.pending(1)
  expect(offer).toMatchObject({ site: "example.com", username: "example.com", update: false })
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(true)
  const chosen = await saver.choose(1, offer!.id, "save")
  expect(chosen.ok).toBe(true)
  expect(requests("save")[0]).toMatchObject({ type: "save", entry: { username: "", generated: "g-reset" } })
  saver.forgetAll()
})

test("username-less generated password reset updates the sole saved login for that site with saveNew fallback", async () => {
  const resetPage = { url: "https://www.example.com/resetpassword.aspx", documentId: "reset-doc-2" }
  const loginPage = { url: "https://www.example.com/myaccount/login/", documentId: "login-doc-2" }
  fake.frames["1:0"] = resetPage
  await saver.capture(pageSender(resetPage), { generated: "g-reset-2", kind: "change-password", roles: ["new-password"], title: "Reset Password", submission: 1 })
  fake.frames["1:0"] = loginPage
  fake.answer = (m) => (m.type === "db:probe" ? { loginForm: true, passwordEmpty: true, mfa: false, error: false, challenge: false, account: false, signOut: false, loginish: true } : true)
  host.host.send = (async (req: Record<string, unknown>) => {
    host.requests.push(req as never)
    if (req.type === "list") return { type: "list", site: "example.com", accounts: [{ ...ACCOUNTS[0], username: "kit", hasPassword: true, urls: ["https://example.com"] }] }
    if (req.type === "save") return { type: "save", login: ACCOUNTS[0].ref, created: false }
    return { type: "done" }
  }) as typeof host.host.send
  await saver.page(pageSender(loginPage), "login", ["username", "password"])
  const offer = saver.pending(1)
  expect(offer).toMatchObject({ site: "example.com", username: "kit", update: true, saveNew: true })
  const chosen = await saver.choose(1, offer!.id, "save")
  expect(chosen.ok).toBe(true)
  expect(requests("save")[0]).toMatchObject({ type: "save", ref: ACCOUNTS[0].ref, entry: { username: "kit", generated: "g-reset-2" } })
  saver.forgetAll()
})

test.each([
  ["a reset link", "change-password", { generated: "g-reset" }, "/reset/9f86d081884c7d659a2feaa0c55ad015", "/reset"],
  ["an invite link", "signup", { username: "new@example.com", newPassword: "a new one" }, "/invite/3f2b8c1e-5d47-4a9b-8e21-7c6f0b1d2a34", "/invite"],
])("%s saves its login without the link's token", async (_, kind, values, path, saved) => {
  const link = { url: `${SITE}${path}`, documentId: "link-doc" }
  fake.frames["1:0"] = link
  await saver.capture(pageSender(link), { ...values, kind, roles: ["new-password"], title: "Set your password", submission: 1 })
  fake.frames["1:0"] = HOME
  fake.facts = { signOut: true }
  host.host.send = (async (req: Record<string, unknown>) => {
    host.requests.push(req as never)
    if (req.type === "list") return { type: "list", site: "example.com", accounts: [] }
    if (req.type === "check") return { type: "check", status: "new", matches: [] }
    return { type: "save", login: "v:1", created: true }
  }) as typeof host.host.send
  await saver.settled(pageSender(HOME))
  expect(await saver.choose(1, saver.pending(1)!.id, "save")).toMatchObject({ ok: true })
  expect(requests("save")).toMatchObject([{ origin: SITE, entry: { url: `${SITE}${saved}` } }])
})

describe("generated reset postbacks", () => {
  const target = { origin: SITE, tabId: 1, frameId: 0, documentId: "reset-doc" }
  const source = { url: `${SITE}/resetpassword.aspx`, title: "Reset password", kind: "change-password" } as const
  const login = { url: `${SITE}/myaccount/login/`, documentId: "login-doc" }
  const start = async () => {
    fake.frames["1:0"] = { url: source.url, documentId: target.documentId }
    await saver.noteGenerated(target, source, "kept")
    expect(requests("list")).toHaveLength(0)
    expect(requests("check")).toHaveLength(0)
    expect(saver.pending(1)).toBeUndefined()
  }
  const redirect = async (transition = "form_submit") => {
    fake.frames["1:0"] = login
    saver.navigated(1, login.url, transition)
    await saver.page(pageSender(login), "login", ["username", "password"])
  }
  beforeEach(() => { fake.facts = { loginForm: true, passwordEmpty: true, loginish: true } })

  test.each(["dashboard", "verify-email"])("a postback to /%s retains its generated password", async path => {
    await start()
    const next = { url: `${SITE}/${path}`, documentId: "next" }
    fake.frames["1:0"] = next
    saver.navigated(1, next.url, "form_submit")
    fake.facts = path === "dashboard" ? { signOut: true } : { loginish: true }
    await saver.settled(pageSender(next))
    expect(fake.delivered.filter(d => d.message.type === "db:surface")).toHaveLength(1)
    expect(requests("save")).toHaveLength(0)
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(requests("save")).toMatchObject([{ origin: SITE, entry: { generated: "kept" } }])
  })

  test("a failed lookup still offers an explicit save without guessing an update", async () => {
    await start()
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req: RequestBody) => {
      if (req.type === "list") throw new Error("listing unavailable")
      return send(req)
    }) as typeof host.host.send
    await redirect()
    expect(saver.pending(1)?.update).toBe(false)
    expect(requests("save")).toHaveLength(0)
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(requests("save")[0]).not.toHaveProperty("ref")
    expect(requests("save")[0]).toMatchObject({ entry: { generated: "kept" } })
  })

  test("a kept id from a link saves without the link's token, and still sees its page posted back", async () => {
    const link = { ...source, url: `${SITE}/reset/9f86d081884c7d659a2feaa0c55ad015` }
    const keep = async () => {
      fake.frames["1:0"] = { url: link.url, documentId: target.documentId }
      await saver.noteGenerated(target, link, "kept")
      await saver.capture(pageSender({ url: link.url, documentId: target.documentId }), { generated: "kept", kind: "change-password", roles: ["new-password"] })
    }
    await keep()
    await saver.page(pageSender({ url: link.url, documentId: "again" }), "change-password", ["new-password"])
    await redirect()
    expect(saver.pending(1)).toBeUndefined()
    await keep()
    await redirect()
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(requests("save")).toMatchObject([{ origin: SITE, entry: { url: `${SITE}/reset`, generated: "kept" } }])
  })

  test("a postback without capture uses the kept id, without declaring a sign-in", async () => {
    await start()
    let signedIn = false
    saver.signedIn = () => { signedIn = true }
    await redirect()
    expect(signedIn).toBe(false)
    expect(fake.badges[1]).toBe("1")
    expect(fake.delivered.filter(d => d.message.type === "db:surface")).toHaveLength(1)
    expect(requests("save")).toHaveLength(0)
    await saver.choose(1, saver.pending(1)!.id, "save")
    expect(requests("save")).toMatchObject([{ origin: SITE, entry: { url: source.url, generated: "kept" } }])
  })

  test("a kept password alone is not evidence of success on a quiet page", async () => {
    await start()
    fake.facts = { signOut: true }
    await saver.settled(pageSender({ url: source.url, documentId: target.documentId }))
    expect(requests("list")).toHaveLength(0)
    expect(saver.pending(1)).toBeUndefined()
    saver.forgetAll()
  })

  test("a username-only capture joins the same document's kept password", async () => {
    await start()
    await saver.capture(pageSender({ url: source.url, documentId: "other-doc" }), { username: "unrelated" })
    await saver.capture(pageSender({ url: source.url, documentId: target.documentId }), { username: "new@example.com" })
    await redirect()
    expect(requests("check")).toMatchObject([{ username: "new@example.com", generated: "kept" }])
    saver.forgetAll()
  })

  test("a real submit adds the username and a second check only badges", async () => {
    await start()
    await saver.capture(pageSender({ url: source.url, documentId: target.documentId }), {
      generated: "kept", username: "new@example.com", kind: source.kind, submission: 1, roles: ["new-password"],
    })
    fake.session["opened:example.com"] = Date.now()
    await redirect("link")
    expect(requests("check")).toEqual([{ type: "check", origin: SITE, username: "new@example.com", generated: "kept" }])
    expect(fake.badges[1]).toBe("1")
    expect(fake.delivered.some(d => d.message.type === "db:surface")).toBe(false)
  })

  test.each(["edit", "postback", "typed", "link", "reload", "lock", "closed", "offsite", "never", "error", "challenge", "mfa"])(
    "%s does not offer a generated reset", async reason => {
      if (reason === "never") fake.local[NEVER_KEY] = ["example.com"]
      await start()
      if (reason === "edit") saver.edited(pageSender({ url: source.url, documentId: target.documentId }), "kept")
      if (reason === "postback") await saver.page(pageSender({ url: source.url, documentId: "retry" }), source.kind, ["new-password"])
      if (reason === "lock") saver.forgetAll()
      if (reason === "closed") saver.forgetTab(1)
      if (reason === "offsite") saver.navigated(1, "https://example.net/")
      if (reason === "error" || reason === "challenge" || reason === "mfa") fake.facts = { loginForm: true, [reason]: true }
      await redirect(["typed", "link", "reload"].includes(reason) ? reason : "form_submit")
      expect(saver.pending(1)).toBeUndefined()
      expect(requests("list")).toHaveLength(0)
      expect(requests("check")).toHaveLength(0)
      saver.forgetAll()
    },
  )

  test("a successful in-place submit that removes the fields still offers through quiet settle", async () => {
    await start()
    const sender = pageSender({ url: source.url, documentId: target.documentId })
    await saver.capture(sender, { generated: "kept", kind: source.kind, roles: ["new-password"], submission: 1 })
    fake.facts = {}
    await saver.settled(sender)
    expect(saver.pending(1)).toBeDefined()
    expect(fake.badges[1]).toBe("1")
    expect(requests("save")).toHaveLength(0)
    saver.forgetAll()
  })
})

test("a generated SPA reset reserves the corner across a same-document redirect and account selection", async () => {
  const reset = { url: `${SITE}/reset`, documentId: "spa" }
  const login = { url: `${SITE}/login`, documentId: "spa" }
  fake.frames["1:0"] = reset
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") return send(req)
    expect(saver.occupiesCorner(1)).toBe(true)
    return { type: "list", site: "example.com", accounts: ACCOUNTS.map(a => ({ ...a, urls: [SITE] })) }
  }) as typeof host.host.send
  await saver.capture(pageSender(reset), { generated: "kept", kind: "change-password", roles: ["new-password"] })
  fake.frames["1:0"] = login
  saver.navigated(1, login.url)
  fake.facts = { loginForm: true, passwordEmpty: true }
  await saver.page(pageSender(login), "login", ["username", "password"])
  expect(saver.pending(1)).toMatchObject({ update: false })
  expect(saver.occupiesCorner(1)).toBe(true)
  await saver.choose(1, saver.pending(1)!.id, "save")
  expect(requests("save")).toMatchObject([{ entry: { username: "", generated: "kept" } }])
  expect(requests("save")[0]).not.toHaveProperty("ref")
  expect(saver.occupiesCorner(1)).toBe(false)
})
