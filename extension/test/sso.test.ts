import { afterEach, beforeEach, expect, test } from "bun:test"
import { ManualSso, SSO_TTL_MS } from "../src/bg/sso"
import { Saver, NEVER_KEY } from "../src/bg/save"
import { provider } from "../src/signin"
import type { Account, RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, pageSender, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome, host: FakeHost, saver: Saver, sso: ManualSso, now: number
let accounts: Account[]
let active = false
const google: Account = { ...ACCOUNTS[0], username: "alex@gmail.com", urls: ["https://google.com"] }
const url = "https://accounts.google.com/AccountChooser"
const app = "https://app.test"
const providerSender = () => pageSender({ url, origin: "https://accounts.google.com" })
const appSender = () => pageSender({ url: app, origin: app })
const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: app }
const enter = () => sso.navigated({ tabId: 1, frameId: 0, url })
const home = () => { fake.frames["1:0"] = { url: app, documentId: "top-doc" }; saver.navigated(1, app) }

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  accounts = [google]
  active = false
  now = Date.now()
  saver = new Saver(host.host)
  sso = new ManualSso(host.host, { active: () => active }, saver, () => now)
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => req.type === "list"
    ? { type: "list", site: new URL(req.origin).hostname, accounts: req.origin === app ? [] : accounts }
    : send(req)) as typeof host.host.send
})
afterEach(() => saver.forgetAll())

test("confirmed manual chooser sign-in offers and saves a provider reference, never a password", async () => {
  enter()
  await sso.notedAccount(providerSender(), google.username)
  home()
  await sso.settled(appSender())
  const offer = saver.pending(1)!
  expect(offer.what).toBe("signin")
  expect(offer.username).toBe("Google · alex@gmail.com")
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(true)
  expect((await saver.choose(1, offer.id, "save")).ok).toBe(true)
  const req = host.requests.find((r) => r.type === "save")
  expect(req?.type === "save" && req.entry).toEqual({ title: "app.test", url: app + "/", signIn: { provider: "google", account: google.ref } })
})

test.each(["https://www.icloud.com/", "https://icloud.com/"])("Apple's first-party destination %s never offers an Apple SSO link", async (destination) => {
  accounts = [{ ...google, urls: ["https://appleid.apple.com"] }]
  sso.navigated({ tabId: 1, frameId: 0, url: "https://appleid.apple.com/auth/authorize" })
  fake.frames["1:0"] = { url: destination, documentId: "top-doc" }
  saver.navigated(1, destination)
  await sso.settled(pageSender({ url: destination, origin: new URL(destination).origin }))
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:probe")).toBe(false)
})

test("fallback requires exactly one account and an observed name must match", async () => {
  enter()
  accounts.push({ ...google, ref: "other", username: "other@gmail.com" })
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
  enter()
  await sso.notedAccount(providerSender(), "missing@gmail.com")
  accounts = [google]
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
})

test("an ordinary page or subframe cannot plant the selected account", async () => {
  enter()
  await sso.notedAccount(appSender(), "missing@gmail.com")
  await sso.notedAccount({ ...providerSender(), frameId: 2 }, "missing@gmail.com")
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)?.username).toBe("Google · alex@gmail.com")
})

test.each(["lock", "expiry", "typed", "chain"] as const)("%s revokes a manual attempt", async (why) => {
  enter()
  if (why === "lock") { host.setStatus({ state: "locked" }); host.setStatus({ state: "ready", version: "1" }) }
  if (why === "expiry") now += SSO_TTL_MS
  if (why === "typed") sso.navigated({ tabId: 1, frameId: 0, url: app, transitionType: "typed" })
  if (why === "chain") active = true
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
})

test("a provider popup closing hands its attempt to the opener", async () => {
  sso.opened({ sourceTabId: 1, tabId: 2, url })
  sso.closed(2)
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)?.what).toBe("signin")
})

test("likely outcomes and Never sites never show an SSO offer", async () => {
  enter()
  home()
  fake.facts = {}
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
  fake.facts = { account: true }
  fake.local[NEVER_KEY] = ["app.test"]
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
})

test("even a no-match confirmed check consumes the shared ten-minute surface budget", async () => {
  home()
  expect(await saver.offerSignInLink(target, provider("google"), undefined, () => true)).toBe(true)
  await saver.offerSignInLink(target, provider("google"), google, () => true)
  expect(saver.pending(1)?.what).toBe("signin")
  expect(fake.badges[1]).toBe("1")
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
})

test("Not now holds the same sign-in back and lock during lookup cannot publish", async () => {
  home()
  await saver.offerSignInLink(target, provider("google"), google, () => true)
  await saver.choose(1, saver.pending(1)!.id, "later")
  await saver.offerSignInLink(target, provider("google"), google, () => true)
  expect(saver.pending(1)).toBeUndefined()
  expect(await saver.offerSignInLink(target, provider("google"), google, () => false)).toBe(false)
})

test("a site already linked to the same provider account gets no duplicate offer", async () => {
  home()
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => req.type === "list" && req.origin === app
    ? { type: "list", site: "app.test", accounts: [{ ...google, urls: [app], signIn: { provider: "google", account: google.username } }] }
    : send(req)) as typeof host.host.send
  expect(await saver.offerSignInLink(target, provider("google"), google, () => true)).toBe(true)
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
  expect(fake.delivered.find((d) => d.message.type === "db:probe")?.message).toEqual({ type: "db:probe" })
})

test("locking during provider lookup revokes publication even after unlocking again", async () => {
  enter()
  home()
  let release!: () => void
  const waiting = new Promise<void>((resolve) => { release = resolve })
  host.host.send = (async () => {
    await waiting
    return { type: "list", site: "google.com", accounts: [google] }
  }) as typeof host.host.send
  const settling = sso.settled(appSender())
  await Promise.resolve()
  host.setStatus({ state: "locked" })
  host.setStatus({ state: "ready", version: "1" })
  release()
  await settling
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
})

test.each(["https://mail.google.com/mail/u/0", "https://calendar.google.com/calendar", "https://sites.google.com/view/app"])("Google's own destination %s never offers a Google SSO link", async (destination) => {
  enter()
  const origin = new URL(destination).origin
  fake.frames["1:0"] = { url: destination, documentId: "top-doc" }
  await sso.settled(pageSender({ url: destination, origin }))
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:probe")).toBe(false)
})

test.each(["https://discord.com/channels/@me", "https://gitlab.com/dashboard/projects"])("Google sign-in into %s is a relying-party sign-in", async (destination) => {
  enter()
  const origin = new URL(destination).origin
  fake.frames["1:0"] = { url: destination, documentId: "top-doc" }
  await sso.settled(pageSender({ url: destination, origin }))
  expect(saver.pending(1)?.what).toBe("signin")
})

test("another provider's active login page never counts as a completed relying-party sign-in", async () => {
  enter()
  const destination = "https://gitlab.com/users/sign_in"
  fake.frames["1:0"] = { url: destination, documentId: "top-doc" }
  await sso.settled(pageSender({ url: destination, origin: "https://gitlab.com" }))
  expect(saver.pending(1)).toBeUndefined()
})

test.each([false, true])("same-site pushState preserves an in-flight SSO save; cross-site=%s", async (crossSite) => {
  // No earlier password capture/page report populated Saver's site map.
  fake.frames["1:0"] = { url: app, documentId: "top-doc" }
  let started!: () => void, release!: () => void
  const atLookup = new Promise<void>((resolve) => { started = resolve })
  const blocked = new Promise<void>((resolve) => { release = resolve })
  host.host.send = (async () => { started(); await blocked; return { type: "list", site: "app.test", accounts: [] } }) as typeof host.host.send
  const saving = saver.offerSignInLink(target, provider("google"), google, () => true)
  await atLookup
  const next = crossSite ? "https://other.test/home" : app + "/home"
  fake.frames["1:0"].url = next
  saver.navigated(1, next)
  release()
  await saving
  expect(saver.pending(1)?.what).toBe(crossSite ? undefined : "signin")
})

test("a failed relying-party list leaves the manual save retryable", async () => {
  home()
  host.host.send = (async () => { throw new Error("unavailable") }) as typeof host.host.send
  expect(await saver.offerSignInLink(target, provider("google"), google, () => true)).toBe(false)
  expect(saver.pending(1)).toBeUndefined()
})

test.each(["provider lookup", "save lookup"])("OAuth popup closing during %s preserves the opener's offer and consumes the attempt", async (phase) => {
  sso.opened({ sourceTabId: 1, tabId: 2, url })
  home()
  let entered!: () => void, release!: () => void
  const blocked = new Promise<void>((resolve) => { entered = resolve })
  const wait = new Promise<void>((resolve) => { release = resolve })
  const send = host.host.send.bind(host.host)
  let queries = 0
  host.host.send = (async (req: RequestBody) => {
    if (req.type === "list") {
      queries++
      if ((req.origin === app) === (phase === "save lookup")) { entered(); await wait }
    }
    return send(req)
  }) as typeof host.host.send
  const settling = sso.settled(appSender())
  await blocked
  sso.closed(2)
  release()
  await settling
  expect(saver.pending(1)?.what).toBe("signin")
  expect(fake.delivered.some((d) => d.tabId === 1 && d.message.type === "db:surface")).toBe(true)
  const before = queries
  await sso.settled(appSender())
  expect(queries).toBe(before)
})

test.each([1, 2])("a provider chain taking over tab %s revokes an in-flight popup attempt", async (tabId) => {
  let chainTab: number | undefined
  sso = new ManualSso(host.host, { active: (tab) => tab === chainTab }, saver, () => now)
  sso.opened({ sourceTabId: 1, tabId: 2, url })
  home()
  let entered!: () => void, release!: () => void
  const blocked = new Promise<void>((resolve) => { entered = resolve })
  const wait = new Promise<void>((resolve) => { release = resolve })
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => { entered(); await wait; return send(req) }) as typeof host.host.send
  const settling = sso.settled(appSender())
  await blocked
  chainTab = tabId
  release()
  await settling
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
})

test("settling on the provider's own site clears the attempt so a later external link is not misattributed", async () => {
  sso.navigated({ tabId: 1, frameId: 0, url, transitionType: "link" })
  const gmail = "https://mail.google.com"
  fake.frames["1:0"] = { url: `${gmail}/mail/u/0`, documentId: "gmail-doc" }
  await sso.settled(pageSender({ url: `${gmail}/mail/u/0`, origin: gmail, documentId: "gmail-doc" }))
  expect(saver.pending(1)).toBeUndefined()
  // Clicking an ordinary link out of Gmail to an already-signed-in external site must not offer Google SSO.
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
})

test("closing a popup while a provider chain owns the opener does not copy a stale manual attempt", async () => {
  let chainTab: number | undefined
  sso = new ManualSso(host.host, { active: (tab) => tab === chainTab }, saver, () => now)
  sso.opened({ sourceTabId: 1, tabId: 2, url })
  chainTab = 1
  sso.closed(2)
  chainTab = undefined
  home()
  await sso.settled(appSender())
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:surface")).toBe(false)
})

test.each([
  ["gated X post redirect", "https://x.com/someone/status/456", "https://x.com/i/flow/login?redirect_after_login=%2Fsomeone%2Fstatus%2F456", "https://x.com"],
  ["private GitHub repo redirect", "https://github.com/org/private-repo", "https://github.com/login?return_to=https%3A%2F%2Fgithub.com%2Forg%2Fprivate-repo", "https://github.com"],
  ["direct X login wall", "https://x.com/i/flow/login?redirect_after_login=%2Fsomeone%2Fstatus%2F456", undefined, "https://x.com"],
  ["direct GitHub login wall", "https://github.com/login?return_to=%2Forg%2Fprivate-repo", undefined, "https://github.com"],
  ["bare GitHub login link", "https://github.com/login", undefined, "https://github.com"],
])("closing a target=_blank login wall (%s) never offers Save sign-in on an already-signed-in opener", async (_label, initial, redirected, saved) => {
  const hn = "https://news.ycombinator.com"
  accounts = [{ ...google, username: "alex", urls: [saved] }]
  fake.frames["1:0"] = { url: `${hn}/item?id=1`, documentId: "hn-doc" }
  sso.navigated({ tabId: 1, frameId: 0, url: `${hn}/item?id=1` })
  saver.navigated(1, `${hn}/item?id=1`)
  sso.opened({ sourceTabId: 1, tabId: 2, url: initial })
  if (redirected) sso.navigated({ tabId: 2, frameId: 0, url: redirected, transitionQualifiers: ["server_redirect"] })
  // Neither while open nor after closing may the login wall leak onto the opener tab.
  await sso.settled(pageSender({ url: `${hn}/item?id=1`, origin: hn, documentId: "hn-doc" }))
  expect(saver.pending(1)).toBeUndefined()
  sso.closed(2)
  fake.frames["1:0"] = { url: `${hn}/item?id=2`, documentId: "hn-doc-2" }
  sso.navigated({ tabId: 1, frameId: 0, url: `${hn}/item?id=2`, transitionType: "link" })
  saver.navigated(1, `${hn}/item?id=2`)
  await sso.settled(pageSender({ url: `${hn}/item?id=2`, origin: hn, documentId: "hn-doc-2" }))
  expect(saver.pending(1)).toBeUndefined()
  expect(fake.delivered.some((d) => d.message.type === "db:probe")).toBe(false)
})

test("real GitHub OAuth popup via same-site handler offers Save sign-in on the opener", async () => {
  accounts = [{ ...google, username: "alex", urls: ["https://github.com"] }]
  fake.frames["1:0"] = { url: app, documentId: "top-doc" }
  sso.navigated({ tabId: 1, frameId: 0, url: app })
  saver.navigated(1, app)
  sso.opened({ sourceTabId: 1, tabId: 2, url: `${app}/auth/github` })
  sso.navigated({ tabId: 2, frameId: 0, url: "https://github.com/login?return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1", transitionQualifiers: ["server_redirect"] })
  sso.closed(2)
  await sso.settled(appSender())
  expect(saver.pending(1)?.username).toBe("GitHub · alex")
})
