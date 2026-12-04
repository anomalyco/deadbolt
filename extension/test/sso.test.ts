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
