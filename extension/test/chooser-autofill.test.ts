import { beforeEach, expect, test } from "bun:test"
import { HostError } from "../src/bg/backend"
import { SignInWith } from "../src/bg/signinwith"
import { Autofill } from "../src/bg/autofill"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { ACCOUNTS, fakeHost, installChrome, settle, type FakeChrome, type FakeHost } from "./chrome"
import type { RequestBody } from "../src/protocol"

let fake: FakeChrome, host: FakeHost, autofill: Autofill
const origin = "https://accounts.google.com"
const report: AuthReport = { loginForm: false, loginRoute: true, entry: true, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false, action: "tile-action" }
beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  fake.local[SIGNIN_SETTING] = true
  fake.frames["1:0"] = { url: origin + "/AccountChooser", documentId: "top-doc" }
  autofill = new Autofill(host.host)
  host.host.send = (async (req: RequestBody) => {
    if (req.type !== "list") throw new Error("unexpected secret request")
    return { type: "list", site: "google.com", accounts: [{ ...ACCOUNTS[0], username: "alex@gmail.com", urls: ["https://google.com"] }] }
  }) as typeof host.host.send
  fake.answer = (m) => m.type === "db:auth-probe" ? report : m.type === "db:signin-go" ? "tile" : true
})

test("popup Fill on a chooser uses a fresh account and arms the submitted username step", async () => {
  expect((await autofill.popupFill(1, ACCOUNTS[0].ref)).ok).toBe(true)
  expect(fake.delivered.find((d) => d.message.type === "db:signin-go")?.message).toEqual({ type: "db:signin-go", action: "tile-action", account: "alex@gmail.com" })
  expect(fake.session["session:1"]).toMatchObject({ filled: ["username"], automatic: true })
  expect(fake.delivered.some((d) => d.message.type === "db:fill")).toBe(false)
})

test("an entry on an ordinary page never receives the vault username", async () => {
  const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: "https://app.test" }
  fake.frames["1:0"] = { url: target.origin, documentId: "top-doc" }
  fake.answer = (m) => m.type === "db:signin-go" ? "entry" : true
  const account = { ...ACCOUNTS[0], urls: [target.origin] }
  expect((await autofill.startAutomatic(target, account, "entry")).ok).toBe(true)
  expect(fake.delivered.find((d) => d.message.type === "db:signin-go")?.message).toEqual({ type: "db:signin-go", action: "entry" })
})

test("chooser lookup does not reuse a stale list or admit a user-content saved host", async () => {
  await autofill.list(origin)
  host.host.send = (async () => ({ type: "list", site: "google.com", accounts: [{ ...ACCOUNTS[0], urls: ["https://sites.google.com"] }] })) as typeof host.host.send
  expect((await autofill.popupFill(1, ACCOUNTS[0].ref)).ok).toBe(false)
  expect(fake.delivered.some((d) => d.message.type === "db:signin-go")).toBe(false)
})

test("popup Sign in takes the provider route; Fill still rejects passwordless linked items", async () => {
  const site = "https://app.test"
  fake.frames["1:0"] = { url: site + "/login", documentId: "top-doc" }
  const linked = { ...ACCOUNTS[0], hasPassword: false, urls: [site], signIn: { provider: "google", account: "alex@gmail.com" } }
  const starts: unknown[] = []
  autofill = new Autofill(host.host, undefined, undefined, undefined, {
    active: () => false,
    start: async (...args) => { starts.push(args); return { ok: true } },
  })
  host.host.send = (async () => ({ type: "list", site: "app.test", accounts: [linked] })) as typeof host.host.send
  expect(await autofill.popupFill(1, linked.ref)).toEqual({ ok: false, message: "This login signs in with another account." })
  expect(starts).toHaveLength(0)
  expect((await autofill.popupSignIn(1, linked)).ok).toBe(true)
  expect(starts).toHaveLength(1)
  expect(fake.delivered.some((d) => d.message.type === "db:fill")).toBe(false)
  fake.local[SIGNIN_SETTING] = false
  expect((await autofill.popupSignIn(1, linked)).ok).toBe(true)
  expect(starts).toHaveLength(1)
  expect(fake.delivered.some((d) => d.message.type === "db:point")).toBe(true)
})

test.each([true, false])("popup linked sign-in falls back to a guided provider button; exact origin=%s", async (exact) => {
  const site = "https://app.test"
  fake.frames["1:0"] = { url: site + "/login", documentId: "top-doc" }
  const linked = { ...ACCOUNTS[0], hasPassword: false, urls: [exact ? site : "https://www.app.test"], signIn: { provider: "google", account: "alex@gmail.com" } }
  const guided = new SignInWith(host.host)
  let starts = 0
  autofill = new Autofill(host.host, undefined, undefined, guided, {
    active: () => false,
    start: async () => { starts++; return { ok: false, message: "No automatic route" } },
  })
  try {
    expect(await autofill.popupSignIn(1, linked)).toEqual({ ok: true })
    expect(starts).toBe(exact ? 1 : 0)
    expect(guided.accountFor(1, origin)).toBe("alex@gmail.com")
    expect(fake.delivered.find((d) => d.message.type === "db:point")?.message).toEqual({ type: "db:point", provider: "google" })
  } finally { guided.end(1) }
})

test("popup Fill reports a host failure instead of rejecting", async () => {
  host.host.send = (async () => { throw new HostError("locked", "Vault locked") }) as typeof host.host.send
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: false, message: "Vault locked" })
})

test("locking while a chooser click is pending cannot re-arm its automatic flow", async () => {
  let release!: () => void, entered!: () => void
  const clicked = new Promise<void>((resolve) => { entered = resolve })
  const wait = new Promise<void>((resolve) => { release = resolve })
  fake.answer = async (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:signin-go") { entered(); await wait; return "tile" }
    return true
  }
  const filling = autofill.popupFill(1, ACCOUNTS[0].ref)
  await clicked
  host.setStatus({ state: "locked" })
  release()
  await filling
  expect(fake.session["session:1"]).toBeUndefined()
})

test("navigation cancellation is serialized after an in-flight chooser flow write", async () => {
  let release!: () => void, entered!: () => void
  const writing = new Promise<void>((resolve) => { entered = resolve })
  const wait = new Promise<void>((resolve) => { release = resolve })
  const set = chrome.storage.session.set.bind(chrome.storage.session)
  chrome.storage.session.set = (async (items: Record<string, unknown>) => {
    if ((items["session:1"] as { filled?: string[] } | undefined)?.filled?.includes("username")) { entered(); await wait }
    await set(items)
  }) as typeof chrome.storage.session.set
  const filling = autofill.popupFill(1, ACCOUNTS[0].ref)
  await writing
  const cancelling = autofill.navigated({ tabId: 1, frameId: 0, url: "https://elsewhere.test", transitionType: "typed" })
  await settle()
  release()
  await Promise.all([filling, cancelling])
  expect(fake.session["session:1"]).toBeUndefined()
})

test("chooser tile records note-used, serializes a racing password step, and cleans up without deadlocking on false", async () => {
  const seen: RequestBody[] = []
  host.host.send = (async (req: RequestBody) => {
    seen.push(req)
    if (req.type === "list") {
      return { type: "list", site: "google.com", accounts: [{ ...ACCOUNTS[0], username: "alex@acme.test", urls: ["https://accounts.google.com"], hasPassword: true }] }
    }
    if (req.type === "note-used") return { type: "note-used" }
    if (req.type === "fill") return { type: "fill", password: "fixture-password" }
    throw new Error(`unexpected request: ${req.type}`)
  }) as typeof host.host.send

  let releaseGo!: () => void, enteredGo!: () => void
  const goEntered = new Promise<void>((r) => (enteredGo = r))
  const goWait = new Promise<void>((r) => (releaseGo = r))
  fake.answer = async (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:signin-go") { enteredGo(); await goWait; return "tile" }
    if (m.type === "db:approve") return { approval: "app-1", roles: ["password"] }
    if (m.type === "db:fill") return { filled: ["password"] }
    if (m.type === "db:signin-submit") return true
    return true
  }

  const filling = autofill.popupFill(1, ACCOUNTS[0].ref)
  await goEntered
  // SPA transitions straight to password while db:signin-go is still resolving.
  const sender = { id: chrome.runtime.id, tab: { id: 1 }, frameId: 0, documentId: "top-doc", origin, url: origin + "/v3/signin/challenge/pwd" } as chrome.runtime.MessageSender
  const racing = autofill.page(sender, "login", ["password"], 2, true, false, false)
  releaseGo()
  await Promise.all([filling, racing])
  await settle()

  expect(seen).toContainEqual({ type: "note-used", origin, ref: ACCOUNTS[0].ref })
  expect(seen.some((r) => r.type === "fill" && r.want.includes("password"))).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:signin-submit")).toBe(true)

  // False reply from db:signin-go must clean up inside serial without deadlocking.
  await autofill.navigated({ tabId: 1, frameId: 0, url: origin + "/AccountChooser", transitionType: "typed" })
  fake.answer = (m) => (m.type === "db:auth-probe" ? report : m.type === "db:signin-go" ? false : true)
  const aborted = await autofill.popupFill(1, ACCOUNTS[0].ref)
  expect(aborted.ok).toBe(false)
  expect(fake.session["session:1"]).toBeUndefined()
})
