import { beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { HostError } from "../src/bg/backend"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UNLOCK_WAIT_MS } from "../src/bg/unlock"
import { UniversalSignIn } from "../src/bg/universal"
import type { RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, pageSender, menuSender, settle, SITE, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome, host: FakeHost, universal: UniversalSignIn
let report: AuthReport

/** A signed-out page with a login form, and a handed-out entry: the corner offer opens. */
const SIGNED_OUT: AuthReport = { loginForm: true, loginRoute: false, entry: false, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false, action: "login" }

beforeEach(() => {
  fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener: () => {} } })
  fake.local[SIGNIN_SETTING] = true
  host = fakeHost()
  const send = host.host.send.bind(host.host)
  // One login saved for the page exactly: the corner offer has something to show.
  host.host.send = (async (req: RequestBody) =>
    req.type === "list" ? { type: "list", site: "example.com", accounts: [{ ...ACCOUNTS[0], urls: [SITE] }] } : send(req)) as typeof host.host.send
  report = SIGNED_OUT
  fake.answer = (message) => (message.type === "db:auth-probe" ? report : true)
  const keys = new Passkeys(host.host)
  const providers = new ProviderChain(host.host, keys, new SignInWith(host.host))
  const autofill = new Autofill(host.host)
  universal = new UniversalSignIn(host.host, autofill, () => false, providers)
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

test("display and navigation do not quiet a later offer, but Escape does", async () => {
  await universal.check(pageSender())
  await universal.closeTab(1)
  await universal.check(pageSender())
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toHaveLength(2)
  const token = fake.delivered.filter((d) => d.message.type === "db:signin-offer").at(-1)!.message.token as string
  universal.closed(token, pageSender(), true)
  await settle()
  await universal.check(pageSender())
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toHaveLength(2)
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
  await universal.closeTab(1)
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
  fake.session = {}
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
