// The corner offer and inline picks on a page whose only sign-in is in a
// verified login frame (App Store Connect's, iCloud's widget from
// idmsa.apple.com): accounts qualifying for signInAllowed omit fillsOnly and
// run guarded automatic sign-in pinned to that frame; mismatched subdomains
// keep fillsOnly: true and never submit.
import { afterEach, beforeEach, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UniversalSignIn } from "../src/bg/universal"
import type { Account, RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, menuSender, pageSender, settle, type FakeChrome, type FakeHost } from "./chrome"

const TOP = "https://appstoreconnect.apple.com"
const AUTH = "https://idmsa.apple.com"
const BOX = { left: 370, top: 122, right: 830, bottom: 178 }
/** What the top page says of itself: a sign-in route with Apple's button, and no form of its own. */
const TOP_REPORT: AuthReport = { loginForm: false, loginRoute: true, entry: true, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false, providers: ["apple"], action: "entry" }
const APPLE: Account = { ...ACCOUNTS[0], title: "Apple", username: "alex@acme.test", urls: ["https://apple.com"] }

let fake: FakeChrome, host: FakeHost, autofill: Autofill, universal: UniversalSignIn
let report: AuthReport
let busy: boolean

const top = () => pageSender({ url: `${TOP}/login`, origin: TOP, documentId: "top-doc" })
const frame = () => pageSender({ frameId: 3, url: `${AUTH}/appleauth/auth/signin`, origin: AUTH, documentId: "auth-doc" })
const offers = () => fake.delivered.filter((d) => d.message.type === "db:signin-offer")
const token = () => offers().at(-1)?.message.token as string
const setAccounts = (list: Account[]) => {
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => (req.type === "list" ? { type: "list", site: "apple.com", accounts: list } : send(req))) as typeof host.host.send
}

beforeEach(() => {
  fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener: () => {} } })
  fake.local[SIGNIN_SETTING] = true
  fake.frames = {
    "1:0": { url: `${TOP}/login`, documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: `${AUTH}/appleauth/auth/signin`, documentId: "auth-doc", parentFrameId: 0 },
  }
  host = fakeHost()
  setAccounts([APPLE])
  report = TOP_REPORT
  busy = false
  fake.fillAck = () => ({ filled: ["email"], box: BOX })
  fake.answer = (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:approve") return { approval: "shown", roles: ["email"], boxes: [BOX] }
    if (m.type === "db:approved" || m.type === "db:frame-child") return { boxes: [BOX] }
    return true
  }
  autofill = new Autofill(host.host)
  universal = new UniversalSignIn(host.host, autofill, () => busy, new ProviderChain(host.host, new Passkeys(host.host), new SignInWith(host.host)))
  autofill.signedOut = (target, framed) => universal.signedOutNow(target, framed)
  autofill.framedReported = (tabId) => void universal.recheck(tabId)
  autofill.onMenuClosed = (tabId) => universal.menuClosed(tabId)
})

afterEach(() => {
  universal.forgetTab(1)
  autofill.forgetTab(1)
})

test("qualifying framed corner offer omits fillsOnly, auto-submits email, and continues to password in the same frame", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  expect(offers()[0].options).toEqual({ documentId: "top-doc" })
  expect(universal.showing(1)).toBe(true)
  const tok = token()
  const load = await universal.load(tok, menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true })
  expect(load && "fillsOnly" in load ? load.fillsOnly : undefined).toBeUndefined()
  expect(load && "accounts" in load && load.accounts.map((a) => a.username)).toEqual(["alex@acme.test"])

  expect(await universal.pick(tok, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([{ origin: AUTH, want: ["username"] }])
  expect(fake.delivered.filter((d) => d.message.type === "db:fill").map((d) => d.options)).toEqual([{ documentId: "auth-doc" }])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toMatchObject([
    { options: { documentId: "auth-doc" }, message: { form: 1, first: true, account: "alex@acme.test" } },
  ])
  expect(fake.session["session:1"]).toMatchObject({ automatic: true, frameId: 3, origin: AUTH, filled: ["email"] })
  // It went through the frame's checks, through the page above it, with a fresh visibility reading.
  expect(fake.delivered.some((d) => d.message.type === "db:frame-child" && d.message.track === true)).toBe(true)
  expect(universal.showing(1)).toBe(false)

  // Step 2 (password) in the same frame holds the still-open corner pill by token, fills password, and auto-submits.
  fake.fillAck = () => ({ filled: ["password"], box: BOX })
  const prevAnswer = fake.answer
  fake.answer = (m, doc) => (m.type === "db:approve" ? { approval: "pw", roles: ["email", "password"], boxes: [BOX] } : prevAnswer(m, doc))
  await autofill.page(frame(), "login", ["email", "password"], 2, true)
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([
    { origin: AUTH, want: ["username"] },
    { origin: AUTH, want: ["password"] },
  ])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit").map((d) => d.message.form)).toEqual([1, 2])
  expect(fake.delivered.filter((d) => d.message.type === "db:hold" && d.message.hold === true).every((d) => d.message.token === tok)).toBe(true)
  universal.closed(tok, top())
})

test("a mismatched subdomain URL keeps fillsOnly: true and never auto-submits", async () => {
  const other: Account = { ...APPLE, urls: ["https://unrelated.apple.com"] }
  setAccounts([other])
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true, fillsOnly: true })
  expect(await universal.pick(token(), other.ref, menuSender())).toEqual({ ok: true })
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([{ origin: AUTH, want: ["username"] }])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
  expect((fake.session["session:1"] as { automatic?: boolean } | undefined)?.automatic).toBeUndefined()
})

test("iCloud trusted cross-site embed allows icloud.com auto-submit but keeps sub.icloud.com fills-only", async () => {
  const ICLOUD = "https://www.icloud.com"
  fake.frames = {
    "1:0": { url: ICLOUD, documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: `${AUTH}/appleauth/auth/authorize/signin`, documentId: "auth-doc", parentFrameId: 0 },
  }
  const subSaved: Account = { ...APPLE, urls: ["https://sub.icloud.com"] }
  setAccounts([subSaved])
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), ICLOUD)).toMatchObject({ kind: "accounts", fillsOnly: true })
  expect(await universal.pick(token(), subSaved.ref, menuSender())).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])

  await universal.navigated(1)
  autofill.forgetTab(1)
  autofill.forgetList(AUTH)
  const icloudSaved: Account = { ...APPLE, urls: ["https://icloud.com"] }
  setAccounts([icloudSaved])
  await autofill.page(frame(), "login", ["email"], 2)
  await settle()
  const load = await universal.load(token(), menuSender(), ICLOUD)
  expect(load && "fillsOnly" in load ? load.fillsOnly : undefined).toBeUndefined()
  expect(await universal.pick(token(), icloudSaved.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("untrusted intermediate frame inserted mid-flow or frameId mismatch ends automatic flow without submitting", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)

  // A different frame (top page) reporting a login ends the framed automatic flow.
  await autofill.page(top(), "login", ["password"], 9, true)
  expect(fake.session["session:1"]).toBeUndefined()
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)

  // Inserting an untrusted intermediate ancestor before submit prevents db:signin-submit.
  await universal.navigated(1)
  await autofill.page(frame(), "login", ["email"], 3)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  fake.fillAck = () => {
    fake.frames["1:3"].parentFrameId = 2
    fake.frames["1:2"] = { url: "https://evil.test/wrap", documentId: "evil-doc", parentFrameId: 0 }
    return { filled: ["email"], box: BOX }
  }
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: false })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
  expect(fake.session["session:1"]).toBeUndefined()
})

test("inline menu pick inside a verified login frame auto-submits only when top page looks signed out", async () => {
  report = { ...TOP_REPORT, entry: false, action: undefined }
  await autofill.query(frame(), ["email"], "email", 1, true, undefined, false, "login", undefined, undefined, BOX)
  const tok = fake.delivered.find((d) => d.message.type === "db:open-at")!.message.token as string
  const load = await autofill.menuLoad(tok, menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", signsIn: [APPLE.ref] })
  expect(await autofill.menuPick(tok, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)

  // Inside the signed-in quiet window, inline pick only fills.
  await universal.signedIn(1)
  await autofill.query(frame(), ["email"], "email", 2, true, undefined, false, "login", undefined, undefined, BOX)
  const tok2 = fake.delivered.filter((d) => d.message.type === "db:open-at").at(-1)!.message.token as string
  const load2 = await autofill.menuLoad(tok2, menuSender(), TOP)
  expect(load2 && "signsIn" in load2 ? load2.signsIn : undefined).toBeUndefined()
  expect(await autofill.menuPick(tok2, APPLE.ref, menuSender())).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("the frame's report coming after the top page's own check still brings the offer", async () => {
  expect(await universal.check(top(), "signal")).toBeUndefined()
  expect(offers()).toHaveLength(0)
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
})

test("a frame the page above can't see refuses the pick, and nothing fills", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const answer = fake.answer
  fake.answer = (m, doc) => (m.type === "db:frame-child" ? null : answer(m, doc))
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: false, message: "That login form isn't fully visible. Nothing was filled." })
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
})

test("first-pick retries strict visibility check once when frame is mid-fade-in", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const answer = fake.answer
  let tries = 0
  fake.answer = (m, doc) => (m.type === "db:frame-child" && ++tries === 1 ? null : answer(m, doc))
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(tries).toBeGreaterThanOrEqual(2)
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("deferred recheck fires once when an occupied inline menu closes unfilled, and clears on fill or navigation", async () => {
  busy = true
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(0)

  // Inline menu closes unfilled -> one clean recheck brings the corner offer.
  busy = false
  universal.menuClosed(1)
  await settle()
  expect(offers()).toHaveLength(1)

  // Cleared on navigation: subsequent menuClosed does nothing.
  await universal.navigated(1)
  busy = true
  await autofill.page(frame(), "login", ["email"], 2)
  await settle()
  expect(offers()).toHaveLength(1)
  await universal.navigated(1)
  busy = false
  universal.menuClosed(1)
  await settle()
  expect(offers()).toHaveLength(1)

  // Cleared on fill: subsequent menuClosed does nothing.
  busy = true
  await autofill.page(frame(), "login", ["email"], 3)
  await settle()
  universal.clearPendingRecheck(1)
  busy = false
  universal.menuClosed(1)
  await settle()
  expect(offers()).toHaveLength(1)
})

test("no offer on a page that shows it's signed in, or for a frame of another site", async () => {
  report = { ...TOP_REPORT, signOut: true }
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(0)
  report = TOP_REPORT
  fake.frames["1:3"] = { url: "https://idmsa.apple.com.evil.test/signin", documentId: "auth-doc", parentFrameId: 0 }
  await autofill.page(pageSender({ frameId: 3, url: "https://idmsa.apple.com.evil.test/signin", origin: "https://idmsa.apple.com.evil.test", documentId: "auth-doc" }), "login", ["email"], 2)
  await settle()
  expect(offers()).toHaveLength(0)
})

test("a locked offer on such a page lists the frame's logins once unlocked", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  await universal.check(top(), "locked")
  expect(offers()).toHaveLength(1)
  await autofill.page(frame(), "login", ["email"], 1)
  host.setStatus({ ...host.host.status, state: "ready" } as typeof host.host.status)
  await settle(30)
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true })
  expect(load && "fillsOnly" in load ? load.fillsOnly : undefined).toBeUndefined()
})

test("a login saved for the same-site top origin qualifies for framed auto-submit when top page has no login form", async () => {
  const topSaved: Account = { ...APPLE, urls: [TOP] }
  setAccounts([topSaved])
  report = { ...TOP_REPORT, entry: false, action: undefined }
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true })
  expect(load && "fillsOnly" in load ? load.fillsOnly : undefined).toBeUndefined()
  expect(load && "icons" in load ? load.icons : undefined).toBeUndefined()
  expect(await universal.pick(token(), topSaved.ref, menuSender())).toEqual({ ok: true, submitted: true })
  expect(fake.delivered.some((d) => d.message.type === "db:hold")).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:frame-child" && d.message.allowTopLayer === true)).toBe(true)
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("a late frame report clears an earlier nothing-to-offer cache entry", async () => {
  const topSaved: Account = { ...APPLE, urls: [TOP] }
  setAccounts([topSaved])
  report = { ...TOP_REPORT, entry: false, action: undefined }
  await universal.check(top(), "initial")
  expect(offers()).toHaveLength(0)
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
})

test("a username-only login without a password is still offered for a framed email step", async () => {
  const userOnly: Account = { ...APPLE, hasPassword: false, hasTotp: true }
  setAccounts([userOnly])
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), userOnly.ref, menuSender())).toEqual({ ok: true, submitted: true })
})
