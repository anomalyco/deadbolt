// The corner offer and inline picks on a page whose only sign-in is in a
// verified login frame (App Store Connect's, iCloud's widget from
// idmsa.apple.com): accounts qualifying for signInAllowed omit fillsOnly and
// run guarded automatic sign-in pinned to that frame; mismatched subdomains
// keep fillsOnly: true and never submit.
import { afterEach, beforeEach, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { Autofill } from "../src/bg/autofill"
import { framedSignInHost, shownInPage, shownWithRetry } from "../src/bg/frames"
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
  universal = new UniversalSignIn(host.host, autofill, (tabId) => busy || autofill.menuOpen(tabId), new ProviderChain(host.host, new Passkeys(host.host), new SignInWith(host.host)))
  autofill.signedOut = (target, framed) => universal.signedOutNow(target, framed)
  autofill.framedReported = (tabId) => void universal.recheck(tabId)
  autofill.dismissOffer = (tabId) => universal.dismissOffer(tabId)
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

  expect(await universal.pick(tok, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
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
  // Step 2 stays unified under the single corner pill: no duplicate notice pill, and one terminal "done" flow update.
  expect(fake.delivered.filter((d) => d.message.type === "db:fill").every((d) => d.message.notice === undefined)).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:open-at" && d.message.mode === "pill")).toBe(false)
  await settle()
  expect(fake.delivered.filter((d) => d.message.type === "db:menu-flow")).toMatchObject([
    { options: { documentId: "top-doc" }, message: { token: tok, state: "done" } },
  ])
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
  expect(await universal.pick(token(), icloudSaved.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("untrusted intermediate frame inserted mid-flow or frameId mismatch ends automatic flow without submitting", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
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
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  expect(tries).toBeGreaterThanOrEqual(2)
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
})

test("deferred recheck fires once when an inline menu closes unfilled, ignores Esc dismissal and non-menu busy states, and clears on SPA navigation or fill", async () => {
  // Real open inline menu: recheck defers without spinning 400ms retries, then opens once menu closes unfilled.
  await autofill.query(frame(), ["email"], "email", 1, true, undefined, false, "login", undefined, undefined, BOX)
  const menuTok1 = fake.delivered.filter((d) => d.message.type === "db:open-at").at(-1)!.message.token as string
  expect(autofill.menuOpen(1)).toBe(true)
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(0)

  await autofill.menuClose(menuTok1, false, top())
  await settle()
  expect(offers()).toHaveLength(1)

  // Esc-dismissed inline menu (dismissed = true) must NOT pop up the corner offer.
  await universal.navigated(1)
  await autofill.query(frame(), ["email"], "email", 2, true, undefined, false, "login", undefined, undefined, BOX)
  const menuTok2 = fake.delivered.filter((d) => d.message.type === "db:open-at").at(-1)!.message.token as string
  await autofill.page(frame(), "login", ["email"], 2)
  await settle()
  await autofill.menuClose(menuTok2, true, top())
  await settle()
  expect(offers()).toHaveLength(1)

  // SPA navigated(tabId, url) clears pendingRecheck even when `offered` is empty.
  await universal.navigated(1)
  await autofill.query(frame(), ["email"], "email", 3, true, undefined, false, "login", undefined, undefined, BOX)
  const menuTok3 = fake.delivered.filter((d) => d.message.type === "db:open-at").at(-1)!.message.token as string
  await autofill.page(frame(), "login", ["email"], 3)
  await settle()
  await universal.navigated(1, `${TOP}/other-route`)
  await autofill.menuClose(menuTok3, false, top())
  await settle()
  expect(offers()).toHaveLength(1)

  // Cleared on fill: subsequent menuClosed does nothing.
  await universal.navigated(1)
  await autofill.query(frame(), ["email"], "email", 4, true, undefined, false, "login", undefined, undefined, BOX)
  const menuTok4 = fake.delivered.filter((d) => d.message.type === "db:open-at").at(-1)!.message.token as string
  await autofill.page(frame(), "login", ["email"], 4)
  await settle()
  universal.clearPendingRecheck(1)
  await autofill.menuClose(menuTok4, false, top())
  await settle()
  expect(offers()).toHaveLength(1)

  // Non-menu busy state (e.g. saver.pending) does NOT poison pendingRecheck.
  await universal.navigated(1)
  busy = true
  const rechecking = universal.recheck(1)
  await settle()
  busy = false
  // Without an open inline menu, menuClosed(1) must NOT trigger an offer (still sleeping on non-menu retry).
  universal.menuClosed(1)
  await settle()
  expect(offers()).toHaveLength(1)
  universal.clearPendingRecheck(1)
  await rechecking
})

test("framedSignInHost enforces same-origin, provider, dual-host non-provider, and monotonic ancestor chains", async () => {
  const f = (origin: string) => ({ tabId: 1, frameId: 3, documentId: "auth-doc", origin })

  // Arbitrary same-site sibling iframe (non-provider) denied when only top matches.
  fake.frames = {
    "1:0": { url: "https://www.acme.com/login", documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: "https://ugc.acme.com/embed", documentId: "auth-doc", parentFrameId: 0 },
  }
  expect(await framedSignInHost(f("https://ugc.acme.com"), ["https://acme.com"])).toBe(false)

  // Unmatched same-site top page denied when only frame matches.
  fake.frames = {
    "1:0": { url: "https://ugc.acme.com/page", documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: "https://www.acme.com/embed", documentId: "auth-doc", parentFrameId: 0 },
  }
  expect(await framedSignInHost(f("https://www.acme.com"), ["https://acme.com"])).toBe(false)

  // Non-provider cross-origin same-site embed allowed ONLY when saved URLs match BOTH origins.
  fake.frames = {
    "1:0": { url: "https://app.acme.com/login", documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: "https://auth.acme.com/signin", documentId: "auth-doc", parentFrameId: 0 },
  }
  expect(await framedSignInHost(f("https://auth.acme.com"), ["https://app.acme.com"])).toBe(false)
  expect(await framedSignInHost(f("https://auth.acme.com"), ["https://auth.acme.com"])).toBe(false)
  expect(await framedSignInHost(f("https://auth.acme.com"), ["https://app.acme.com", "https://auth.acme.com"])).toBe(true)

  // Same-origin embed works with a single matching URL.
  fake.frames = {
    "1:0": { url: "https://www.acme.com/login", documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: "https://www.acme.com/iframe-login", documentId: "auth-doc", parentFrameId: 0 },
  }
  expect(await framedSignInHost(f("https://www.acme.com"), ["https://acme.com"])).toBe(true)

  // Untrusted same-site intermediate ancestor blocks auto-submit even for a known provider.
  fake.frames = {
    "1:0": { url: `${TOP}/login`, documentId: "top-doc", parentFrameId: -1 },
    "1:2": { url: "https://ugc.apple.com/wrap", documentId: "mid-doc", parentFrameId: 0 },
    "1:3": { url: `${AUTH}/appleauth/auth/signin`, documentId: "auth-doc", parentFrameId: 2 },
  }
  expect(await framedSignInHost(f(AUTH), ["https://apple.com"])).toBe(false)

  // iCloud multi-hop explicit auth embed remains allowed.
  fake.frames = {
    "1:0": { url: "https://www.icloud.com/", documentId: "top-doc", parentFrameId: -1 },
    "1:2": { url: "https://icloud.com/shell", documentId: "mid-doc", parentFrameId: 0 },
    "1:3": { url: `${AUTH}/appleauth/auth/authorize/signin`, documentId: "auth-doc", parentFrameId: 2 },
  }
  expect(await framedSignInHost(f(AUTH), ["https://icloud.com"])).toBe(true)
})

test("shownWithRetry aborts when invalidated mid-measure, fillFramed respects cancellation, and shownInPage checks loginFrameTop", async () => {
  // Invalidated during 1st measure() -> returns null without returning stale approval.
  let valid = true
  const r1 = await shownWithRetry(async () => {
    valid = false
    return { approval: "stale", roles: ["email"], boxes: [BOX] }
  }, () => valid, 10)
  expect(r1).toBeNull()

  // Invalidated during 2nd measure() -> returns null.
  valid = true
  let calls = 0
  const r2 = await shownWithRetry(async () => {
    if (++calls === 1) return null
    valid = false
    return { approval: "stale-2", roles: ["email"], boxes: [BOX] }
  }, () => valid, 10)
  expect(r2).toBeNull()

  // shownInPage refuses untrusted ancestry before calling db:approve.
  fake.frames["1:2"] = { url: "https://evil.test/wrap", documentId: "evil-doc", parentFrameId: 0 }
  fake.frames["1:3"].parentFrameId = 2
  const beforeApprove = fake.delivered.filter((d) => d.message.type === "db:approve").length
  expect(await shownInPage({ tabId: 1, frameId: 3, documentId: "auth-doc", origin: AUTH }, 1, true)).toBeNull()
  expect(fake.delivered.filter((d) => d.message.type === "db:approve")).toHaveLength(beforeApprove)

  // Reset ancestry and verify fills-only fillFramed honours o.cancelled during measuredShown wait.
  delete fake.frames["1:2"]
  fake.frames["1:3"].parentFrameId = 0
  const other: Account = { ...APPLE, urls: ["https://unrelated.apple.com"] }
  setAccounts([other])
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const tok = token()
  expect(await universal.load(tok, menuSender(), TOP)).toMatchObject({ fillsOnly: true })
  const baseAnswer = fake.answer
  let sawFirst = false
  fake.answer = (m, doc) => {
    if (m.type === "db:frame-child" && !sawFirst) {
      sawFirst = true
      void universal.dismiss(tok, menuSender())
      return null
    }
    return baseAnswer(m, doc)
  }
  const reply = await universal.pick(tok, other.ref, menuSender())
  expect(reply.ok).toBe(false)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("subframe reload, cross-origin subframe navigation, and top-frame same-site navigation end a framed automatic flow", async () => {
  // 1. Subframe reload ends flow.
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  expect(fake.session["session:1"]).toMatchObject({ automatic: true, frameId: 3 })
  await autofill.navigated({ tabId: 1, frameId: 3, url: `${AUTH}/appleauth/auth/signin`, transitionType: "reload" })
  expect(fake.session["session:1"]).toBeUndefined()

  // 2. Subframe cross-origin navigation ends flow (even before bouncing back).
  await universal.navigated(1)
  await autofill.page(frame(), "login", ["email"], 2)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  await autofill.navigated({ tabId: 1, frameId: 3, url: "https://other.apple.com/bounce", transitionType: "link" })
  expect(fake.session["session:1"]).toBeUndefined()

  // 3. Top-frame same-site navigation ends framed flow.
  await universal.navigated(1)
  await autofill.page(frame(), "login", ["email"], 3)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  await autofill.navigated({ tabId: 1, frameId: 0, url: `${TOP}/other`, transitionType: "link" })
  expect(fake.session["session:1"]).toBeUndefined()
})

test("stopAutomatic broadcasts onAutomatic(false) immediately while db:signin-submit is in flight (including final step)", async () => {
  const singleStep: Account = { ...APPLE, hasTotp: false }
  setAccounts([singleStep])
  const events: Array<[number, boolean]> = []
  autofill.onAutomatic = (tabId, on) => events.push([tabId, on])
  let releaseSubmit!: (v: boolean) => void
  const baseAnswer = fake.answer
  fake.fillAck = () => ({ filled: ["email", "password"], box: BOX })
  fake.answer = (m, doc) => {
    if (m.type === "db:approve") return { approval: "both", roles: ["email", "password"], boxes: [BOX] }
    if (m.type === "db:signin-submit") return new Promise<boolean>((r) => { releaseSubmit = r })
    return baseAnswer(m, doc)
  }
  await autofill.page(frame(), "login", ["email", "password"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  const picking = universal.pick(token(), singleStep.ref, menuSender())
  for (let i = 0; i < 50 && !releaseSubmit; i++) await Bun.sleep(5)
  expect(events).toEqual([[1, true]])
  // Cancel while serial is still blocked inside db:signin-submit!
  const stopping = autofill.stopAutomatic(1)
  // onAutomatic(1, false) fires synchronously before db:signin-submit resolves.
  expect(events).toEqual([[1, true], [1, false]])
  releaseSubmit(false)
  await Promise.all([picking, stopping])
  expect(fake.session["session:1"]).toBeUndefined()
})

test("cornerPills is cleared on vault lock (closeOffers), and once a pick's pill that rode out an SPA navigation closes", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const tok = token()
  expect(await universal.load(tok, menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(tok, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })

  // Vault locks -> closeOffers clears cornerPills.
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  host.setStatus({ ...host.host.status, state: "ready" } as typeof host.host.status)
  fake.delivered.length = 0
  await autofill.query(frame(), ["email"], "email", 2, true, undefined, false, "login", undefined, undefined, BOX)
  const mTok = fake.delivered.find((d) => d.message.type === "db:open-at")!.message.token as string
  expect(await autofill.menuLoad(mTok, menuSender(), TOP)).not.toBeNull()
  await autofill.popupFill(1, APPLE.ref)
  const holdsAfterLock = fake.delivered.filter((d) => d.message.type === "db:hold" && d.message.hold === true)
  expect(holdsAfterLock.every((d) => d.message.token !== tok)).toBe(true)

  // SPA navigation: the pick's pill rides out the app's move its sign-in made (/login to /apps)...
  await universal.navigated(1)
  autofill.forgetTab(1)
  await autofill.page(frame(), "login", ["email"], 3)
  await settle()
  const tok2 = token()
  expect(await universal.load(tok2, menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(tok2, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  fake.delivered.length = 0
  await universal.navigated(1, `${TOP}/after-spa`)
  expect(fake.delivered.filter((d) => d.message.type === "db:close-menu" && d.message.token === tok2)).toEqual([])
  // ...and once it closes, as its sign-in ends, nothing holds it.
  universal.closed(tok2, top())
  fake.delivered.length = 0
  await autofill.popupFill(1, APPLE.ref)
  const holdsAfterSpa = fake.delivered.filter((d) => d.message.type === "db:hold" && d.message.hold === true)
  expect(holdsAfterSpa.every((d) => d.message.token !== tok2)).toBe(true)
})

test("mixed qualifying and non-qualifying accounts in a framed offer expose per-account signsIn refs", async () => {
  const other: Account = { ...ACCOUNTS[1], title: "Other", username: "sam@acme.test", urls: ["https://unrelated.apple.com"] }
  setAccounts([APPLE, other])
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", universal: true, signsIn: [APPLE.ref] })
  expect(load && "fillsOnly" in load ? load.fillsOnly : undefined).toBeUndefined()
  // Picking the non-qualifying row fills without submitting.
  expect(await universal.pick(token(), other.ref, menuSender())).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
})

test("automatic framed step waits when only part of a multi-role step (idEmpty + transitioning password) is visible", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  expect(host.requests.filter((r) => r.type === "fill")).toHaveLength(1)

  // Password is still collapsed while username came back empty (idEmpty = true): must NOT consume the step.
  const baseAnswer = fake.answer
  fake.answer = (m, doc) => (m.type === "db:approve" ? { approval: "partial", roles: ["email"], boxes: [BOX] } : baseAnswer(m, doc))
  await autofill.page(frame(), "login", ["email", "password"], 2, true, true)
  expect(host.requests.filter((r) => r.type === "fill")).toHaveLength(1)
  expect(fake.session["session:1"]).toMatchObject({ automatic: true, frameId: 3, filled: ["email"] })

  // Once both email and password approve, the step fills both and submits.
  fake.fillAck = () => ({ filled: ["email", "password"], box: BOX })
  fake.answer = (m, doc) => (m.type === "db:approve" ? { approval: "full", roles: ["email", "password"], boxes: [BOX] } : baseAnswer(m, doc))
  await autofill.page(frame(), "login", ["email", "password"], 3, true, true)
  expect(host.requests.filter((r) => r.type === "fill")).toHaveLength(2)
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit").map((d) => d.message.form)).toEqual([1, 3])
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

/** The top page as App Store Connect's really is: a sign-in route with nothing of a sign-in of its own, only the login frame. */
const BARE_TOP: AuthReport = { ...TOP_REPORT, entry: false, providers: [], action: undefined }

test("locked, a page whose only sign-in is its login frame gets the Unlock offer once that frame reports its form", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  report = BARE_TOP
  // The top page's own check comes first and finds no sign-in of its own...
  await universal.check(top(), "bare")
  expect(offers()).toHaveLength(0)
  // ...then the frame reports its form, and the page gets the Unlock offer, once.
  await autofill.page(frame(), "login", ["email"], 1)
  await settle(30)
  expect(offers()).toHaveLength(1)
  expect(await universal.load(token(), menuSender(), TOP)).toMatchObject({ kind: "status", unlock: true, universal: true })
  await autofill.page(frame(), "login", ["email"], 2)
  await universal.check(top(), "bare")
  await settle(30)
  expect(offers()).toHaveLength(1)
})

test("locked, a framed sign-in still gets no Unlock offer while the page around it shows a session", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  report = { ...BARE_TOP, accountMenu: true }
  await autofill.page(frame(), "login", ["email"], 1)
  await universal.check(top(), "signed-in")
  await settle(30)
  expect(offers()).toHaveLength(0)
})

test("locked, a page skipped as no sign-in page still gets the Unlock offer when its login frame reports late", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  report = { ...BARE_TOP, loginRoute: false }
  await universal.check(top(), "home")
  expect(offers()).toHaveLength(0)
  await autofill.page(frame(), "login", ["email"], 1)
  await settle(30)
  expect(offers()).toHaveLength(1)
})

test("unlocking while a locked look is still probing: the check waiting on it offers the open vault's logins", async () => {
  host.host.capabilities.push("unlock-prompt")
  host.setStatus({ ...host.host.status, state: "locked" } as typeof host.host.status)
  setAccounts([{ ...APPLE, urls: [TOP] }])
  // No sign-in page while locked (no login route), but a login form of its own once unlocked.
  report = { ...TOP_REPORT, loginRoute: false, loginForm: true, providers: [], action: "form" }
  let release!: () => void
  const held = new Promise<void>((r) => (release = r))
  const answer = fake.answer
  let first = true
  fake.answer = async (m, doc) => {
    if (m.type === "db:auth-probe" && first) {
      first = false
      await held
    }
    return answer(m, doc)
  }
  const locked = universal.check(top(), "own-form")
  await settle()
  host.setStatus({ ...host.host.status, state: "ready" } as typeof host.host.status)
  // The page asks again as the vault unlocks (db:signin-retry), while the locked look still probes.
  const ready = universal.check(top(), "own-form")
  await settle()
  release()
  await Promise.all([locked, ready])
  await settle()
  expect(offers()).toHaveLength(1)
  expect(await universal.load(token(), menuSender(), TOP)).toMatchObject({ kind: "accounts", universal: true })
})

test("an app's move while a pick's pill still shows: the new page's check asks again later, not never", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  const tok = token()
  expect(await universal.load(tok, menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(tok, APPLE.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
  await universal.navigated(1, `${TOP}/apps`)
  expect(await universal.check(pageSender({ url: `${TOP}/apps`, origin: TOP, documentId: "top-doc" }), "apps")).toBe("retry")
  universal.closed(tok, top())
})

test("a check that comes while another is under way waits for it instead of answering retry", async () => {
  report = BARE_TOP
  let release!: () => void
  const held = new Promise<void>((r) => (release = r))
  const answer = fake.answer
  let first = true
  fake.answer = async (m, doc) => {
    if (m.type === "db:auth-probe" && first) {
      first = false
      await held
    }
    return answer(m, doc)
  }
  await autofill.page(frame(), "login", ["email"], 1)
  // The frame's own recheck is probing; the page's check comes meanwhile.
  const page = universal.check(top(), "framed")
  await settle()
  release()
  expect(await page).toBeUndefined()
  await settle()
  expect(offers()).toHaveLength(1)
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
  expect(await universal.pick(token(), topSaved.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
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
  expect(await universal.pick(token(), userOnly.ref, menuSender())).toEqual({ ok: true, submitted: true, continues: true })
})

test("popupFill auto-submits a qualifying framed 2-step sign-in and stays fills-only when disallowed or setting off", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(await autofill.popupFill(1, APPLE.ref, { origin: TOP, documentId: "top-doc", agent: true })).toEqual({
    ok: true,
    submitted: true,
  })
  expect(fake.session["session:1"]).toMatchObject({ automatic: true, agent: true, frameId: 3, origin: AUTH, filled: ["email"] })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toMatchObject([
    { options: { documentId: "auth-doc" }, message: { form: 1, first: true, account: "alex@acme.test" } },
  ])

  // Step 2 (password) in the same frame fills password with agent: true and submits.
  fake.fillAck = () => ({ filled: ["password"], box: BOX })
  const baseAnswer = fake.answer
  fake.answer = (m, doc) =>
    m.type === "db:approve" ? { approval: "pw", roles: ["email", "password"], boxes: [BOX] } : baseAnswer(m, doc)
  await autofill.page(frame(), "login", ["email", "password"], 2, true)
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([
    { origin: AUTH, want: ["username"] },
    { origin: AUTH, want: ["password"] },
  ])
  expect(fake.delivered.filter((d) => d.message.type === "db:fill").at(-1)?.message).toMatchObject({
    automatic: true,
    agent: true,
    account: "alex@acme.test",
  })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit").map((d) => d.message.form)).toEqual([1, 2])

  // Unrelated subdomain saved URL stays fills-only in popupFill.
  autofill.forgetTab(1)
  fake.delivered.length = 0
  fake.fillAck = () => ({ filled: ["email"], box: BOX })
  fake.answer = baseAnswer
  const other: Account = { ...APPLE, urls: ["https://unrelated.apple.com"] }
  setAccounts([other])
  await autofill.page(frame(), "login", ["email"], 3)
  expect(await autofill.popupFill(1, other.ref)).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])

  // Offer to sign in turned off stays fills-only in popupFill.
  autofill.forgetTab(1)
  fake.delivered.length = 0
  setAccounts([APPLE])
  fake.local[SIGNIN_SETTING] = false
  await autofill.page(frame(), "login", ["email"], 4)
  expect(await autofill.popupFill(1, APPLE.ref)).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])

  // Top documentId swap mid-pick refuses when pinned via expected.documentId.
  fake.local[SIGNIN_SETTING] = true
  autofill.forgetTab(1)
  fake.delivered.length = 0
  await autofill.page(frame(), "login", ["email"], 5)
  let swapped = false
  fake.answer = (m, doc) => {
    if (m.type === "db:frame-child" && !swapped) {
      swapped = true
      const reply = baseAnswer(m, doc)
      fake.frames["1:0"] = { url: `${TOP}/login`, documentId: "top-doc-swapped", parentFrameId: -1 }
      return reply
    }
    return baseAnswer(m, doc)
  }
  const fillsBefore = host.requests.filter((r) => r.type === "fill").length
  expect(await autofill.popupFill(1, APPLE.ref, { origin: TOP, documentId: "top-doc", agent: true })).toEqual({
    ok: false,
    message: "The page changed. Nothing was filled.",
  })
  expect(host.requests.filter((r) => r.type === "fill")).toHaveLength(fillsBefore)
})

test("explicit first click in a verified login subframe dismisses the corner offer and opens the field menu, while untrusted frames cannot", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(universal.showing(1)).toBe(true)
  const offerTok = token()

  // An untrusted cross-site subframe sending explicit=true is rejected and never dismisses the corner offer.
  fake.frames["1:9"] = { url: "https://ads.evil.test/box", documentId: "evil-doc", parentFrameId: 0 }
  const evilSender = pageSender({ frameId: 9, url: "https://ads.evil.test/box", origin: "https://ads.evil.test", documentId: "evil-doc" })
  expect(await autofill.query(evilSender, ["email"], "email", 1, true, undefined, false, "login", undefined, undefined, BOX)).toEqual({ rows: 0 })
  expect(universal.showing(1)).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === offerTok)).toBe(false)

  // First explicit click in the verified login subframe dismisses the corner offer and opens the inline menu at once.
  expect(await autofill.query(frame(), ["email"], "email", 1, true, undefined, false, "login", undefined, undefined, BOX)).toEqual({ rows: 1 })
  expect(universal.showing(1)).toBe(false)
  expect(fake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === offerTok && (d.options as { documentId?: string })?.documentId === "top-doc")).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:open-at" && (d.options as { documentId?: string })?.documentId === "top-doc")).toBe(true)
})

test("maxlength password/PIN skip succeeds on username with a non-secret warning, fails when nothing filled, and never auto-submits", async () => {
  fake.frames = { "1:0": { url: `${TOP}/login`, documentId: "top-doc", parentFrameId: -1 } }
  const topAccount: Account = { ...APPLE, urls: [TOP] }
  setAccounts([topAccount])
  report = { ...TOP_REPORT, loginForm: true, action: "entry" }
  fake.answer = (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:approve") return { approval: "both", roles: ["username", "password"] }
    return true
  }

  // 1a. Combined username + 6-digit PIN (maxlength=6) or 20-char password: username fills (ok: true with warning), auto-submit is skipped.
  for (const maxLength of [6, 20]) {
    fake.fillAck = () => ({ filled: ["username"], tooLong: { role: "password", maxLength } })
    await autofill.page(top(), "login", ["username", "password"], maxLength)
    const q = await autofill.query(top(), ["username", "password"], "username", maxLength, true, undefined, false, "login")
    expect(q.rows).toBe(1)
    await autofill.menuLoad(q.token!, menuSender(), TOP)
    expect(await autofill.menuPick(q.token!, topAccount.ref, menuSender())).toEqual({
      ok: true,
      submitted: false,
      warning: `Password is longer than this site's ${maxLength}-character limit.`,
    })
    expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
    expect(fake.session["session:1"]).toBeUndefined()
  }

  // 1b. Password-only form where nothing fills returns ok: false with the warning.
  fake.fillAck = () => ({ filled: [], tooLong: { role: "password", maxLength: 20 } })
  await autofill.page(top(), "login", ["password"], 21)
  const qPw = await autofill.query(top(), ["password"], "password", 21, true, undefined, false, "login")
  await autofill.menuLoad(qPw.token!, menuSender(), TOP)
  expect(await autofill.menuPick(qPw.token!, topAccount.ref, menuSender())).toEqual({
    ok: false,
    message: "Password is longer than this site's 20-character limit.",
  })

  // 2. Toolbar popup fill surfaces the warning in #error (ok: false so popup doesn't auto-close) and never auto-submits; agent fill gets ok: true + warning.
  fake.fillAck = () => ({ filled: ["username"], tooLong: { role: "password", maxLength: 20 } })
  await autofill.page(top(), "login", ["username", "password"], 22)
  expect(await autofill.popupFill(1, topAccount.ref)).toEqual({
    ok: false,
    message: "Password is longer than this site's 20-character limit.",
  })
  expect(await autofill.popupFill(1, topAccount.ref, { origin: TOP, documentId: "top-doc", agent: true })).toEqual({
    ok: true,
    submitted: false,
    warning: "Password is longer than this site's 20-character limit.",
  })
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])

  // 3. Multi-step corner offer: step 1 (username) submits, step 2 (password maxlength=20) reports failed to corner pill and never submits.
  fake.delivered.length = 0
  report = { ...TOP_REPORT, loginForm: true, action: "entry" }
  fake.answer = (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:signin-go") return "form"
    if (m.type === "db:approve") return { approval: "ok", roles: ["username", "password"] }
    return true
  }
  let step = 0
  fake.fillAck = () => (++step === 1 ? { filled: ["username"] } : { filled: [], tooLong: { role: "password", maxLength: 20 } })
  await universal.check(top(), "step1")
  const offerTok = token()
  await universal.load(offerTok, menuSender(), TOP)
  expect(await universal.pick(offerTok, topAccount.ref, menuSender())).toEqual({ ok: true, continues: true })
  await autofill.page(top(), "login", ["username"], 1)
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
  await autofill.page(top(), "login", ["password"], 2, true)
  await settle()
  // Step 2 did NOT send a second db:signin-submit, ended the session, and notified the corner pill with the warning.
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toHaveLength(1)
  expect(fake.session["session:1"]).toBeUndefined()
  expect(fake.delivered.filter((d) => d.message.type === "db:menu-flow")).toMatchObject([
    { message: { token: offerTok, state: "step" } },
    { message: { token: offerTok, state: "failed", message: "Password is longer than this site's 20-character limit." } },
  ])
})
