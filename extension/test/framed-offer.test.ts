// The corner offer on a page whose only sign-in is in a login frame (App Store
// Connect's, Apple's widget from idmsa.apple.com): it lists that frame's logins,
// a pick fills the frame through every check a menu pick gets, and nothing is
// submitted. The frame's report may come after the top page's own check.
import { beforeEach, expect, test } from "bun:test"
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

const top = () => pageSender({ url: `${TOP}/login`, origin: TOP, documentId: "top-doc" })
const frame = () => pageSender({ frameId: 3, url: `${AUTH}/appleauth/auth/signin`, origin: AUTH, documentId: "auth-doc" })
const offers = () => fake.delivered.filter((d) => d.message.type === "db:signin-offer")
const token = () => offers().at(-1)?.message.token as string

beforeEach(() => {
  fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener: () => {} } })
  fake.local[SIGNIN_SETTING] = true
  fake.frames = {
    "1:0": { url: `${TOP}/login`, documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: `${AUTH}/appleauth/auth/signin`, documentId: "auth-doc", parentFrameId: 0 },
  }
  host = fakeHost()
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => (req.type === "list" ? { type: "list", site: "apple.com", accounts: [APPLE] } : send(req))) as typeof host.host.send
  report = TOP_REPORT
  fake.fillAck = () => ({ filled: ["email"], box: BOX })
  fake.answer = (m) => {
    if (m.type === "db:auth-probe") return report
    if (m.type === "db:approve") return { approval: "shown", roles: ["email"], boxes: [BOX] }
    if (m.type === "db:approved" || m.type === "db:frame-child") return { boxes: [BOX] }
    return true
  }
  autofill = new Autofill(host.host)
  universal = new UniversalSignIn(host.host, autofill, () => false, new ProviderChain(host.host, new Passkeys(host.host), new SignInWith(host.host)))
  autofill.framedReported = (tabId) => void universal.recheck(tabId)
})

test("the corner offer lists the login frame's logins, and a pick fills that frame without submitting", async () => {
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  expect(offers()[0].options).toEqual({ documentId: "top-doc" })
  expect(universal.showing(1)).toBe(true)
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true, fillsOnly: true })
  expect(load && "accounts" in load && load.accounts.map((a) => a.username)).toEqual(["alex@acme.test"])
  expect(await universal.pick(token(), APPLE.ref, menuSender())).toEqual({ ok: true })
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([{ origin: AUTH, want: ["username"] }])
  expect(fake.delivered.filter((d) => d.message.type === "db:fill").map((d) => d.options)).toEqual([{ documentId: "auth-doc" }])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
  // It went through the frame's checks, through the page above it, with a fresh visibility reading.
  expect(fake.delivered.some((d) => d.message.type === "db:frame-child" && d.message.track === true)).toBe(true)
  expect(universal.showing(1)).toBe(false)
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
  expect(load).toMatchObject({ kind: "accounts", fillsOnly: true })
})

test("a login saved for the top origin still offers a fills-only framed offer when the top page has no login form", async () => {
  const topSaved: Account = { ...APPLE, urls: [TOP] }
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => (req.type === "list" ? { type: "list", site: "apple.com", accounts: [topSaved] } : send(req))) as typeof host.host.send
  report = { ...TOP_REPORT, entry: false, action: undefined }
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  const load = await universal.load(token(), menuSender(), TOP)
  expect(load).toMatchObject({ kind: "accounts", site: "idmsa.apple.com", universal: true, fillsOnly: true })
  expect(load && "icons" in load ? load.icons : undefined).toBeUndefined()
  expect(await universal.pick(token(), topSaved.ref, menuSender())).toEqual({ ok: true })
  expect(fake.delivered.some((d) => d.message.type === "db:hold")).toBe(true)
  expect(fake.delivered.some((d) => d.message.type === "db:frame-child" && d.message.allowTopLayer === true)).toBe(true)
})

test("a late frame report clears an earlier nothing-to-offer cache entry", async () => {
  const topSaved: Account = { ...APPLE, urls: [TOP] }
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => (req.type === "list" ? { type: "list", site: "apple.com", accounts: [topSaved] } : send(req))) as typeof host.host.send
  report = { ...TOP_REPORT, entry: false, action: undefined }
  await universal.check(top(), "initial")
  expect(offers()).toHaveLength(0)
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
})

test("a username-only login without a password is still offered for a framed email step", async () => {
  const userOnly: Account = { ...APPLE, hasPassword: false, hasTotp: true }
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req: RequestBody) => (req.type === "list" ? { type: "list", site: "apple.com", accounts: [userOnly] } : send(req))) as typeof host.host.send
  await autofill.page(frame(), "login", ["email"], 1)
  await settle()
  expect(offers()).toHaveLength(1)
  expect(await universal.load(token(), menuSender(), TOP)).not.toBeNull()
  expect(await universal.pick(token(), userOnly.ref, menuSender())).toEqual({ ok: true })
})
