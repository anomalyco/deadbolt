import { beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UniversalSignIn } from "../src/bg/universal"
import type { RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, menuSender, pageSender, SITE, type FakeChrome, type FakeHost } from "./chrome"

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
  test("an open offer is busy, and taking it down clears that", async () => {
    expect(universal.busy()).toBe(false)
    expect(await universal.check(pageSender())).toBeUndefined()
    expect(fake.delivered.some((d) => d.message.type === "db:signin-offer")).toBe(true)
    expect(universal.busy()).toBe(true)
    await universal.closeTab(1)
    expect(universal.busy()).toBe(false)
  })
})

describe("the × on the offer", () => {
  const offers = () => fake.delivered.filter((d) => d.message.type === "db:signin-offer")

  test("puts it away for this page load only: the same page gets no other, a reload gets one again", async () => {
    await universal.check(pageSender())
    const token = offers()[0]?.message.token as string
    expect(token).toBeString()
    // The offer's frame loads it, and its × puts it away.
    expect(await universal.load(token, menuSender(), "https://www.example.com")).not.toBeNull()
    await universal.dismiss(token, menuSender())
    expect(fake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === token)).toBe(true)
    expect(universal.busy()).toBe(false)
    // The same page load asking again (its sign-in changed in place): nothing.
    await universal.check(pageSender(), "changed")
    expect(offers().length).toBe(1)
    // Nothing is remembered for the site: no cooldown outlives the page.
    const all = await chrome.storage.session.get(null)
    expect(Object.values(all).some((v) => typeof v === "object" && v && "quietUntil" in v)).toBe(false)
    // Reloaded: a new document, offered again at once.
    fake.frames["1:0"].documentId = "top-doc-2"
    await universal.check(pageSender({ documentId: "top-doc-2" }))
    expect(offers().length).toBe(2)
  })

  test("an offer closed some other way still leaves its page load quiet", async () => {
    await universal.check(pageSender())
    await universal.closeTab(1)
    await universal.check(pageSender(), "again")
    expect(offers().length).toBe(1)
  })
})
