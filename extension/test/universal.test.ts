import { beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UniversalSignIn } from "../src/bg/universal"
import type { RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, pageSender, SITE, type FakeChrome, type FakeHost } from "./chrome"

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
