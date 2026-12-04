import { beforeEach, expect, test } from "bun:test"
import { Autofill } from "../src/bg/autofill"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { ACCOUNTS, fakeHost, installChrome, type FakeChrome, type FakeHost } from "./chrome"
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
