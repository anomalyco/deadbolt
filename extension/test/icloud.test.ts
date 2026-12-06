import { beforeEach, expect, test } from "bun:test"
import { Autofill } from "../src/bg/autofill"
import { loginFrameTop, sameSiteTop, targetFor } from "../src/bg/frames"
import { loginFrameChain, sameSiteChain } from "../src/bg/site"
import { ACCOUNTS, fakeHost, installChrome, menuSender, pageSender } from "./chrome"

const TOP = "https://www.icloud.com"
const AUTH = "https://idmsa.apple.com"
const BOX = { left: 90, top: 5, right: 550, bottom: 61 }
const target = { tabId: 1, frameId: 3, documentId: "auth-doc", origin: AUTH }
const sender = () => pageSender({ ...target, url: `${AUTH}/appleauth/auth/authorize/signin` })
let fake: ReturnType<typeof installChrome>
let host: ReturnType<typeof fakeHost>
let autofill: Autofill
let roles: string[]

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  autofill = new Autofill(host.host)
  fake.frames = {
    "1:0": { url: TOP, documentId: "top-doc", parentFrameId: -1 },
    "1:3": { url: AUTH, documentId: "auth-doc", parentFrameId: 0 },
  }
  roles = ["email"]
  fake.fillAck = () => ({ filled: roles, box: BOX })
  fake.answer = async (m, doc) => {
    if (m.type === "db:report") {
      if (doc === "auth-doc") await autofill.page(sender(), "login", roles, 1)
      return true
    }
    if (m.type === "db:approve") return { approval: "shown", roles, boxes: [BOX] }
    if (m.type === "db:approved" || m.type === "db:frame-child") return { boxes: [BOX] }
    return true
  }
})

test("iCloud popup rediscovers the widget, lists on the top origin, and fills and follows steps on the auth origin", async () => {
  expect((await autofill.popupLoad(1)).accounts).toEqual(ACCOUNTS)
  expect(host.requests.find((r) => r.type === "list")).toMatchObject({ origin: TOP })
  expect(await autofill.popupFill(1, ACCOUNTS[1].ref)).toEqual({ ok: true })
  expect(fake.session["session:1"]).toMatchObject({ site: "apple.com", origin: AUTH, filled: ["email"] })
  roles = ["password"]
  await autofill.page(sender(), "login", roles, 2)
  expect(host.requests.filter((r) => r.type === "fill")).toHaveLength(1)
  await autofill.submitted(sender())
  await autofill.page(sender(), "login", roles, 2, true)
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([
    { origin: AUTH, want: ["username"] }, { origin: AUTH, want: ["password"] },
  ])
  expect(fake.delivered.filter((d) => d.message.type === "db:fill").map((d) => d.options))
    .toEqual([{ documentId: "auth-doc" }, { documentId: "auth-doc" }])
  expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])
})

test("the inline menu belongs to iCloud but its token fills only the Apple document", async () => {
  await autofill.query(sender(), roles, "email", 1, true, undefined, false, "login", undefined, undefined, BOX)
  const opened = fake.delivered.find((d) => d.message.type === "db:open-at")!
  expect(opened.options).toEqual({ documentId: "top-doc" })
  const token = opened.message.token as string
  expect(await autofill.menuLoad(token, menuSender(), AUTH)).toBeNull()
  expect((await autofill.menuLoad(token, menuSender(), TOP))?.kind).toBe("accounts")
  expect(await autofill.menuPick(token, ACCOUNTS[1].ref, menuSender())).toEqual({ ok: true })
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([{ origin: AUTH, want: ["username"] }])
  expect(fake.session["session:1"]).toMatchObject({ origin: AUTH })
})

test("login trust does not change passkey frame policy", async () => {
  expect(await loginFrameTop(target)).toMatchObject({ origin: TOP })
  expect(await sameSiteTop(target)).toBeNull()
  expect(sameSiteChain([new URL(AUTH), new URL(TOP)])).toBe(false)
})

test.each([
  [AUTH, TOP], [AUTH, "https://icloud.com"],
  [AUTH, AUTH, TOP], [AUTH, "https://icloud.com", TOP],
].map((urls) => [urls] as const))("allowed login ancestry: %j", (urls) => {
  expect(loginFrameChain(urls.map((u) => new URL(u)))).toBe(true)
})

test.each([
  [AUTH, "https://evil.com"], [AUTH, "http://www.icloud.com"],
  ["http://idmsa.apple.com", TOP], ["https://idmsa.apple.com:8443", TOP],
  [AUTH, "https://www.icloud.com:8443"], ["https://appleid.apple.com", TOP],
  ["https://anything.apple.com", TOP], [TOP, AUTH],
  ["https://idmsa.apple.com.evil.com", TOP], [AUTH, "https://www.icloud.com.evil.com"],
  [AUTH, "https://evil.com", TOP], [AUTH, TOP, "https://evil.com"],
  [AUTH, "http://shell.apple.com", TOP], [AUTH, "data:text/html,opaque", TOP],
  [AUTH, "https://shell.apple.com", TOP], [AUTH, "https://shell.icloud.com", TOP],
  [AUTH, TOP, "https://appstoreconnect.apple.com"],
  [AUTH, TOP, AUTH, TOP],
  ["blob:https://idmsa.apple.com/widget", TOP], [AUTH, "blob:https://www.icloud.com/shell"],
  [AUTH, "blob:https://idmsa.apple.com/shell", TOP],
  ["https://envato.com", "https://themeforest.net"], ["https://twitter.com", "https://x.com"],
].map((urls) => [urls] as const))("untrusted login ancestry: %j", (urls) => {
  expect(loginFrameChain(urls.map((u) => new URL(u)))).toBe(false)
})

test("opaque senders and untrusted intermediate ancestors cannot report an Apple login", async () => {
  expect(await targetFor({ ...sender(), origin: "null" })).toBeNull()
  fake.frames["1:3"].parentFrameId = 2
  fake.frames["1:2"] = { url: "https://evil.com", documentId: "evil-doc", parentFrameId: 0 }
  expect(await targetFor(sender())).toBeNull()
  expect((await autofill.popupFill(1, ACCOUNTS[1].ref)).ok).toBe(false)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("browser-recorded blob ancestors cannot masquerade as HTTPS origins", async () => {
  fake.frames["1:3"].parentFrameId = 2
  fake.frames["1:2"] = { url: "blob:https://idmsa.apple.com/shell", documentId: "blob-doc", parentFrameId: 0 }
  expect(await loginFrameTop(target)).toBeNull()
  expect(await targetFor(sender())).toBeNull()
})

test("a sandboxed or covered frame cannot fill, and visibility is checked again after secrets arrive", async () => {
  const answer = fake.answer
  let visible = false
  fake.answer = (m, doc) => m.type === "db:frame-child" && !visible ? null : answer(m, doc)
  expect((await autofill.popupFill(1, ACCOUNTS[1].ref)).ok).toBe(false)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
  visible = true
  const send = host.host.send.bind(host.host)
  host.host.send = (async (request) => {
    const response = await send(request as never)
    if (request.type === "fill") visible = false
    return response
  }) as typeof host.host.send
  expect((await autofill.popupFill(1, ACCOUNTS[1].ref)).ok).toBe(false)
  expect(fake.delivered.filter((d) => d.message.type === "db:fill")).toEqual([])
})

test("an untrusted ancestor inserted while the host answers blocks delivery", async () => {
  const send = host.host.send.bind(host.host)
  host.host.send = (async (request) => {
    const response = await send(request as never)
    if (request.type === "fill") {
      fake.frames["1:3"].parentFrameId = 2
      fake.frames["1:2"] = { url: "https://evil.com", documentId: "evil-doc", parentFrameId: 0 }
    }
    return response
  }) as typeof host.host.send
  expect((await autofill.popupFill(1, ACCOUNTS[1].ref)).ok).toBe(false)
  expect(fake.delivered.filter((d) => d.message.type === "db:fill")).toEqual([])
})
