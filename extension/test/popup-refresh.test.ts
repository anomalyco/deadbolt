import { beforeEach, expect, test } from "bun:test"
import { Autofill } from "../src/bg/autofill"
import { ACCOUNTS, fakeHost, installChrome, pageSender, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome
let host: FakeHost
let autofill: Autofill
const top = "https://appstoreconnect.apple.test"
const origin = "https://idmsa.apple.test"
const frame = () => pageSender({ frameId: 2, documentId: "login-doc", url: `${origin}/signin`, origin })
const boxes = [{ left: 10, top: 10, right: 210, bottom: 60 }]
const noForm = { ok: false, message: "No login form to fill on this page." }
const reload = { ok: false, message: "Reload this page to fill with Deadbolt." }
const notShown = { ok: false, message: "That login form isn't fully visible. Nothing was filled." }

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  autofill = new Autofill(host.host)
  fake.frames = {
    "1:0": { url: `${top}/login`, documentId: "top-doc", parentFrameId: -1 },
    "1:2": { url: `${origin}/signin`, documentId: "login-doc", parentFrameId: 0 },
  }
  fake.answer = async (m, doc) => {
    if (m.type === "db:report") {
      if (doc === "login-doc") await autofill.page(frame(), "login", ["email", "password"], 7)
      return true
    }
    // A floating label occludes the field's IO reading, but not its iframe.
    if (m.type === "db:approve") return m.sameSite ? { approval: "login", roles: ["email", "password"], boxes } : null
    if (m.type === "db:approved") return m.sameSite ? { boxes } : null
    if (m.type === "db:frame-child") return m.track && m.unsandboxed ? { boxes } : null
    return true
  }
})

test("popup refreshes an empty worker's same-site frames and fills beneath floating labels", async () => {
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:report").map((d) => d.options)).toEqual([{ documentId: "top-doc" }, { documentId: "login-doc" }])
  expect(fake.delivered.filter((d) => d.message.type === "db:fill")).toMatchObject([{ options: { documentId: "login-doc" }, message: { form: 7 } }])
})

test("popup gives a cached floating-label iframe the same checks as an inline pick", async () => {
  await autofill.page(frame(), "login", ["email", "password"], 7)
  const answer = fake.answer
  fake.answer = (m, doc) => m.type === "db:report" ? true : answer(m, doc)
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:approve")).toMatchObject([{ message: { sameSite: true, measure: true } }])
})

test("a cover over an unapproved field still permits only the visible subset", async () => {
  const answer = fake.answer
  fake.answer = (m, doc) => {
    if (m.type === "db:approve") return { approval: "email-only", roles: ["email"], boxes }
    if (m.type === "db:approved") return { boxes }
    // The whole frame is partly covered; the approved email field is not.
    if (m.type === "db:frame-child") return m.track ? null : { boxes }
    return answer(m, doc)
  }
  fake.fillAck = () => ({ filled: ["email"] })
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([{ want: ["username"] }])
})

test("popup checks the whole same-site chain even for an already cached form", async () => {
  await autofill.page(frame(), "login", ["email", "password"], 7)
  const answer = fake.answer
  fake.answer = (m, doc) => m.type === "db:approve" ? { approval: "login", roles: ["email", "password"], boxes } : answer(m, doc)
  fake.frames["1:2"].parentFrameId = 1
  fake.frames["1:1"] = { url: "https://shell.other.test/", documentId: "middle-doc", parentFrameId: 0 }
  expect((await autofill.popupFill(1, ACCOUNTS[0].ref)).ok).toBe(false)
  expect(fake.delivered.filter((d) => d.message.type === "db:report").map((d) => d.options)).toEqual([{ documentId: "top-doc" }])
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("popup refreshes a cached frame whose form disappeared", async () => {
  await autofill.page(frame(), "login", ["email", "password"], 7)
  fake.answer = async (m, doc) => {
    if (m.type === "db:report" && doc === "login-doc") await autofill.page(frame(), null, [], 8)
    return true
  }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("popup reports in parallel and a non-answering top script cannot hang Fill", async () => {
  const answer = fake.answer
  fake.answer = (m, doc) => m.type === "db:report" && doc === "top-doc" ? new Promise(() => {}) : answer(m, doc)
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(fake.delivered.filter((d) => d.message.type === "db:fill")).toHaveLength(1)
})

test("popup never asks a cross-site frame to report", async () => {
  fake.frames["1:2"].url = "https://id.other.test/signin"
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(fake.delivered.map((d) => d.options)).toEqual([{ documentId: "top-doc" }])
})

test("popup refuses an opaque sender and an iframe its parent reports as sandboxed", async () => {
  const answer = fake.answer
  fake.answer = async (m, doc) => {
    if (m.type === "db:report" && doc === "login-doc") {
      await autofill.page({ ...frame(), origin: "null" }, "login", ["email", "password"], 7)
      return true
    }
    return answer(m, doc)
  }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  fake.answer = (m, doc) => m.type === "db:frame-child" ? null : answer(m, doc)
  expect((await autofill.popupFill(1, ACCOUNTS[0].ref)).ok).toBe(false)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("an orphaned tab asks for reload; a live form-less page says no form", async () => {
  fake.answer = () => { throw new Error("Could not establish connection. Receiving end does not exist.") }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(reload)
  fake.answer = () => true
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  fake.answer = (_, doc) => doc === "top-doc" ? null : true
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
})

test("a non-fillable top page never gets a reload prompt", async () => {
  fake.frames["1:0"].url = "about:blank"
  fake.answer = () => null
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
})

test.each(["https://chromewebstore.google.com/detail/x", "https://chrome.google.com/webstore/detail/x"])("an unscriptable store page gets no reload prompt: %s", async (url) => {
  fake.frames["1:0"].url = url
  fake.answer = () => { throw new Error("Could not establish connection. Receiving end does not exist.") }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(fake.delivered).toEqual([])
})

test("errored top documents and subframes are not asked to report", async () => {
  fake.frames["1:0"].errorOccurred = true
  fake.answer = () => { throw new Error("Could not establish connection. Receiving end does not exist.") }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(fake.delivered).toEqual([])
  fake.frames["1:0"].errorOccurred = false
  fake.frames["1:2"].errorOccurred = true
  fake.answer = () => true
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(fake.delivered.map((d) => d.options)).toEqual([{ documentId: "top-doc" }])
})

test("a closed port or a document navigating mid-report gets no reload prompt", async () => {
  fake.answer = () => { throw new Error("The message port closed before a response was received.") }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  fake.answer = (_, doc) => {
    const info = Object.values(fake.frames).find((f) => f.documentId === doc)!
    info.documentId = `${doc}-next`
    throw new Error("Could not establish connection. Receiving end does not exist.")
  }
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
})

test("report timeouts get no reload prompt", async () => {
  fake.answer = () => new Promise(() => {})
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
})

test("a detached cached iframe is forgotten before choosing a form", async () => {
  await autofill.page(frame(), "login", ["email", "password"], 7)
  delete fake.frames["1:2"]
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(noForm)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
})

test("a blocked visibility hold asks the host for no plaintext credentials", async () => {
  const answer = fake.answer
  fake.answer = (m, doc) => m.type === "db:hold" ? false : answer(m, doc)
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(notShown)
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
  expect(fake.delivered.filter((d) => d.message.type === "db:approve")).toEqual([])
})

// The top page's content script with a surface of Deadbolt's own showing, as content/inline.ts answers db:hold.
function showing(surface: "accounts" | "signin" | "save" | "passkey" | null) {
  const answer = fake.answer
  fake.answer = (m, doc) => {
    if (m.type !== "db:hold" || doc !== "top-doc") return answer(m, doc)
    if (m.token === "" && m.clear && (surface === "accounts" || surface === "signin" || (surface === "save" && m.clear === "all"))) surface = null
    return surface === null
  }
  return () => surface
}
const fillsSent = () => fake.delivered.filter((d) => d.message.type === "db:fill")

test.each(["accounts", "signin", "save"] as const)("popup Fill into a login frame closes Deadbolt's own %s surface instead of refusing its own fill", async (surface) => {
  const left = showing(surface)
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(left()).toBeNull()
  expect(fake.delivered.filter((d) => d.message.type === "db:hold")[0]).toMatchObject({ options: { documentId: "top-doc" }, message: { token: "", hold: true, clear: "all" } })
  expect(fillsSent()).toMatchObject([{ options: { documentId: "login-doc" }, message: { form: 7 } }])
})

test("popup Fill after a worker restart closes a menu the old worker opened", async () => {
  // The old worker opened the menu and knew the frame's form; this one knows neither.
  await autofill.page(frame(), "login", ["email", "password"], 7)
  const left = showing("accounts")
  autofill = new Autofill(host.host)
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  expect(left()).toBeNull()
  expect(fillsSent()).toHaveLength(1)
})

test("popup Fill never closes a passkey prompt: nothing is measured, asked for or filled", async () => {
  const left = showing("passkey")
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual(notShown)
  expect(left()).toBe("passkey")
  expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
  expect(fake.delivered.filter((d) => d.message.type === "db:approve")).toEqual([])
})

test.each([["signin", null, 2], ["save", "save", 1]] as const)("a session's step in the frame closes a menu or sign-in offer, never a save offer (%s)", async (surface, after, fills) => {
  // The email step, filled from the popup: the session waits for the password step.
  const answer = fake.answer
  fake.answer = (m, doc) => m.type === "db:approve" ? { approval: "email", roles: ["email"], boxes } : answer(m, doc)
  fake.fillAck = () => ({ filled: ["email"] })
  expect(await autofill.popupFill(1, ACCOUNTS[0].ref)).toEqual({ ok: true })
  fake.answer = (m, doc) => m.type === "db:approve" ? { approval: "password", roles: ["password"], boxes } : answer(m, doc)
  fake.fillAck = () => ({ filled: ["password"] })
  const left = showing(surface)
  await autofill.page(frame(), "login", ["password"], 8, true)
  expect(left()).toBe(after)
  expect(fillsSent()).toHaveLength(fills)
})