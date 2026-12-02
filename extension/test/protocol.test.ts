import { describe, expect, test } from "bun:test"
import { isRef, parseHostMessage } from "../src/protocol"

const REF = `${"a".repeat(64)}:${"b".repeat(32)}`

describe("parseHostMessage", () => {
  test("hello, without the capabilities this extension doesn't know", () => {
    const m = parseHostMessage({ id: 1, type: "hello", protocol: 1, version: "0.4.0", status: "locked", detail: "Unlock Deadbolt", capabilities: ["list", "fill", "check", "save", "future-capability", 42] })
    expect(m).toEqual({
      kind: "reply",
      id: 1,
      reply: { type: "hello", protocol: 1, version: "0.4.0", status: "locked", detail: "Unlock Deadbolt", capabilities: ["list", "fill", "check", "save"] },
    })
  })

  test("a login's taught form comes through as its JSON, and save-recipe answers plainly", () => {
    const ref = `${"a".repeat(64)}:${"b".repeat(32)}`
    const recipe = '{"v":1,"origin":"https://bank.example","pathPattern":"/","clusterFingerprint":"aa","slots":[{"role":"username","nthInput":0}]}'
    const list = parseHostMessage({ id: 1, type: "list", site: "bank.example", accounts: [{ ref, vault: "P", title: "Bank", hasPassword: true, hasTotp: false, urls: [], recipe }, { ref, vault: "P", title: "Big", hasPassword: true, hasTotp: false, urls: [], recipe: "x".repeat(513) }] })
    expect(list?.kind === "reply" && list.reply.type === "list" && list.reply.accounts.map((a) => a.recipe)).toEqual([recipe, undefined])
    expect(parseHostMessage({ id: 2, type: "save-recipe" })).toEqual({ kind: "reply", id: 2, reply: { type: "save-recipe" } })
  })

  test("copied-card says when the clipboard clears, and never carries a value", () => {
    expect(parseHostMessage({ id: 3, type: "copied-card", verified: true, clearSecs: 30, value: "4242424242424242" })).toEqual({ kind: "reply", id: 3, reply: { type: "copied-card", verified: true, clearSecs: 30 } })
    expect(parseHostMessage({ id: 3, type: "copied-card", clearSecs: 45.9 })).toEqual({ kind: "reply", id: 3, reply: { type: "copied-card", verified: false, clearSecs: 45 } })
    for (const clearSecs of [undefined, "30", -1, Infinity]) expect(parseHostMessage({ id: 3, type: "copied-card", verified: true, clearSecs })).toBeNull()
  })

  test("hello says when Touch ID can unlock, and unlock-prompt says whether the app came forward", () => {
    const hello = parseHostMessage({ id: 1, type: "hello", protocol: 3, version: "x", status: "locked", capabilities: ["unlock-prompt"], touchIdReady: true })
    expect(hello).toMatchObject({ kind: "reply", reply: { status: "locked", touchIdReady: true } })
    const off = parseHostMessage({ id: 1, type: "hello", protocol: 3, version: "x", status: "locked", capabilities: [], touchIdReady: "yes" })
    expect(off?.kind === "reply" && "touchIdReady" in off.reply).toBe(false)
    expect(parseHostMessage({ id: 2, type: "unlock-prompt", app: true })).toEqual({ kind: "reply", id: 2, reply: { type: "unlock-prompt", app: true } })
    expect(parseHostMessage({ id: 2, type: "unlock-prompt" })).toEqual({ kind: "reply", id: 2, reply: { type: "unlock-prompt", app: false } })
  })

  test("hello with an unknown status is rejected", () => {
    expect(parseHostMessage({ id: 1, type: "hello", protocol: 1, version: "x", status: "sleepy", capabilities: [] })).toBeNull()
  })

  test("list keeps only well-formed accounts and documented fields", () => {
    const m = parseHostMessage({
      id: 2,
      type: "list",
      site: "github.com",
      accounts: [
        { ref: REF, vault: "Personal", title: "GitHub", username: "octocat", hasPassword: true, hasTotp: true, urls: ["https://github.com"], extra: "x" },
        { ref: "not-a-ref", title: "Bad" },
        { ref: REF, vault: "Work", title: "No user", hasPassword: "yes", urls: [1, "https://github.com/x"] },
      ],
    })
    expect(m?.kind).toBe("reply")
    if (m?.kind !== "reply" || m.reply.type !== "list") throw new Error("expected a list")
    expect(m.reply.accounts).toEqual([
      { ref: REF, vault: "Personal", title: "GitHub", username: "octocat", hasPassword: true, hasTotp: true, urls: ["https://github.com"] },
      { ref: REF, vault: "Work", title: "No user", username: undefined, hasPassword: false, hasTotp: false, urls: ["https://github.com/x"] },
    ])
  })

  test("a sign-in-with login keeps its provider and account, and a malformed one is left out", () => {
    const list = (signIn: unknown) => {
      const m = parseHostMessage({ id: 9, type: "list", site: "acme.test", accounts: [{ ref: REF, vault: "V", title: "Acme", hasPassword: false, hasTotp: false, urls: [], signIn }] })
      if (m?.kind !== "reply" || m.reply.type !== "list") throw new Error("expected a list")
      return m.reply.accounts[0].signIn
    }
    expect(list({ provider: "google", account: "alex@gmail.com", extra: 1 })).toEqual({ provider: "google", account: "alex@gmail.com" })
    expect(list({ provider: "Okta Acme" })).toEqual({ provider: "Okta Acme" })
    expect(list({ provider: "" })).toBeUndefined()
    expect(list({ provider: "x".repeat(65) })).toBeUndefined()
    expect(list({ provider: "google\nadmin" })).toBeUndefined()
    expect(list({ provider: "google", account: 7 })).toBeUndefined()
    expect(list({ provider: "google", account: "a".repeat(501) })).toBeUndefined()
    expect(list("google")).toBeUndefined()
    expect(list(undefined)).toBeUndefined()
  })

  test("fill, check, save", () => {
    expect(parseHostMessage({ id: 3, type: "fill", username: "octocat", password: "hunter2" })).toEqual({
      kind: "reply",
      id: 3,
      reply: { type: "fill", username: "octocat", password: "hunter2", totp: undefined },
    })
    // Ids are the request counter's numbers (see Host.send), never strings.
    expect(parseHostMessage({ id: "3", type: "fill", username: "octocat", password: "hunter2" })).toBeNull()
    const check = parseHostMessage({ id: 4, type: "check", status: "update", matches: [REF, "nope"] })
    expect(check).toEqual({ kind: "reply", id: 4, reply: { type: "check", status: "update", matches: [REF] } })
    expect(parseHostMessage({ id: 5, type: "save", ref: REF, created: true })).toEqual({ kind: "reply", id: 5, reply: { type: "save", ref: REF, created: true } })
    expect(parseHostMessage({ id: 5, type: "save", ref: "x", created: true })).toBeNull()
  })

  test("generate needs a password and its id", () => {
    expect(parseHostMessage({ id: 6, type: "generate", password: "Xy3-pq", generated: "abc", extra: 1 })).toEqual({ kind: "reply", id: 6, reply: { type: "generate", password: "Xy3-pq", generated: "abc" } })
    expect(parseHostMessage({ id: 6, type: "generate", password: "Xy3-pq" })).toBeNull()
    expect(parseHostMessage({ id: 6, type: "generate", password: "Xy3-pq", generated: "x".repeat(65) })).toBeNull()
  })

  test("errors, including unknown codes and a null id", () => {
    expect(parseHostMessage({ id: null, type: "error", code: "bad_request", message: "nope" })).toEqual({
      kind: "reply",
      id: null,
      reply: { type: "error", code: "bad_request", message: "nope" },
    })
    expect(parseHostMessage({ id: 6, type: "error", code: "mystery", message: "?" })).toEqual({
      kind: "reply",
      id: 6,
      reply: { type: "error", code: "failed", message: "?" },
    })
  })

  test("changed pushes carry no id", () => {
    expect(parseHostMessage({ type: "changed", change: "locked" })).toEqual({ kind: "changed", change: "locked" })
    expect(parseHostMessage({ type: "changed", change: "exploded" })).toBeNull()
  })

  test("replies without an id, unknown types and non-objects are dropped", () => {
    expect(parseHostMessage({ type: "list", site: "x", accounts: [] })).toBeNull()
    expect(parseHostMessage({ id: 1, type: "generate" })).toBeNull()
    expect(parseHostMessage(null)).toBeNull()
    expect(parseHostMessage([1, 2])).toBeNull()
    expect(parseHostMessage("hello")).toBeNull()
  })

  test("oversized strings are dropped", () => {
    const m = parseHostMessage({ id: 7, type: "fill", password: "x".repeat(5000), totp: "1".repeat(40) })
    expect(m).toEqual({ kind: "reply", id: 7, reply: { type: "fill", username: undefined, password: undefined, totp: undefined } })
  })
})

describe("forms", () => {
  const ref = `${"a".repeat(64)}:${"b".repeat(32)}`
  const home = `${"a".repeat(64)}:${"c".repeat(32)}`
  test("forms keeps only well-formed identities and cards, never values", () => {
    const m = parseHostMessage({
      id: 1,
      type: "forms",
      canVerify: true,
      identities: [
        { ref: home, vault: "personal", title: "Home", summary: "Alex Mercer · 123 Main St, Brooklyn", fields: ["given-name", "city", "passport"] },
        { ref: "nope", title: "Bad" },
      ],
      cards: [
        { ref, vault: "personal", title: "Visa •••• 4242", brand: "Visa", last4: "4242", expiry: "2028-08", billing: home, number: "4242424242424242", fields: ["number", "pin"] },
        { ref, title: "No last four" },
      ],
    })
    expect(m).toEqual({
      kind: "reply",
      id: 1,
      reply: {
        type: "forms",
        canVerify: true,
        identities: [{ ref: home, vault: "personal", title: "Home", summary: "Alex Mercer · 123 Main St, Brooklyn", fields: ["given-name", "city"] }],
        cards: [{ ref, vault: "personal", title: "Visa •••• 4242", brand: "Visa", last4: "4242", expiry: "2028-08", cardholder: undefined, billing: home, fields: ["number"] }],
      },
    })
  })
  test("fill-form keeps only form fields", () => {
    const m = parseHostMessage({ id: 2, type: "fill-form", verified: true, values: { number: "4242424242424242", "given-name": "Alex", pin: "9876" } })
    expect(m).toEqual({ kind: "reply", id: 2, reply: { type: "fill-form", verified: true, values: { number: "4242424242424242", "given-name": "Alex" } } })
    expect(parseHostMessage({ id: 3, type: "fill-form", values: [] })).toBeNull()
  })
})

test("isRef", () => {
  expect(isRef(REF)).toBe(true)
  expect(isRef(REF.toUpperCase())).toBe(false)
  expect(isRef(`${REF}x`)).toBe(false)
  expect(isRef(42)).toBe(false)
})
