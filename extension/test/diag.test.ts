import { expect, test } from "bun:test"
import { Diagnostics, failure } from "../src/bg/diag"
import { Host } from "../src/bg/host"
import type { Diagnostic, Notice } from "../src/protocol"

test("the wire and ring get the same closed projection, never a page or exception value", () => {
  const sent: Notice[] = []
  const log = new Diagnostics(n => sent.push(n))
  const url = "https://user:private@example.test:8443/resetpassword.aspx/short/550e8400-e29b-41d4-a716-446655440000/YW55IGNhcm5hbCBwbGVhc3VyZS4/private?email=private#code"
  log.record("fill_refused", "agent", "no_form", url, {
    roles: ["new-password", "new-password", "private"],
    kind: "private", line: 999_999, detail: "private",
  } as unknown as Diagnostic)
  const data: Diagnostic = { event: "fill_refused", surface: "agent", reason: "no_form", origin: "https://example.test:8443", path_hint: "/resetpassword.aspx/:id/:id/:id", roles: ["new-password", "new-password"] }
  expect(sent).toEqual([{ type: "diag", data }])
  expect(log.recent().map(r => r.data)).toEqual([data])
  log.record("bg_error", "bg", failure(new TypeError("private")), "file:///private", { line: 21 })
  log.record("fill_ok", "popup", "ok", "https://example.test/login/123456789012/abcdef012345/private%40test", { roles: Array(99).fill("password") })
  expect(sent[1].data).toEqual({ event: "bg_error", surface: "bg", reason: "type_error", roles: [], line: 21 })
  expect(sent[2].data.path_hint).toBe("/login/:id/:id/:id")
  expect(sent[2].data.roles).toHaveLength(8)
  log.record("save_dropped", "save", "private" as never)
  expect(sent).toHaveLength(3)
  expect(JSON.stringify(log.recent())).not.toContain("private")
})

test("a storm is throttled, with no deferred backlog, and only the newest 100 survive", () => {
  let now = 0
  let count = 0
  const log = new Diagnostics(() => { count++ }, () => now)
  for (let i = 0; i < 500; i++) log.record("content_error", "content", "rejection")
  expect(count).toBe(32)
  now = 249
  log.record("content_error", "content", "rejection")
  expect(count).toBe(32)
  for (let line = 1; line <= 101; line++) {
    now += 250
    log.record("bg_error", "bg", "type_error", undefined, { line })
  }
  expect(count).toBe(133)
  expect(log.recent()).toHaveLength(100)
  expect(log.recent()[0].data.line).toBe(2)
  expect(log.recent().at(-1)?.data.line).toBe(101)
})

test("a diagnostic cannot connect, unlock, or throw if the port closes", () => {
  let connects = 0
  const host = new Host(() => { connects++; throw Error("closed") })
  const log = new Diagnostics(n => host.postDiagnostic(n))
  log.record("save_failed", "save", "locked")
  expect(connects).toBe(0)
  log.post = () => { throw Error("closed") }
  log.record("menu_failed", "corner", "timeout")
  log.record("content_error", "content", "worker_error", "invalid URL")
  expect(log.recent()).toHaveLength(2)
  const proxy = Proxy.revocable({}, {})
  proxy.revoke()
  expect(failure(proxy.proxy)).toBe("worker_error")
})

test("postback diagnosis names the failed transition without carrying the capture", async () => {
  const { installChrome, fakeHost, pageSender } = await import("./chrome")
  const { Saver } = await import("../src/bg/save")
  const { diagnostics } = await import("../src/bg/diag")
  installChrome()
  const saver = new Saver(fakeHost().host)
  const sent: Notice[] = []
  const post = diagnostics.post
  try {
    diagnostics.reset()
    diagnostics.post = n => sent.push(n)
    await saver.capture(pageSender(), {
      username: "private@example.test", password: "private-password", title: "private title",
      kind: "login", roles: ["email", "password"], submission: 1,
    })
    saver.page(pageSender({ documentId: "posted-back" }), "login", ["email", "password"])
    expect(sent.map(n => n.data.event)).toEqual(["save_captured", "save_page", "save_dropped"])
    expect(sent.at(-1)?.data.reason).toBe("postback")
    expect(JSON.stringify(sent)).not.toContain("private")
  } finally {
    diagnostics.post = post
    saver.forgetAll()
  }
})
