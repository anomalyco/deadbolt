import { afterEach, expect, test } from "bun:test"
import { approvals } from "../src/content/approvals"
import { ownerOf, type Field } from "../src/content/detect"
import type { PageState } from "../src/content/inline"
import { applyFill, markSubmitted, resetFillState, stepped, type FillHost } from "../src/content/inline/fill"

const hit = document.elementFromPoint
const hits = document.elementsFromPoint
afterEach(() => {
  resetFillState()
  document.body.innerHTML = ""
  document.elementFromPoint = hit
  document.elementsFromPoint = hits
})

test("a chooser click advances a same-document password step only until its approved fill", async () => {
  document.body.innerHTML = '<button>alex@example.test</button>'
  let fields: Field[] = []
  const state: PageState = {
    targets: () => fields, form: () => 1, kind: () => "login", rescan() {},
    formFields: () => [], formsForm: () => 0, manual: () => false,
  }
  resetFillState()
  markSubmitted()
  expect(stepped(state)).toBe(false)
  markSubmitted(true)
  // The site replaces its chooser with a password form, without navigating.
  document.body.innerHTML = '<input type="password" autocomplete="current-password">'
  const password = document.querySelector("input")!
  fields = [{ el: password, role: "password", owner: ownerOf(password) }]
  document.elementFromPoint = () => password
  document.elementsFromPoint = () => [password]
  expect(stepped(state)).toBe(true)
  const host: FillHost = {
    state: () => state, mode: () => "accounts", isTop: true, host: () => null,
    closeMenu() {}, clearGesture() {}, pillSettled: async () => {}, filling() {}, ownPill: () => null, openPill() {},
  }
  expect(await applyFill(host, { type: "db:fill", form: 1, approval: "not-approved", values: { password: "synthetic-password" }, notice: "test" })).toEqual({ filled: [] })
  expect(stepped(state)).toBe(true)
  const approval = approvals.grant(1, fields)
  expect(await applyFill(host, { type: "db:fill", form: 1, approval, values: { password: "synthetic-password" }, notice: "test" })).toEqual({ filled: ["password"] })
  expect(password.value).toBe("synthetic-password")
  expect(stepped(state)).toBe(false)
  markSubmitted(true)
  resetFillState()
  expect(stepped(state)).toBe(false)
})
