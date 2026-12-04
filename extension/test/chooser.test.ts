import { afterEach, beforeEach, expect, test } from "bun:test"
import { authReport, signInSignal, takeSignInAction } from "../src/content/auth-state"
import { emailTileId, findAccountTile, findAnotherAccountControl, hasChooserTile } from "../src/content/chooser"
import { corner } from "../src/content/inline/dom"
import type { PageState } from "../src/content/inline"

const state: PageState = { targets: () => [], form: () => 1, kind: () => null, rescan: () => {}, formFields: () => [], formsForm: () => 0 }
const oldHit = document.elementFromPoint
const oldUrl = location.href
const oldWidth = innerWidth
beforeEach(() => {
  location.href = "https://accounts.google.com/AccountChooser"
  document.body.innerHTML = '<button data-identifier="alex@gmail.com">Alex</button>'
  document.elementFromPoint = () => document.querySelector("button")
})
afterEach(() => { document.elementFromPoint = oldHit; location.href = oldUrl; Object.defineProperty(globalThis, "innerWidth", { value: oldWidth, configurable: true }) })

test("chooser actions contain no account and match only when picked", () => {
  const facts = authReport(state, true)
  expect(facts.entry).toBe(true)
  expect(JSON.stringify(facts)).not.toContain("alex")
  const action = takeSignInAction(facts.action!, state, "alex@gmail.com")
  expect(action?.kind).toBe("tile")
  expect(takeSignInAction(facts.action!, state, "alex@gmail.com")).toBeNull()
})

test("Microsoft email tiles are recognized; arbitrary test ids are not", () => {
  location.href = "https://login.microsoftonline.com/common/oauth2/authorize"
  document.body.innerHTML = '<button data-test-id="alex@gmail.com">Alex</button>'
  expect(emailTileId(document.querySelector("button")!)).toBe("alex@gmail.com")
  expect(authReport(state, true).entry).toBe(true)
  expect(findAccountTile("alex@gmail.com", true)).not.toBeNull()
  document.querySelector("button")!.setAttribute("data-test-id", "otherTile")
  expect(hasChooserTile([document], () => true)).toBe(false)
})

test("duplicate or covered tiles cannot be picked", () => {
  document.body.insertAdjacentHTML("beforeend", '<button data-email="alex@gmail.com">Alex</button>')
  expect(takeSignInAction(authReport(state, true).action!, state, "alex@gmail.com")).toBeNull()
  document.body.lastElementChild!.remove()
  document.elementFromPoint = () => document.body
  expect(takeSignInAction(authReport(state, true).action!, state, "alex@gmail.com")).toBeNull()
})

test("a missing account uses the sole another-account control", () => {
  document.body.insertAdjacentHTML("beforeend", '<button id="otherTile">Use another account</button>')
  document.elementFromPoint = () => document.getElementById("otherTile")
  expect(takeSignInAction(authReport(state, true).action!, state, "other@gmail.com")?.kind).toBe("entry")
  document.body.insertAdjacentHTML("beforeend", '<button>Allow</button>')
  expect(findAnotherAccountControl()?.id).toBe("otherTile")
  document.getElementById("otherTile")!.textContent = "Allow"
  expect(findAnotherAccountControl()).toBeNull()
})

test.each(["https://app.test/AccountChooser", "https://accounts.google.com/settings", "http://accounts.google.com/AccountChooser"])("chooser lookalike %s has no tile action", (url) => {
  location.href = url
  const report = authReport(state, true)
  expect(report.action).toBeUndefined()
})

test("280px viewport fits a corner offer independent of scrollbar width", () => {
  Object.defineProperty(globalThis, "innerWidth", { value: 280, configurable: true })
  expect(corner(360, 120)).toEqual({ left: 4, top: 12, width: 272, height: 120 })
  expect(corner(28, 28).width).toBe(28)
})

test("a chooser's tile takes precedence over a generic Sign in link", () => {
  document.body.insertAdjacentHTML("afterbegin", '<a href="/ServiceLogin">Sign in</a>')
  expect(signInSignal(state, false, [document])).toEndWith("|path")
  const report = authReport(state, true)
  expect(takeSignInAction(report.action!, state, "alex@gmail.com")?.kind).toBe("tile")
})
