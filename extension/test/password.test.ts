import { afterEach, beforeEach, expect, test } from "bun:test"
import { scanPage } from "../src/content/detect"
import { alreadySaved, passwordForm, passwordStep } from "../src/content/password"
import { AgentLogins } from "../src/bg/agent"
import { Autofill } from "../src/bg/autofill"
import { parseHostMessage } from "../src/protocol"
import { fakeHost, installChrome, SITE } from "./chrome"

const request = "a".repeat(32)
const probe = { type: "db:password", request, step: "probe" } as const
const prepare = { ...probe, step: "prepare", create: true, username: "alex@example.com" } as const
const fill = { ...probe, step: "fill", password: "Generated-Test-Value-42" } as const
const reset = `<form><label>New password<input type="password" id="NewPassword"></label>
  <label>Confirm password<input type="password" id="ConfirmPassword"></label><button>Reset password</button></form>`
const saved = { origin: Object.getOwnPropertyDescriptor(self, "origin"), hit: document.elementFromPoint, hits: document.elementsFromPoint, observer: globalThis.IntersectionObserver }

function page(html: string, path = "/resetpassword.aspx") {
  history.replaceState(null, "", path)
  document.body.innerHTML = html
  for (const el of document.querySelectorAll("form,label")) el.getBoundingClientRect = () => new DOMRect(0, 0, 300, 300)
  const boxes = [...document.querySelectorAll("input")]
  boxes.forEach((el, i) => { el.getBoundingClientRect = () => new DOMRect(0, 50 * i, 240, 32) })
  document.elementFromPoint = (_, y) => boxes[Math.floor(y / 50)] ?? null
  document.elementsFromPoint = (x, y) => [document.elementFromPoint(x, y)!]
  return boxes
}

beforeEach(() => {
  Object.defineProperty(self, "origin", { configurable: true, value: location.origin })
  globalThis.IntersectionObserver = class {
    constructor(private callback: (entries: unknown[]) => void) {}
    observe() { this.callback([{ isVisible: true, intersectionRatio: 1 }]) }
    disconnect() {}
  } as unknown as typeof IntersectionObserver
})

afterEach(() => {
  if (saved.origin) Object.defineProperty(self, "origin", saved.origin)
  else Reflect.deleteProperty(self, "origin")
  history.replaceState(null, "", "/login")
  document.body.innerHTML = ""
  document.elementFromPoint = saved.hit
  document.elementsFromPoint = saved.hits
  globalThis.IntersectionObserver = saved.observer
})

test("reset pins both boxes, fills once, suppresses the saved value and never submits", async () => {
  const boxes = page(reset)
  let submits = 0
  document.forms[0].onsubmit = () => { submits++; return false }
  expect(passwordForm(scanPage())?.fields.map(f => f.role)).toEqual(["new-password", "new-password"])
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep({ ...prepare, create: false })).toEqual({})
  expect(await passwordStep(fill)).toBe(true)
  expect(boxes.map(el => el.value)).toEqual([fill.password, fill.password])
  expect(alreadySaved(fill.password)).toBe(true)
  expect(alreadySaved("changed")).toBe(false)
  expect(submits).toBe(0)
  for (const b of boxes) b.value = ""
  expect(await passwordStep(fill)).toBeFalsy()
})

test("generic reset pair and a change with a distinct current password", async () => {
  page(`<form><input type=password><input type=password><button>Reset password</button></form>`)
  expect(passwordForm(scanPage())?.fields.length).toBe(2)
  const boxes = page(`<form><input autocomplete="current-password" type=password>
    <input autocomplete="new-password" type=password><input autocomplete="new-password" type=password>
    <button>Change password</button></form>`, "/change-password")
  boxes[0].value = "existing"
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep({ ...prepare, create: false })).toEqual({})
  expect(await passwordStep(fill)).toBe(true)
  expect(boxes.map(b => b.value)).toEqual(["existing", fill.password, fill.password])
})

test("signup only writes an empty identifier and honors field constraints", async () => {
  const [email, password] = page(`<form><input type=email name=email><input type=password autocomplete=new-password maxlength=30><button>Create account</button></form>`, "/signup")
  email.value = "other@example.com"
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep(prepare)).toBeNull()
  email.value = ""
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep(prepare)).toEqual({ maxLength: 30 })
  expect(await passwordStep(fill)).toBe(true)
  expect(email.value).toBe(prepare.username)
  expect(password.value).toBe(fill.password)
})

test("never approves sign-in, unsafe actions, covered, changed or nonempty forms", async () => {
  page(`<form><input type=password autocomplete=current-password><button>Sign in</button></form>`, "/login")
  expect(await passwordStep(probe)).toBeNull()
  page(reset.replace("<form>", '<form action="https://other.example/">'))
  expect(await passwordStep(probe)).toBeNull()
  const boxes = page(reset)
  boxes[0].value = "typed"
  expect(await passwordStep(probe)).toBeNull()
  boxes[0].value = ""
  document.elementFromPoint = () => document.body
  expect(await passwordStep(probe)).toBeNull()
  page(reset)
  expect(await passwordStep(probe)).toBe(true)
  page(reset)
  expect(await passwordStep(prepare)).toBeNull()
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep(prepare)).toEqual({})
  document.forms[0].action = "http://example.com"
  expect(await passwordStep(fill)).toBeFalsy()
})

test("agent routes to the pinned top document only and sends no values in reports", async () => {
  const fake = installChrome()
  const host = fakeHost()
  const agent = new AgentLogins(host.host, new Autofill(host.host))
  const target = { origin: SITE, request, tab: 1, document: "top-doc" }
  const send = { ...target, step: "password-fill", password: fill.password } as const
  expect(parseHostMessage({ type: "login", login: send })).toEqual({ kind: "login", login: send })
  expect(parseHostMessage({ type: "login", login: { ...send, origin: "http://example.com" } })).toBeNull()
  fake.answer = (m) => m.type === "db:password" && m.step === "prepare" ? { maxLength: 30 } : true
  await agent.handle({ step: "password-probe", request, origin: SITE, conn: 2 })
  await agent.handle({ ...target, step: "password-prepare", create: true, username: prepare.username })
  await agent.handle(send)
  fake.frames["1:0"].documentId = "replacement"
  await agent.handle(send)
  expect(fake.delivered.filter(m => m.message.type === "db:password" && m.message.step === "fill")).toHaveLength(1)
  const reports = host.requests.filter(r => r.type === "login-report").map(r => r.report)
  expect(reports).toMatchObject([
    { kind: "candidates", candidates: [{ state: "ready" }] },
    { kind: "password-ready", field: { maxLength: 30 } },
    { kind: "status", state: "filled" },
    { kind: "status", state: "refused" },
  ])
  expect(JSON.stringify(reports)).not.toContain(fill.password)
  expect(JSON.stringify(reports)).not.toContain(prepare.username)
})

test("ASP.NET WebForms reset page ignores hidden header login and off-screen footer newsletter email", async () => {
  // Full page-wrapping <form id="aspnetForm"> with hidden LoginPassword, visible NewPassword + ConfirmPassword,
  // header Sign In/Forgot Password chrome, and a footer newsletter email input that is scrolled off-screen.
  const boxes = page(`<form id="aspnetForm" method="post" action="./resetpassword.aspx">
    <header>
      <a href="/login">Sign In</a><a href="/forgot">Forgot Password</a>
      <input type="password" id="gb-signin-password-input" name="LoginPassword" autocomplete="">
    </header>
    <main>
      <h2>Reset Password</h2>
      <input type="password" id="ctl00_ctl00_NewPassword" name="ctl00$ctl00$NewPassword" autocomplete="">
      <input type="password" id="ctl00_ctl00_ConfirmPassword" name="ctl00$ctl00$ConfirmPassword" autocomplete="">
      <button type="submit">Save Changes</button>
    </main>
    <footer>
      <span id="join-newsletter">Join Newsletter</span>
      <input type="email" name="email" aria-labelledby="join-newsletter">
    </footer>
  </form>`, "/resetpassword.aspx")
  for (const el of document.querySelectorAll("header,main,footer")) el.getBoundingClientRect = () => new DOMRect(0, 0, 300, 300)
  // Hidden header password has 0x0 box; newsletter email is off-screen below the fold.
  boxes[0].getBoundingClientRect = () => new DOMRect(0, 0, 0, 0)
  boxes[1].getBoundingClientRect = () => new DOMRect(0, 50, 240, 32)
  boxes[2].getBoundingClientRect = () => new DOMRect(0, 100, 240, 32)
  boxes[3].getBoundingClientRect = () => new DOMRect(0, 5000, 240, 32)
  document.elementFromPoint = (_, y) => (y < 90 ? boxes[1] : boxes[2])
  document.elementsFromPoint = (x, y) => [document.elementFromPoint(x, y)!]

  const form = passwordForm(scanPage())
  expect(form?.signup).toBe(false)
  expect(form?.fields.map(f => f.el.id)).toEqual(["ctl00_ctl00_NewPassword", "ctl00_ctl00_ConfirmPassword"])
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep({ ...prepare, create: true })).toEqual({})
  expect(await passwordStep(fill)).toBe(true)
  expect(boxes[1].value).toBe(fill.password)
  expect(boxes[2].value).toBe(fill.password)
  expect(boxes[0].value).toBe("")
  expect(boxes[3].value).toBe("")
})

test.each([
  ["reset by path and label", "/reset-password", `<input type=password id=ctl00_ContentPlaceHolder1_NewPassword>`, "change-password", ["new-password"]],
  ["reset by action", "/account", `<input type=password><button>Set password</button>`, "change-password", ["new-password"]],
  ["login with a reset link", "/login", `<input type=password><button>Sign in</button><a>Reset password</a>`, "login", ["password"]],
  ["email first", "/login", `<input autocomplete=username><button>Continue</button>`, "login", ["username"]],
  ["masked PIN beside password", "/login", `<input type=password name=password><input type=password name=pin maxlength=4><button>Sign in</button>`, "login", ["password", "otp"]],
  ["current and new on reset path", "/reset-password", `<input type=password aria-labelledby=cur><span id=cur>Existing password</span><input type=password id=NewPassword><button>Change password</button>`, "change-password", ["password", "new-password"]],
  ["registration", "/signup", `<input type=email><input type=password name=password><input type=password name=confirmPassword><button>Register</button>`, "signup", ["email", "new-password", "new-password"]],
  ["modal over a page-wide form", "/account", `<header><input type=password autocomplete=current-password></header>
    <div role=dialog><input type=password id=NewPassword><input type=password placeholder="Repeat password"><button>Change password</button></div>
    <div role=search><input name=q></div><aside><input type=email></aside>`, "change-password", ["new-password", "new-password"]],
  ["WebForms with unmarked widgets", "/reset", `<input name=promoCode><input name=giftCardNumber><input name=NewsletterEmail type=email>
    <input type=password name=ctl00$ContentPlaceHolder1$NewPassword><input type=password name=ctl00$ContentPlaceHolder1$ConfirmPassword>
    <button>Reset password</button>`, "change-password", ["new-password", "new-password"]],
] as const)("%s: detector and generator agree", (_name, path, controls, kind, roles) => {
  page(`<form>${controls}</form>`, path)
  for (const el of document.querySelectorAll("button, [role=dialog]")) el.getBoundingClientRect = () => new DOMRect(0,0,300,48)
  const result = scanPage()
  expect(result.kind).toBe(kind)
  expect(result.fields.map(f => f.role)).toEqual([...roles])
  expect(passwordForm(result)?.fields.filter(f => f.role === "new-password").length ?? 0).toBe(roles.filter(r => r === "new-password").length)
})

test("external overrides, malformed actions and a changed rule invalidate the agent pin", async () => {
  page(reset.replace("<form>", '<form id="account">') + '<button form=account formaction="https://elsewhere.test/submit">Go</button>')
  expect(await passwordStep(probe)).toBeNull()
  page(reset.replace("<form>", '<form action="https://[">'))
  expect(await passwordStep(probe)).toBeNull()
  const redirected = page(reset.replace("<form>", '<form id="account">') + '<button form=account formaction="/save">Go</button>')
  expect(await passwordStep(probe)).toBe(true)
  document.querySelector("[formaction]")!.setAttribute("formaction", "/other")
  expect(await passwordStep(prepare)).toBeNull()
  expect(redirected.every(f => !f.value)).toBe(true)
  const fields = page(reset.replace("<form>", '<form action="?step=2">'))
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep(prepare)).toEqual({})
  fields[1].maxLength = 8
  expect(await passwordStep(fill)).toBeFalsy()
  fields[1].removeAttribute("maxlength")
  expect(await passwordStep(fill)).toBeFalsy()
  expect(fields.every(f => !f.value)).toBe(true)
})

test("a password delivery is consumed even when two arrive concurrently", async () => {
  page(reset)
  expect(await passwordStep(probe)).toBe(true)
  expect(await passwordStep(prepare)).toEqual({})
  expect((await Promise.all([passwordStep(fill), passwordStep(fill)])).filter(Boolean)).toHaveLength(1)
})
