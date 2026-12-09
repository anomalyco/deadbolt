import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING } from "../src/auth-state"
import { authReport, takeSignInAction } from "../src/content/auth-state"
import { scanPage, type Field } from "../src/content/detect"
import type { PageState } from "../src/content/inline"
import { initProviderChain } from "../src/content/provider-chain"
import { settledPlan } from "../src/content/signin-submit"
import type { ProviderReport, ToContent } from "../src/messages"
import { installChrome, settle, type FakeChrome } from "./chrome"

// A laid-out page: elements with data-box="left top width height" sit there,
// anything else fills the viewport; a point hits the deepest boxed element.
const rect = Element.prototype.getBoundingClientRect
const hit = { one: document.elementFromPoint, all: document.elementsFromPoint }
let cover: Element | null = null
function boxOf(el: Element) {
  const b = el.getAttribute("data-box")?.split(" ").map(Number)
  const [left, top, width, height] = b ?? [0, 0, innerWidth, innerHeight]
  return { x: left, y: top, left, top, width, height, right: left + width, bottom: top + height, toJSON() {} } as DOMRect
}
function at(x: number, y: number): Element | null {
  if (cover) return cover
  const boxed = Array.from(document.querySelectorAll("[data-box]")).filter((el) => {
    const r = boxOf(el)
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
  })
  return boxed.at(-1) ?? document.body
}

let fake: FakeChrome
let fields: Field[] = []
let formId = 0
let kind: ReturnType<typeof scanPage>["kind"] = null
let detectedSubmit: Element | undefined
const submits: Array<{ form: HTMLFormElement | null; button: HTMLElement }> = []
const state: PageState = {
  targets: () => fields,
  form: () => formId,
  kind: () => kind,
  rescan() {
    const r = scanPage()
    detectedSubmit = r.submit
    const next = r.kind && r.kind !== "reset" ? r.fields : []
    if (next.length !== fields.length || next.some((f, i) => f.el !== fields[i].el)) formId++
    fields = next
    kind = r.kind
  },
  formFields: () => [],
  formsForm: () => 0,
}

const WORKER = () => ({ id: chrome.runtime.id, url: chrome.runtime.getURL("background.js") }) as chrome.runtime.MessageSender
function deliver<T>(message: ToContent, sender = WORKER()): Promise<T> {
  return new Promise((resolve) => {
    for (const l of fake.listeners) l(message, sender, (r) => resolve(r as T))
  })
}
const status = (session: string, label = "Signing in with Google…", done?: boolean) => deliver<boolean>({ type: "db:provider-status", session, label, ...(done ? { done } : {}) })
const probe = (session: string, account?: string) => deliver<ProviderReport>({ type: "db:provider-probe", session, provider: "google", site: "example.com", ...(account ? { account } : {}) })
const act = (session: string, action: string, values?: Record<string, string>) => deliver<boolean>({ type: "db:provider-act", session, action, ...(values ? { values } : {}) })

function page(html: string, url = "https://accounts.google.com/v3/signin/identifier") {
  ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(url)
  document.body.innerHTML = html
  fields = []
  kind = null
}

let n = 0
const fresh = () => `session-${++n}`

beforeAll(() => {
  Element.prototype.getBoundingClientRect = function (this: Element) {
    return boxOf(this)
  }
  document.elementFromPoint = at
  document.elementsFromPoint = (x, y) => [at(x, y)].filter((e): e is Element => !!e)
  fake = installChrome()
  fake.local[SIGNIN_SETTING] = true
  initProviderChain(state, { enabled: () => true, submit: (form, button) => void submits.push({ form, button }), submitControl: () => detectedSubmit })
})
afterAll(() => {
  ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL("https://example.com/login")
  Element.prototype.getBoundingClientRect = rect
  document.elementFromPoint = hit.one
  document.elementsFromPoint = hit.all
})
beforeEach(() => {
  cover = null
  submits.length = 0
})

const LOGIN = `<main data-box="0 100 600 400"><form method="post" action="/v3/signin/challenge" data-box="0 100 600 400">
  <label for="e">Email</label><input id="e" type="email" autocomplete="username" data-box="10 120 300 32">
  <label for="p">Password</label><input id="p" type="password" autocomplete="current-password" data-box="10 170 300 32">
  <button type="submit" data-box="10 220 100 32">Next</button></form></main>`

describe("provider chain, page side", () => {
  test("a provider button is an offer's entry, with an action the go step can't use", () => {
    page(`<button data-box="10 10 200 40">Continue with Google</button>`, "https://www.example.com/")
    const facts = authReport(state, true)
    expect(facts.entry).toBe(true)
    expect(facts.action).toBeString()
    expect(takeSignInAction(facts.action!, state)).toBeNull()
  })

  test("on the site's page: an email step alone only for a linked chain with no provider button at all; an unlinked chain's entry link stays home", async () => {
    const entry = (session: string, home?: string[]) => deliver<ProviderReport>({ type: "db:provider-probe", session, provider: "google", site: "example.com", entry: true, ...(home ? { home } : {}) })
    const EMAIL = `<main data-box="0 100 600 400"><form action="/login" method="post" data-box="0 100 600 300"><label for="e">Email</label><input id="e" type="email" autocomplete="username" data-box="10 120 300 32"><button type="submit" data-box="10 170 100 32">Continue</button></form>`
    const GIS = `<iframe srcdoc="<button>Sign in with Google</button>" src="https://accounts.google.com/gsi/button?type=standard" title="Sign in with Google Button" data-box="10 260 240 40"></iframe>`
    const UNLINKED = ["https://www.example.com"]
    // A Google Identity Services button beside the email step: Deadbolt can't
    // click its frame, and types nothing; the chain ends and the pick points at it.
    for (const home of [undefined, UNLINKED]) {
      const s = fresh()
      page(`${EMAIL}${GIS}</main>`, "https://www.example.com/login")
      await status(s)
      expect([home, (await entry(s, home)).kind]).toEqual([home, "stop"])
    }
    // No button at all: the linked chain's email step, after the page had its time to settle; never an unlinked one's.
    const linked = fresh()
    page(`${EMAIL}</main>`, "https://www.example.com/login")
    await status(linked)
    const started = performance.now()
    expect(await entry(linked)).toMatchObject({ kind: "identifier", roles: ["username"] })
    expect(performance.now() - started).toBeGreaterThan(1500)
    const unlinked = fresh()
    await status(unlinked)
    expect((await entry(unlinked, UNLINKED)).kind).toBe("stop")
    // An unlinked chain's entry link: to the provider's own sign-in page, or nowhere off the page.
    const link = (href: string) => `<a href="${href}" data-box="10 10 220 40">Sign in with Google</a>`
    for (const [href, kind] of [["https://accounts.google.com/o/oauth2/v2/auth?client_id=x", "entry"], ["/auth/google", "entry"], ["https://sso.example.com/start", "stop"], ["https://evil.test/google", "stop"]]) {
      const s = fresh()
      page(link(href), "https://www.example.com/login")
      await status(s)
      expect([href, (await entry(s, UNLINKED)).kind]).toEqual([href, kind])
    }
  })

  test("an unlinked chain never clicks a tile on the provider's chooser, in any language", async () => {
    const s = fresh()
    const chooser = `<h1>Konto auswählen</h1><p>weiter zu Example</p><ul><li data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>`
    page(chooser, `https://accounts.google.com/o/oauth2/v2/auth?hl=de&redirect_uri=${encodeURIComponent("https://www.example.com/cb")}`)
    await status(s)
    const ask = (home?: string[]) => deliver<ProviderReport>({ type: "db:provider-probe", session: s, provider: "google", site: "example.com", account: "alex@gmail.com", ...(home ? { home } : {}) })
    expect(await ask(["https://www.example.com"])).toEqual({ kind: "stop", reason: "choose" })
    expect((await ask()).kind).toBe("chooser")
  })

  test("only the service worker drives it", async () => {
    page(LOGIN)
    expect(await deliver({ type: "db:provider-status", session: fresh(), label: "x" }, { id: "other" } as chrome.runtime.MessageSender)).toBe(false)
  })

  test("hard consent preempts the chooser's tile", async () => {
    const s = fresh()
    page(`<h1>Choose an account</h1><ul><li data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>`, "https://accounts.google.com/o/oauth2/v2/auth")
    await status(s)
    expect((await probe(s, "alex@gmail.com")).kind).toBe("chooser")
    document.body.insertAdjacentHTML("beforeend", `<button data-box="400 300 80 32">Allow</button>`)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "consent" })
    // "to continue to" is Google's chooser copy, not consent.
    page(`<h1>Choose an account</h1><p>to continue to Example</p><ul><li data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>`, "https://accounts.google.com/o/oauth2/v2/auth")
    expect((await probe(s, "alex@gmail.com")).kind).toBe("chooser")
  })

  test("consent appearing after the probe stops the click", async () => {
    const s = fresh()
    page(`<ul><li id="t" data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>`, "https://accounts.google.com/o/oauth2/v2/auth")
    await status(s)
    const report = await probe(s, "alex@gmail.com")
    let clicked = 0
    document.getElementById("t")!.addEventListener("click", () => clicked++)
    document.body.insertAdjacentHTML("beforeend", `<p>Example wants to access your Google Account</p>`)
    expect(await act(s, report.action!)).toBe(false)
    await settle()
    expect(clicked).toBe(0)
  })

  test("two tiles for the account are ambiguous", async () => {
    const s = fresh()
    page(`<ul><li data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li><li data-box="10 160 300 48" data-email="alex@gmail.com">Alex</li></ul>`, "https://accounts.google.com/o/oauth2/v2/auth")
    await status(s)
    expect((await probe(s, "alex@gmail.com")).kind).toBe("stop")
  })

  test("a form fills whole and submits, or not at all", async () => {
    const s = fresh()
    page(LOGIN)
    await status(s)
    const report = await probe(s)
    expect(report).toMatchObject({ kind: "form", roles: ["password", "username"] })
    const email = document.getElementById("e") as HTMLInputElement
    const password = document.getElementById("p") as HTMLInputElement
    // A missing value writes nothing; nor does a value for a role the form doesn't have.
    expect(await act(s, report.action!, { username: "alex@example.com" })).toBe(false)
    expect([email.value, password.value]).toEqual(["", ""])
    const again = await probe(s)
    expect(await act(s, again.action!, { username: "alex@example.com", password: "pw", totp: "123456" })).toBe(false)
    expect([email.value, password.value]).toEqual(["", ""])
    const third = await probe(s)
    expect(await act(s, third.action!, { username: "alex@example.com", password: "pw" })).toBe(true)
    expect([email.value, password.value]).toEqual(["alex@example.com", "pw"])
    await Bun.sleep(200)
    expect(submits).toHaveLength(1)
    expect(submits[0].button.textContent).toBe("Next")
  })

  test("a fill interrupted midway takes back what it wrote", async () => {
    const s = fresh()
    page(LOGIN)
    await status(s)
    const report = await probe(s)
    const pending = act(s, report.action!, { username: "alex@example.com", password: "pw" })
    // Between the identifier and the password, the chain ends.
    await Bun.sleep(5)
    await status(s, "", true)
    expect(await pending).toBe(false)
    expect((document.getElementById("e") as HTMLInputElement).value).toBe("")
    expect((document.getElementById("p") as HTMLInputElement).value).toBe("")
    expect(submits).toHaveLength(0)
  })

  test("a cross-origin action stops before any value is asked for", async () => {
    const s = fresh()
    page(LOGIN.replace('action="/v3/signin/challenge"', 'action="https://evil.test/collect"'))
    await status(s)
    expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
  })

  test("a cover over the field, Deadbolt's own pill included, fails closed", async () => {
    const s = fresh()
    page(LOGIN)
    await status(s)
    cover = document.documentElement.lastElementChild
    expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
  })

  test("a stopped session stays stopped; an older end never removes a newer pill", async () => {
    const s = fresh()
    page(LOGIN)
    await status(s)
    // The person's own press (simulated: dispatched events are untrusted, so mark it).
    const press = new Event("pointerdown")
    Object.defineProperty(press, "isTrusted", { value: true })
    window.dispatchEvent(press)
    expect(fake.sent).toContainEqual({ type: "db:signin-stop" })
    expect(await status(s)).toBe(false)
    expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
    const next = fresh()
    expect(await status(next)).toBe(true)
    expect(await status(s, "Signed in", true)).toBe(false)
    const old = fresh()
    await status(old)
    await status(next)
    expect(await status(old, "", true)).toBe(true)
    expect((await probe(next)).kind).toBe("form")
  })

  test("a click finds its control afresh when it lands", async () => {
    const TILE = `<ul><li id="t" data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>`
    const s = fresh()
    page(TILE, "https://accounts.google.com/o/oauth2/v2/auth")
    await status(s)
    let clicked = 0
    document.getElementById("t")!.addEventListener("click", () => clicked++)
    expect(await act(s, (await probe(s, "alex@gmail.com")).action!)).toBe(true)
    await settle()
    expect(clicked).toBe(1)
    // A second tile for the account between the answer and the click: ambiguous, no click.
    expect(await act(s, (await probe(s, "alex@gmail.com")).action!)).toBe(true)
    document.querySelector("ul")!.insertAdjacentHTML("beforeend", `<li data-box="10 160 300 48" data-email="alex@gmail.com">Alex</li>`)
    await settle()
    expect(clicked).toBe(1)
  })

  async function filled() {
    const s = fresh()
    page(LOGIN)
    await status(s)
    expect(await act(s, (await probe(s)).action!, { username: "alex@example.com", password: "pw" })).toBe(true)
    return { email: document.getElementById("e") as HTMLInputElement, password: document.getElementById("p") as HTMLInputElement }
  }
  const setValue = (el: HTMLInputElement, v: string) => Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, v)

  test("a same-document URL change revokes the delayed submit", async () => {
    const { email, password } = await filled()
    history.replaceState(null, "", "/v3/signin/changed")
    await Bun.sleep(200)
    expect(submits).toHaveLength(0)
    expect([email.value, password.value]).toEqual(["alex@example.com", "pw"])
  })

  test("the delayed submit declines a stale form", async () => {
    // Restyled: the submit control moved out of view.
    await filled()
    document.querySelector("button")!.setAttribute("data-box", "10 900 100 32")
    await Bun.sleep(200)
    // A field swapped for another holding the same value.
    const swap = await filled()
    const twin = swap.password.cloneNode() as HTMLInputElement
    swap.password.replaceWith(twin)
    setValue(twin, "pw")
    await Bun.sleep(200)
    // A value changed after the fill.
    const changed = await filled()
    setValue(changed.email, "someone@example.com")
    await Bun.sleep(200)
    // A new field to type in.
    await filled()
    document.querySelector("form")!.insertAdjacentHTML("beforeend", `<input type="text" name="extra" data-box="10 270 300 32">`)
    await Bun.sleep(200)
    expect(submits).toHaveLength(0)
    expect(changed.email.value).toBe("someone@example.com")
  })

  test("an ended session can't be rearmed by a late active status", async () => {
    const s = fresh()
    page(LOGIN)
    await status(s)
    expect(await status(s, "", true)).toBe(true)
    expect(await status(s)).toBe(false)
    expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
  })

  test("idle clicks do not wake the worker; armed tabs stop before first status, and submit clicks spare automatic flows", async () => {
    await Bun.sleep(350)
    const trusted = (type: string) => {
      const ev = new Event(type, { bubbles: true, composed: true })
      Object.defineProperty(ev, "isTrusted", { value: true })
      return ev
    }
    // Idle tab: no db:signin-stop sent on trusted pointerdown/click.
    const idleBefore = fake.sent.length
    window.dispatchEvent(trusted("pointerdown"))
    expect(fake.sent.slice(idleBefore)).toEqual([])

    // Armed for a provider chain (before first db:provider-status): stops the pick.
    expect(await deliver<boolean>({ type: "db:signin-active", on: true, chain: true })).toBe(true)
    const chainBefore = fake.sent.length
    window.dispatchEvent(trusted("pointerdown"))
    expect(fake.sent.slice(chainBefore)).toContainEqual({ type: "db:signin-stop" })

    // Armed for an automatic flow (not a chain): clicking the form's own submit button does NOT cancel it.
    await Bun.sleep(350)
    page(LOGIN)
    state.rescan()
    const submitBtn = document.querySelector("button")!
    expect(await deliver<boolean>({ type: "db:signin-active", on: true })).toBe(true)
    const autoSubmitBefore = fake.sent.length
    submitBtn.dispatchEvent(trusted("pointerdown"))
    submitBtn.dispatchEvent(trusted("click"))
    expect(fake.sent.slice(autoSubmitBefore)).toEqual([])

    // Clicking outside the submit button DOES cancel the automatic flow.
    window.dispatchEvent(trusted("pointerdown"))
    expect(fake.sent.slice(autoSubmitBefore)).toContainEqual({ type: "db:signin-stop" })

    // Armed for a pre-status provider chain: clicking the form's submit button sends chainOnly so automatic flow isn't killed.
    await Bun.sleep(350)
    expect(await deliver<boolean>({ type: "db:signin-active", on: true, chain: true })).toBe(true)
    const chainSubmitBefore = fake.sent.length
    submitBtn.dispatchEvent(trusted("pointerdown"))
    expect(fake.sent.slice(chainSubmitBefore)).toContainEqual({ type: "db:signin-stop", chainOnly: true })

    // Disarming returns to quiet idle behavior, and non-worker senders cannot arm it.
    expect(await deliver<boolean>({ type: "db:signin-active", on: false })).toBe(true)
    expect(await deliver<boolean>({ type: "db:signin-active", on: true, chain: true }, { id: "other" } as chrome.runtime.MessageSender)).toBe(false)
    await Bun.sleep(350)
    const afterOff = fake.sent.length
    window.dispatchEvent(trusted("pointerdown"))
    expect(fake.sent.slice(afterOff)).toEqual([])
  })

  test("Google's sign-in disclosure is not consent when the chooser returns home; a consent control still is", async () => {
    const s = fresh()
    const footer = "<p>To continue, Google will share your name, email address, language preference and profile picture with Acme.</p>"
    const chooser = `<h1>Choose an account</h1><ul><li data-box="10 100 300 48" data-identifier="alex@gmail.com">Alex</li></ul>${footer}`
    page(chooser, "https://accounts.google.com/o/oauth2/v2/auth?client_id=acme&redirect_uri=https%3A%2F%2Fwww.example.com%2Fcallback")
    await status(s)
    expect((await probe(s, "alex@gmail.com")).kind).toBe("chooser")
    document.body.insertAdjacentHTML("beforeend", `<button data-box="400 300 120 32">Continue as Alex</button>`)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "consent" })
    // A client the URL can't tie to the site: picking the account may be the consent itself.
    page(chooser, "https://accounts.google.com/o/oauth2/v2/auth?client_id=someone")
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "consent" })
    // Sending the person anywhere but the site: nothing at all.
    page(chooser, "https://accounts.google.com/o/oauth2/v2/auth?client_id=someone&redirect_uri=https%3A%2F%2Fevil.test%2Fcallback")
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "unknown" })
  })

  test.each([
    "https://accounts.google.com/security/signinoptions/password",
    "https://accounts.google.com/v3/signin/reauth",
    "https://accounts.google.com/settings/passkeys",
    "https://accounts.google.com/",
  ])("off the provider's sign-in paths (%s) nothing is offered, a lone passkey link included", async (url) => {
    const s = fresh()
    page(LOGIN, url)
    await status(s)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "unknown" })
    page(`<h1>Confirm it's you</h1><button data-box="10 100 200 40">Use a passkey</button>`, url)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "unknown" })
  })

  test.each([
    ["continue=https%3A%2F%2Fmyaccount.google.com%2Fsecurity", "stop"],
    ["redirect_uri=https%3A%2F%2Fevil.test%2Fcb", "stop"],
    ["redirect_uri=https%3A%2F%2Fwww.example.com.evil.test%2Fcb", "stop"],
    ["redirect_uri=http%3A%2F%2Fwww.example.com%2Fcb", "stop"],
    ["redirect_uri=https%3A%2F%2Fwww.example.com%2Fcb&continue=https%3A%2F%2Fevil.test%2F", "stop"],
    [`continue=${encodeURIComponent("https://accounts.google.com/signin/oauth?redirect_uri=https://evil.test/cb")}`, "stop"],
    [`continue=${encodeURIComponent("https://accounts.google.com/settings?redirect_uri=https://www.example.com/cb")}`, "stop"],
    ["redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb", "form"],
    [`continue=${encodeURIComponent("https://accounts.google.com/signin/oauth?redirect_uri=https://www.example.com/cb")}`, "form"],
  ] as const)("a provider page whose return URL is %s: %s", async (query, kind) => {
    const s = fresh()
    page(LOGIN, `https://accounts.google.com/v3/signin/challenge/pwd?${query}`)
    await status(s)
    const report = await probe(s, "alex@gmail.com")
    expect(report.kind).toBe(kind)
    if (kind === "stop") expect(report.reason).toBe("unknown")
  })

  const TOTP = (chip: string, extra = "") => `<h1>2-Step Verification</h1>
<p><span data-profile-identifier="" data-box="10 60 200 20">${chip}</span></p>
<p>Get a verification code from the Google Authenticator app.</p>${extra}
<form method="post" action="/v3/signin/challenge/totp" data-box="0 100 600 300"><input type="tel" name="totpPin" autocomplete="one-time-code" inputmode="numeric" maxlength="6" aria-label="Enter code" data-box="10 120 300 32"><button data-box="10 170 100 32">Next</button></form>`
  const TOTP_URL = "https://accounts.google.com/v3/signin/challenge/totp"

  test("a GET form with an action refuses rather than leaking credentials in the URL", async () => {
    const s = fresh()
    page(LOGIN.replace('method="post" ', ""))
    await status(s)
    expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
  })

  test("a Google code step's account chip for the linked account is not a delivery address", async () => {
    const s = fresh()
    page(TOTP("alex@gmail.com"), TOTP_URL)
    await status(s)
    expect(await probe(s, "alex@gmail.com")).toMatchObject({ kind: "form", roles: ["otp"] })
    // Strict otherwise: no account named, another account's chip, or any other line with it.
    expect(await probe(s)).toEqual({ kind: "stop", reason: "sms" })
    page(TOTP("someone@gmail.com"), TOTP_URL)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "sms" })
    page(TOTP("alex@gmail.com", "<p>We sent a code to alex@gmail.com</p>"), TOTP_URL)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "sms" })
    page(TOTP("alex@gmail.com", "<p>alex@gmail.com</p><p>Or get a text message instead</p>"), TOTP_URL)
    expect(await probe(s, "alex@gmail.com")).toEqual({ kind: "stop", reason: "sms" })
  })

  const pill = () => Array.from(document.documentElement.children).find((el) => el instanceof HTMLElement && el.style.zIndex === "2147483647")

  test("a new session's pill survives the old one's fade", async () => {
    const a = fresh(), b = fresh()
    page(LOGIN)
    await status(a)
    await status(a, "Signed in", true)
    const old = pill()
    await status(b)
    expect(pill()).not.toBe(old)
    await Bun.sleep(1500)
    expect(pill()?.isConnected).toBe(true)
    await status(b, "", true)
    expect(pill()).toBeUndefined()
  })

  test("a declined submit ends the chain at once and keeps the filled form", async () => {
    await Bun.sleep(350)
    const before = fake.sent.length
    const { email, password } = await filled()
    setValue(email, "someone@example.com")
    await Bun.sleep(200)
    expect(submits).toHaveLength(0)
    expect(fake.sent.slice(before)).toContainEqual({ type: "db:signin-stop" })
    expect([email.value, password.value]).toEqual(["someone@example.com", "pw"])
    await Bun.sleep(400)
    expect(pill()).toBeUndefined()
  })

  test("in a frame, a press only forwards a stop; status, probes and acts are refused", async () => {
    await settle()
    const s = fresh()
    page(LOGIN)
    const real = Object.getOwnPropertyDescriptor(window, "top")
    Object.defineProperty(window, "top", { configurable: true, get: () => ({}) })
    try {
      expect(window === window.top).toBe(false)
      expect(await status(s)).toBe(false)
      expect(await probe(s)).toEqual({ kind: "stop", reason: "unknown" })
      expect(pill()).toBeUndefined()
      await Bun.sleep(350)
      // Idle frame stays quiet until the worker arms the tab.
      const idleBefore = fake.sent.length
      const idlePress = new Event("click")
      Object.defineProperty(idlePress, "isTrusted", { value: true })
      window.dispatchEvent(idlePress)
      expect(fake.sent.slice(idleBefore)).toEqual([])
      expect(await deliver<boolean>({ type: "db:signin-active", on: true, chain: true })).toBe(true)
      const before = fake.sent.length
      const press = new Event("click")
      Object.defineProperty(press, "isTrusted", { value: true })
      window.dispatchEvent(press)
      expect(fake.sent.slice(before)).toContainEqual({ type: "db:signin-stop" })
      // In an armed subframe for an automatic flow, clicking the form's own submit button spares it.
      state.rescan()
      const frameBtn = document.querySelector("button")!
      await Bun.sleep(350)
      expect(await deliver<boolean>({ type: "db:signin-active", on: true })).toBe(true)
      const subSubmitBefore = fake.sent.length
      const subPress = new Event("pointerdown", { bubbles: true, composed: true })
      Object.defineProperty(subPress, "isTrusted", { value: true })
      frameBtn.dispatchEvent(subPress)
      expect(fake.sent.slice(subSubmitBefore)).toEqual([])
      // Form-less subframe step (e.g. Apple widget): clicking the detected submit control spares it, while Escape cancels.
      page(`<div data-box="0 100 400 200"><input id="acct" type="email" autocomplete="username" data-box="10 120 300 32"><button type="submit" id="sign-in" data-box="10 170 100 32"><span data-box="20 175 60 20">Continue</span></button></div>`)
      state.rescan()
      const formlessBefore = fake.sent.length
      const spanPress = new Event("pointerdown", { bubbles: true, composed: true })
      Object.defineProperty(spanPress, "isTrusted", { value: true })
      document.querySelector("#sign-in span")!.dispatchEvent(spanPress)
      expect(fake.sent.slice(formlessBefore)).toEqual([])
      const esc = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, composed: true })
      Object.defineProperty(esc, "isTrusted", { value: true })
      window.dispatchEvent(esc)
      expect(fake.sent.slice(formlessBefore)).toContainEqual({ type: "db:signin-stop" })
      // Disarming via db:signin-active { on: false } calls noteStop() and wakes settledPlan immediately.
      const btn = document.querySelector<HTMLElement>("#sign-in")!
      const t0 = performance.now()
      const waiting = settledPlan({ form: null, button: btn }, () => ({ form: null, button: btn }))
      expect(await deliver<boolean>({ type: "db:signin-active", on: false })).toBe(true)
      expect(await waiting).toBeNull()
      expect(performance.now() - t0).toBeLessThan(100)
      // Focus leaving (a provider popup opening) is no stop.
      window.dispatchEvent(new FocusEvent("blur"))
      await Bun.sleep(350)
      const blurred = new FocusEvent("blur")
      Object.defineProperty(blurred, "isTrusted", { value: true })
      const after = fake.sent.length
      window.dispatchEvent(blurred)
      expect(fake.sent.length).toBe(after)
    } finally {
      if (real) Object.defineProperty(window, "top", real)
      else delete (window as { top?: unknown }).top
    }
    expect(window === window.top).toBe(true)
  })

  test("unlinked verifiedHome allows opaque challenge step and external type=button Next in main", async () => {
    await settle()
    const s = fresh()
    page(
      `<main data-box="0 0 600 400">
        <div data-profile-identifier data-box="10 20 200 24">alex@acme.test</div>
        <form method="post" action="/v3/signin/challenge/pwd" data-box="0 60 400 100">
          <label for="pw">Password</label>
          <input id="pw" type="password" autocomplete="current-password" data-box="10 80 300 32">
        </form>
        <button type="button" data-box="10 200 100 32">Next</button>
      </main>`,
      "https://accounts.google.com/v3/signin/challenge/pwd?TL=opaque-token",
    )
    await status(s)
    // Without verifiedHome, strict home check rejects the opaque URL.
    const blocked = await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
    })
    expect(blocked).toEqual({ kind: "stop", reason: "unknown" })
    // With verifiedHome, the opaque step succeeds and resolves the external Next button.
    const ok = await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })
    expect(ok).toMatchObject({ kind: "form", roles: ["password"] })
    // A foreign return URL still stops even with verifiedHome.
    page(
      document.body.innerHTML,
      "https://accounts.google.com/v3/signin/challenge/pwd?redirect_uri=https%3A%2F%2Fevil.test%2Fcb",
    )
    const foreign = await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })
    expect(foreign).toEqual({ kind: "stop", reason: "unknown" })
    // A sibling submit-labelled input or stray visible field in <main> rejects the external button.
    page(
      `<main data-box="0 0 600 400">
        <div data-profile-identifier data-box="10 20 200 24">alex@acme.test</div>
        <form method="post" action="/v3/signin/challenge/pwd" data-box="0 60 400 100">
          <input id="pw" type="password" autocomplete="current-password" data-box="10 80 300 32">
        </form>
        <button type="button" data-box="10 200 100 32">Next</button>
        <input type="button" value="Continue" data-box="130 200 100 32">
      </main>`,
      "https://accounts.google.com/v3/signin/challenge/pwd?TL=opaque-token",
    )
    const ambig = await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })
    expect(ambig).toEqual({ kind: "stop", reason: "unknown" })

    page(
      `<main data-box="0 0 600 400">
        <div data-profile-identifier data-box="10 20 200 24">alex@acme.test</div>
        <form method="post" action="/v3/signin/challenge/pwd" data-box="0 60 400 100">
          <input id="pw" type="password" autocomplete="current-password" data-box="10 80 300 32">
        </form>
        <input type="text" name="extra" data-box="10 150 200 32">
        <button type="button" data-box="10 200 100 32">Next</button>
      </main>`,
      "https://accounts.google.com/v3/signin/challenge/pwd?TL=opaque-token",
    )
    const stray = await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })
    expect(stray).toEqual({ kind: "stop", reason: "unknown" })

    // Top-level IdP form with target="_top" / "_parent" or a form-less <section> with external Next passes; target="_blank" stops.
    for (const target of ["_top", "_parent"]) {
      page(
        `<main data-box="0 0 600 400">
          <div data-profile-identifier data-box="10 20 200 24">alex@acme.test</div>
          <form method="post" action="/v3/signin/challenge/pwd" target="${target}" data-box="0 60 400 160">
            <input id="pw" type="password" autocomplete="current-password" data-box="10 80 300 32">
            <button type="submit" data-box="10 140 100 32">Next</button>
          </form>
        </main>`,
        "https://accounts.google.com/v3/signin/challenge/pwd?TL=opaque-token",
      )
      expect(await deliver<ProviderReport>({
        type: "db:provider-probe",
        session: s,
        provider: "google",
        site: "example.com",
        account: "alex@acme.test",
        home: ["https://www.example.com"],
        verifiedHome: true,
      })).toMatchObject({ kind: "form", roles: ["password"] })
    }

    page(
      `<main data-box="0 0 600 400">
        <h1>Sign in</h1>
        <section data-box="0 60 400 100">
          <input id="identifierId" type="email" autocomplete="username webauthn" aria-label="Email or phone" data-box="10 80 300 32">
        </section>
        <div class="actions" data-box="0 180 400 48"><button type="button" data-box="10 188 100 32">Next</button></div>
      </main>`,
      "https://accounts.google.com/v3/signin/identifier?TL=opaque-token",
    )
    expect(await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })).toMatchObject({ kind: "form", roles: ["username"] })

    page(
      `<main data-box="0 0 600 400">
        <div data-profile-identifier data-box="10 20 200 24">alex@acme.test</div>
        <form method="post" action="/v3/signin/challenge/pwd" target="_blank" data-box="0 60 400 160">
          <input id="pw" type="password" autocomplete="current-password" data-box="10 80 300 32">
          <button type="submit" data-box="10 140 100 32">Next</button>
        </form>
      </main>`,
      "https://accounts.google.com/v3/signin/challenge/pwd?TL=opaque-token",
    )
    expect(await deliver<ProviderReport>({
      type: "db:provider-probe",
      session: s,
      provider: "google",
      site: "example.com",
      account: "alex@acme.test",
      home: ["https://www.example.com"],
      verifiedHome: true,
    })).toEqual({ kind: "stop", reason: "unknown" })
  })
})
