import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test"
import { fillable } from "../src/content/fill"
import { scanPage } from "../src/content/detect"
import { accountChip, HOLD_MS, holdNativeSubmit, noAction, noteStop, readyPlan, scriptHandled, searchLike, settledPlan, staysInFrame, submitPlan } from "../src/content/signin-submit"

// happy-dom does no hit testing: the box last measured is on top there.
const rect = Element.prototype.getBoundingClientRect
const hit = document.elementFromPoint
let measured: Element | null = null
beforeAll(() => {
  // happy-dom has no isSecureContext; the test page is https.
  Object.defineProperty(window, "isSecureContext", { value: true, configurable: true, writable: true })
  Element.prototype.getBoundingClientRect = function (this: Element) {
    if (this instanceof HTMLInputElement) measured = this
    return rect.call(this)
  }
  document.elementFromPoint = () => measured
})
afterAll(() => {
  Element.prototype.getBoundingClientRect = rect
  document.elementFromPoint = hit
})

function page(html: string, title = "Sign in") {
  history.replaceState(null, "", "/login")
  document.title = title
  document.body.innerHTML = html
}

/** What an automatic session may submit of the page as scanned now. */
function plan(first = false, account?: string) {
  const scan = scanPage()
  return submitPlan({ kind: scan.kind, fields: scan.fields, submit: scan.submit, first, account })
}

function fill(selector: string, value: string) {
  const el = document.querySelector<HTMLInputElement>(selector)!
  el.value = value
}

const NEXT = `<div jsaction="click:cOuCgd"><button type="button" id="next"><span>Next</span></button></div>`

afterEach(() => {
  document.body.innerHTML = ""
})

describe("a form's own submit", () => {
  test("a button outside the form, of no form, never submits it", () => {
    page(`<form method="post"><input id="u" autocomplete="username"><input id="p" type="password" autocomplete="current-password"></form><button id="next">Next</button>`)
    fill("#u", "alex")
    fill("#p", "secret")
    const scan = scanPage()
    expect(submitPlan({ kind: scan.kind, fields: scan.fields, submit: document.getElementById("next")!, first: false })).toBe("scope")
  })
})

describe("a form-less step (Google's)", () => {
  const email = `<main><h1>Sign in</h1>
    <input type="email" id="identifierId" name="identifier" autocomplete="username webauthn" aria-label="Email or phone">
    <button type="button">Forgot email?</button><button type="button">Create account</button>${NEXT}</main>`

  test("its sole Next submits the email step", () => {
    page(email)
    fill("#identifierId", "alex@acme.test")
    const p = plan(true)
    expect(typeof p).toBe("object")
    if (typeof p === "string") return
    expect(p.form).toBeNull()
    expect(p.button.id).toBe("next")
  })

  test("a password step beside a hidden email box submits too", () => {
    page(`<main><h1>Welcome</h1><div data-profile-identifier>alex@acme.test</div>
      <input type="email" name="identifier" hidden value="alex@acme.test">
      <input type="password" name="Passwd" autocomplete="current-password" aria-label="Enter your password">
      <button type="button">Forgot password?</button>${NEXT}</main>`)
    fill("input[name=Passwd]", "correct horse")
    expect(typeof plan()).toBe("object")
  })

  test("not with the value missing", () => {
    page(email)
    expect(plan(true)).toBe("values")
  })

  test("not when two controls read like its submit", () => {
    page(email.replace("Create account", "Continue"))
    fill("#identifierId", "alex@acme.test")
    expect(plan(true)).toBe("scope")
  })

  test("not past a CAPTCHA", () => {
    page(email.replace("</main>", `<div class="g-recaptcha"></div></main>`))
    fill("#identifierId", "alex@acme.test")
    expect(plan(true)).toBe("captcha")
  })

  test("not while an error shows, or a field is marked invalid", () => {
    page(email.replace("</main>", `<div role="alert">Couldn't find your Google Account</div></main>`))
    fill("#identifierId", "alex@acme.test")
    expect(plan(true)).toBe("error")
    page(email.replace('id="identifierId"', 'id="identifierId" aria-invalid="true"'))
    fill("#identifierId", "alex@acme.test")
    expect(plan(true)).toBe("error")
  })

  test("an empty alert region is no error", () => {
    page(email.replace("</main>", `<div role="alert" aria-live="assertive"></div></main>`))
    fill("#identifierId", "alex@acme.test")
    expect(typeof plan(true)).toBe("object")
  })

  test("a first step that asks to confirm something else isn't a sign-in", () => {
    page(email.replace("<h1>Sign in</h1>", "<h1>Delete your account</h1>"), "Delete your account")
    fill("#identifierId", "alex@acme.test")
    expect(plan(true)).toBe("first")
  })

  const code = (prompt: string) => `<main><h1>2-Step Verification</h1><div data-profile-identifier>alex@acme.test</div>
    <p>${prompt}</p><input type="tel" name="totpPin" id="totpPin" autocomplete="one-time-code" aria-label="Enter code">
    <button type="button">Try another way</button>${NEXT}</main>`

  test("an authenticator code step submits, reading past the session's own account chip", () => {
    page(code("Get a verification code from the Google Authenticator app"))
    fill("#totpPin", "492039")
    expect(typeof plan(false, "alex@acme.test")).toBe("object")
    // Without the account, the chip's address reads as where a code went.
    expect(plan(false)).toBe("delivered")
  })

  test("a code step that confirms something else only fills", () => {
    page(`<main><h1>Confirm transfer</h1><p>Send $4,000 to account ending 0042.</p>
      <p>Enter the code from your authenticator app</p><input type="tel" name="totpPin" id="totpPin" autocomplete="one-time-code" aria-label="Enter code">
      <button type="button" id="next">Confirm</button></main>`, "Bank")
    fill("#totpPin", "492039")
    const el = document.querySelector<HTMLInputElement>("#totpPin")!
    const scan = scanPage()
    const fields = [{ el, role: "otp" as const, owner: { form: null, parent: el.parentElement } }] as unknown as typeof scan.fields
    expect(submitPlan({ kind: "mfa", fields, submit: document.querySelector("#next")!, first: false })).toBe("purpose")
  })

  test("a button that shows something other than its aria-label refuses", () => {
    page(email.replace(NEXT, `<button type="button" id="next" aria-label="Continue">Delete account</button>`))
    fill("#identifierId", "alex@acme.test")
    const el = document.querySelector<HTMLInputElement>("#identifierId")!
    const fields = [{ el, role: "email" as const, owner: { form: null, parent: el.parentElement } }] as unknown as ReturnType<typeof scanPage>["fields"]
    expect(submitPlan({ kind: "login", fields, submit: document.querySelector("#next")!, first: true })).toBe("button")
    // One that agrees passes.
    page(email.replace(NEXT, `<button type="button" id="next" aria-label="next">Next</button>`))
    fill("#identifierId", "alex@acme.test")
    expect(typeof plan(true)).toBe("object")
  })

  test("a Next inside a link refuses", () => {
    page(email.replace(NEXT, `<a href="/elsewhere"><button type="button" id="next">Next</button></a>`))
    fill("#identifierId", "alex@acme.test")
    const el = document.querySelector<HTMLInputElement>("#identifierId")!
    const fields = [{ el, role: "email" as const, owner: { form: null, parent: el.parentElement } }] as unknown as ReturnType<typeof scanPage>["fields"]
    expect(submitPlan({ kind: "login", fields, submit: document.querySelector("#next")!, first: true })).toBe("button")
  })

  test("not on a page that isn't a secure context", () => {
    page(email)
    fill("#identifierId", "alex@acme.test")
    Object.defineProperty(window, "isSecureContext", { value: false, configurable: true, writable: true })
    try {
      expect(plan(true)).toBe("insecure")
    } finally {
      Object.defineProperty(window, "isSecureContext", { value: true, configurable: true, writable: true })
    }
  })

  test("a code sent by text is the person's to bring", () => {
    page(code("A text message with a 6-digit verification code was just sent to •••• 0123"))
    fill("#totpPin", "492039")
    // The scan already offers no code box there; were one found, the submit still refuses.
    const scan = scanPage()
    const el = document.querySelector<HTMLInputElement>("#totpPin")!
    const fields = [{ el, role: "otp" as const, owner: { form: null, parent: el.parentElement } }] as unknown as typeof scan.fields
    expect(submitPlan({ kind: "mfa", fields, submit: document.querySelector("#next")!, first: false, account: "alex@acme.test" })).toBe("delivered")
  })
})

describe("a form", () => {
  const form = (attrs: string) => `<form ${attrs}><h1>Sign in</h1>
    <input name="username" autocomplete="username"><input type="password" name="password" autocomplete="current-password">
    <button type="submit">Sign in</button></form>`

  test("a POST to this origin submits", () => {
    page(form(`method="post" action="/session"`))
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const p = plan(true)
    expect(typeof p === "object" && p.form).toBeInstanceOf(HTMLFormElement)
  })

  test("a GET, another origin or another tab doesn't", () => {
    for (const attrs of [`action="/session"`, `method="post" action="https://evil.test/session"`, `method="post" target="_blank"`]) {
      page(form(attrs))
      fill("input[name=username]", "alex")
      fill("input[name=password]", "correct horse")
      expect(plan(true)).toBe("destination")
    }
  })

  test("a React <form onSubmit>, with no method and no action, advances: its script handles the submit", () => {
    for (const attrs of [`novalidate`, `action=""`, `action="#"`, `action="javascript:throw new Error('React form unexpectedly submitted.')"`]) {
      page(form(attrs))
      fill("input[name=username]", "alex")
      fill("input[name=password]", "correct horse")
      const p = plan(true)
      expect(typeof p).toBe("object")
      if (typeof p === "string") return
      expect(p.form).toBeInstanceOf(HTMLFormElement)
      expect(p.scripted).toBe(true)
    }
  })

  test("an explicit GET, a GET to a route, a search form or another tab stays blocked", () => {
    for (const html of [
      form(`method="get"`),
      form(`method="GET" action="/session"`),
      form(`action="/search"`),
      form(`role="search"`),
      form(`novalidate`).replace("</form>", `<input type="search" name="q"></form>`),
      form(`target="_blank"`),
      form(`novalidate`).replace(`<button type="submit">`, `<button type="submit" formmethod="get">`),
      form(`novalidate`).replace(`<button type="submit">`, `<button type="submit" formaction="/search">`),
    ]) {
      page(html)
      fill("input[name=username]", "alex")
      fill("input[name=password]", "correct horse")
      expect(plan(true)).toBe("destination")
    }
  })

  test("a POST plan isn't held as a script's", () => {
    page(form(`method="post" action="/session"`))
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const p = plan(true)
    expect(typeof p === "object" && p.scripted).toBeFalsy()
  })

  test("scriptHandled and searchLike read only the form's own attributes", () => {
    page(`<form id="a"></form><form id="b" method="get"></form><form id="c" action="/x"></form><search><form id="d"></form></search>`)
    const f = (id: string) => document.getElementById(id) as HTMLFormElement
    expect([scriptHandled(f("a"), null), scriptHandled(f("b"), null), scriptHandled(f("c"), null)]).toEqual([true, false, false])
    expect([searchLike(f("a")), searchLike(f("d"))]).toEqual([false, true])
  })

  const submit = (el: HTMLFormElement, submitter?: HTMLElement) => {
    const event = new Event("submit", { bubbles: true, cancelable: true })
    if (submitter) Object.defineProperty(event, "submitter", { value: submitter })
    el.dispatchEvent(event)
    return event.defaultPrevented
  }

  test("held, every submit of a script-handled form the page didn't take goes nowhere: a decoy doesn't spend the hold", () => {
    page(form(`novalidate`))
    const el = document.querySelector("form")!
    holdNativeSubmit(el)
    // A page's own synthetic submit first, then the real one: both held.
    expect(submit(el)).toBe(true)
    expect(submit(el, el.querySelector("button")!)).toBe(true)
    // One the page's script took (preventDefault before ours) is its own.
    el.addEventListener("submit", (e) => e.preventDefault(), { once: true })
    const taken = new Event("submit", { bubbles: true, cancelable: true })
    el.dispatchEvent(taken)
    expect(taken.defaultPrevented).toBe(true)
  })

  test("a form its script turned into a POST for its next step goes, while held", () => {
    page(form(`novalidate`))
    const el = document.querySelector("form")!
    holdNativeSubmit(el)
    el.setAttribute("method", "post")
    el.setAttribute("action", "/login")
    expect(submit(el)).toBe(false)
    // So does one whose submitter names a route of its own.
    page(form(`novalidate`).replace(`<button type="submit">`, `<button type="submit" formaction="/session" formmethod="post">`))
    const other = document.querySelector("form")!
    holdNativeSubmit(other)
    expect(submit(other, other.querySelector("button")!)).toBe(false)
  })

  test("held again, one listener and one timer: it lets go once its time is up", async () => {
    page(form(`novalidate`))
    const el = document.querySelector("form")!
    const added: unknown[] = []
    const removed: unknown[] = []
    const add = window.addEventListener
    const remove = window.removeEventListener
    window.addEventListener = ((type: string, l: unknown, o?: unknown) => (type === "submit" && added.push(l), add.call(window, type, l as EventListener, o as AddEventListenerOptions))) as typeof window.addEventListener
    window.removeEventListener = ((type: string, l: unknown, o?: unknown) => (type === "submit" && removed.push(l), remove.call(window, type, l as EventListener, o as EventListenerOptions))) as typeof window.removeEventListener
    try {
      holdNativeSubmit(el)
      holdNativeSubmit(el)
      holdNativeSubmit(el)
      expect(added).toHaveLength(1)
      await Bun.sleep(HOLD_MS + 120)
      // (Earlier tests' holds run out meanwhile too: this one's listener is among those let go.)
      expect(removed).toContain(added[0])
      // Let go: a submit now is the browser's.
      expect(submit(el)).toBe(false)
    } finally {
      Object.assign(window, { addEventListener: add, removeEventListener: remove })
    }
  })

  test("a formaction of # on a form that names a route isn't the page script's", () => {
    page(`<form action="/route"><button formaction="#">Go</button></form>`)
    const el = document.querySelector("form")!
    expect(scriptHandled(el, el.querySelector("button"))).toBe(false)
    page(`<form action="#"><button formaction="/route">Go</button></form>`)
    expect(scriptHandled(document.querySelector("form")!, document.querySelector("button"))).toBe(false)
    page(`<form action="#"><button formaction="javascript:void 0">Go</button></form>`)
    expect(scriptHandled(document.querySelector("form")!, document.querySelector("button"))).toBe(true)
  })

  test("Esc while a submit waits out its settle stops it; without one, the same plan goes", async () => {
    page(form(`method="post" action="/session"`))
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const make = () => {
      const p = plan(true)
      return typeof p === "string" ? null : p
    }
    const before = make()!
    expect(await settledPlan(before, make)).toMatchObject({ button: before.button })
    const waiting = settledPlan(before, make)
    noteStop()
    expect(await waiting).toBeNull()
  })

  test("a button naming a form that isn't there refuses", () => {
    page(form(`method="post" action="/session"`).replace(`<button type="submit">`, `<button type="submit" form="missing">`))
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const scan = scanPage()
    expect(submitPlan({ kind: "login", fields: scan.fields, submit: document.querySelector("button")!, first: true })).toBe("scope")
  })

  test("a sign-up form isn't a sign-in step", () => {
    page(`<form method="post"><h1>Create your account</h1><input name="email" autocomplete="email">
      <input type="password" name="new" autocomplete="new-password"><input type="password" name="confirm" autocomplete="new-password">
      <button type="submit">Next</button></form>`, "Create your account")
    fill("input[name=email]", "alex@acme.test")
    fill("input[name=new]", "x")
    fill("input[name=confirm]", "x")
    expect(plan()).toBe("kind")
  })

  test("credential-method submit labels (Continue with Email, Sign In With Email) submit, while OAuth/SSO labels refuse", () => {
    for (const label of ["Continue with Email", "Sign In With Email", "Log in with email", "Continue with password", "Sign in with username"]) {
      page(`<form method="post" action="/session"><input name="email" autocomplete="username"><button type="submit">${label}</button></form>`)
      fill("input[name=email]", "alex@acme.test")
      expect(typeof plan(true)).toBe("object")
    }
    for (const label of ["Continue with Google", "Continue with Apple", "Continue with GitHub", "Sign in with SSO", "Sign in with passkey"]) {
      page(`<form method="post" action="/session"><input name="email" autocomplete="username"><button type="submit">${label}</button></form>`)
      fill("input[name=email]", "alex@acme.test")
      expect(plan(true)).toBe("button")
    }
  })

  test("a <form method=dialog> with no action submits without holding native close, while action or formmethod='' refuses", () => {
    page(`<form method="dialog"><input name="email" autocomplete="username"><input type="password" name="password" autocomplete="current-password"><button type="submit">Sign in</button></form>`)
    fill("input[name=email]", "alex@acme.test")
    fill("input[name=password]", "correct horse")
    const p = plan(true)
    expect(typeof p).toBe("object")
    if (typeof p === "object") expect(p.scripted).toBeUndefined()

    page(`<form method="dialog" action="/somewhere"><input name="email" autocomplete="username"><input type="password" name="password" autocomplete="current-password"><button type="submit">Sign in</button></form>`)
    fill("input[name=email]", "alex@acme.test")
    fill("input[name=password]", "correct horse")
    expect(plan(true)).toBe("destination")

    page(`<form method="dialog"><input name="email" autocomplete="username"><input type="password" name="password" autocomplete="current-password"><button type="submit" formmethod="">Sign in</button></form>`)
    fill("input[name=email]", "alex@acme.test")
    fill("input[name=password]", "correct horse")
    expect(plan(true)).toBe("destination")
  })

  test("Deadbolt's own pill over a narrow field doesn't block submit, while another overlay still does", () => {
    page(form(`method="post" action="/session"`))
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const pill = document.createElement("div")
    const other = document.createElement("div")
    const prevPoint = document.elementFromPoint
    const prevPoints = document.elementsFromPoint
    document.elementFromPoint = () => pill
    document.elementsFromPoint = () => (measured ? [pill, measured] : [pill])
    try {
      const scan = scanPage()
      expect(submitPlan({ kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true })).toBe("values")
      expect(submitPlan({ kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true, ours: other })).toBe("values")
      expect(typeof submitPlan({ kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true, ours: pill })).toBe("object")
    } finally {
      document.elementFromPoint = prevPoint
      document.elementsFromPoint = prevPoints
    }
  })

  test("accepts a sole external type=button Next in the same main/dialog region when the form has no submit button", () => {
    page(`<main>
      <form method="post" action="/v3/signin/challenge/pwd">
        <input type="password" name="Passwd" autocomplete="current-password">
      </form>
      <button type="button">Next</button>
    </main>`)
    fill("input[name=Passwd]", "correct horse")
    const scan = scanPage()
    expect(scan.submit?.textContent?.trim()).toBe("Next")
    expect(typeof submitPlan({ kind: scan.kind, fields: scan.fields, submit: scan.submit, first: false })).toBe("object")

    // Rejected when a second submit-labelled button sits in the same region.
    page(`<main>
      <form method="post" action="/v3/signin/challenge/pwd">
        <input type="password" name="Passwd" autocomplete="current-password">
      </form>
      <button type="button">Next</button>
      <button type="button">Continue</button>
    </main>`)
    fill("input[name=Passwd]", "correct horse")
    const two = scanPage()
    expect(submitPlan({ kind: two.kind, fields: two.fields, submit: document.querySelector("button")!, first: false })).toBe("scope")

    // Rejected when a sibling form with visible inputs shares the region.
    page(`<main>
      <form method="post" action="/v3/signin/challenge/pwd">
        <input type="password" name="Passwd" autocomplete="current-password">
      </form>
      <form method="post" action="/other"><input type="text" name="q"></form>
      <button type="button">Next</button>
    </main>`)
    fill("input[name=Passwd]", "correct horse")
    const sib = scanPage()
    expect(submitPlan({ kind: sib.kind, fields: sib.fields, submit: document.querySelector("button")!, first: false })).toBe("scope")
  })
})

describe("accountChip", () => {
  test("only when every visible chip is exactly the account", () => {
    page(`<div data-profile-identifier>Alex@Acme.test</div>`)
    expect(accountChip("alex@acme.test")).toBe("alex@acme.test")
    expect(accountChip("taylor@acme.test")).toBeUndefined()
    page(`<div data-profile-identifier>alex@acme.test</div><div data-profile-identifier>taylor@acme.test</div>`)
    expect(accountChip("alex@acme.test")).toBeUndefined()
    page(`<p>alex@acme.test</p>`)
    expect(accountChip("alex@acme.test")).toBeUndefined()
  })
})

describe("fillable passive scroll guard", () => {
  test("scroll=false checks readiness without invoking scrollIntoView", () => {
    page(`<input id="pw" type="password">`)
    const el = document.getElementById("pw") as HTMLInputElement
    let scrolls = 0
    el.scrollIntoView = () => { scrolls++ }
    expect(fillable(el, null, false, false, false)).toBe(true)
    expect(scrolls).toBe(0)
    expect(fillable(el, null, false, false, true)).toBe(true)
    expect(scrolls).toBe(1)
  })
})

describe("readyPlan async disabled submit button wait", () => {
  test("waits briefly when a matching submit button starts disabled and enables asynchronously", async () => {
    page(`<div class="signin"><input id="account" type="email" autocomplete="username"><button type="submit" id="sign-in" disabled>Continue</button></div>`)
    fill("#account", "alex@acme.test")
    const btn = document.getElementById("sign-in") as HTMLButtonElement
    setTimeout(() => { btn.disabled = false }, 55)
    const p = await readyPlan(() => {
      const scan = scanPage()
      return { kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true }
    }, 300)
    expect(typeof p === "object" && p !== null && p.button === btn).toBe(true)
  })

  test("aborts immediately on Esc (noteStop) while waiting for a disabled button", async () => {
    page(`<div class="signin"><input id="account" type="email" autocomplete="username"><button type="submit" id="sign-in" disabled>Continue</button></div>`)
    fill("#account", "alex@acme.test")
    const start = performance.now()
    const waiting = readyPlan(() => {
      const scan = scanPage()
      return { kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true }
    }, 400)
    setTimeout(() => noteStop(), 20)
    expect(await waiting).toBeNull()
    expect(performance.now() - start).toBeLessThan(250)
  })

  test("refuses as button if a disabled button stays disabled past waitMs, or immediately for non-submit labels", async () => {
    page(`<div class="signin"><input id="account" type="email" autocomplete="username"><button type="submit" id="sign-in" disabled>Continue</button></div>`)
    fill("#account", "alex@acme.test")
    expect(await readyPlan(() => {
      const scan = scanPage()
      return { kind: scan.kind, fields: scan.fields, submit: scan.submit, first: true }
    }, 60)).toBe("button")

    page(`<div class="signin"><input id="account" type="email" autocomplete="username"><button type="button" id="cancel" disabled>Cancel</button></div>`)
    fill("#account", "alex@acme.test")
    const t0 = performance.now()
expect(await readyPlan(() => {
      const scan = scanPage()
      return { kind: scan.kind, fields: scan.fields, submit: document.getElementById("cancel")!, first: true }
    }, 400)).toBe("button")
    expect(performance.now() - t0).toBeLessThan(100)

    // On a first step, a disabled "Verify" button (valid for SUBMIT_LABEL, not FIRST_LABEL) refuses immediately.
    page(`<div class="signin"><input id="account" type="email" autocomplete="username"><button type="submit" id="verify" disabled>Verify</button></div>`)
    fill("#account", "alex@acme.test")
    const t1 = performance.now()
    expect(await readyPlan(() => {
      const scan = scanPage()
      return { kind: scan.kind, fields: scan.fields, submit: document.getElementById("verify")!, first: true }
    }, 400)).toBe("button")
    expect(performance.now() - t1).toBeLessThan(100)
  })
})

describe("form-less <section> external Next/Submit button resolution", () => {
  test("resolves a sole external Next button in <main>, <dialog>, or an enclosing card when <section> has no <form>", () => {
    page(`<main>
      <h1>Sign in</h1>
      <section>
        <input type="email" id="identifierId" name="identifier" autocomplete="username webauthn" aria-label="Email or phone">
        <button type="button">Forgot email?</button>
      </section>
      <div class="actions">
        <button type="button">Create account</button>
        <button type="button" id="next">Next</button>
      </div>
    </main>`)
    fill("#identifierId", "alex@acme.test")
    const scan = scanPage()
    expect(scan.kind).toBe("login")
    expect(scan.submit?.id).toBe("next")
    const p = plan(true)
    expect(typeof p).toBe("object")
    if (typeof p !== "string") {
      expect(p.form).toBeNull()
      expect(p.button.id).toBe("next")
    }

    // Also resolves inside an enclosing card wrapper when no <main>/<dialog> landmark is used.
    page(`<div class="auth-card">
      <h1>Sign in</h1>
      <section><input type="email" id="identifierId" autocomplete="username" aria-label="Email"></section>
      <div class="actions"><button type="button" id="card-next">Next</button></div>
    </div>`)
    fill("#identifierId", "alex@acme.test")
    expect(scanPage().submit?.id).toBe("card-next")
    expect(typeof plan(true)).toBe("object")
  })

  test("refuses external buttons when ambiguous, sharing the region with other controls/forms, or inside aside/footer", () => {
    // Ambiguous: two submit-labelled buttons in <main>.
    page(`<main>
      <h1>Sign in</h1>
      <section><input type="email" id="identifierId" autocomplete="username"></section>
      <button type="button">Next</button>
      <button type="button">Continue</button>
    </main>`)
    fill("#identifierId", "alex@acme.test")
    expect(scanPage().submit).toBeUndefined()

    // Another visible input in a sibling section shares <main>.
    page(`<main>
      <h1>Sign in</h1>
      <section><input type="email" id="identifierId" autocomplete="username"></section>
      <section><input type="text" id="other" placeholder="Search"></section>
      <button type="button">Next</button>
    </main>`)
    fill("#identifierId", "alex@acme.test")
    expect(scanPage().submit).toBeUndefined()

    // Sidebar/footer clusters never claim <main>'s external button.
    page(`<main>
      <aside><section><input type="email" id="identifierId" autocomplete="username"></section></aside>
      <button type="button">Next</button>
    </main>`)
    fill("#identifierId", "alex@acme.test")
    expect(scanPage().submit).toBeUndefined()
  })
})

describe("target=_top / _parent in top-level vs iframe contexts", () => {
  const owner = (() => {
    for (let o: object | null = window; o; o = Object.getPrototypeOf(o)) if (Object.getOwnPropertyDescriptor(o, "top")) return o
    return window
  })()
  const topDescriptor = Object.getOwnPropertyDescriptor(owner, "top")

  afterEach(() => {
    delete (window as { top?: unknown }).top
    if (owner === window && topDescriptor) Object.defineProperty(window, "top", topDescriptor)
    document.head.querySelectorAll("base").forEach((b) => b.remove())
  })

  test("allows _top and _parent in the top-level window, and rejects them inside an iframe or with whitespace/named targets", () => {
    expect(window === window.top).toBe(true)
    for (const t of ["", "_self", "_SELF", "_top", "_TOP", "_parent", "_PARENT"]) expect(staysInFrame(t)).toBe(true)
    for (const t of ["_blank", " _top", "_top ", "popup"]) expect(staysInFrame(t)).toBe(false)

    for (const attrs of [`method="post" action="/common/login" target="_top"`, `method="post" action="/common/login" target="_parent"`]) {
      page(`<form ${attrs}><h1>Sign in</h1><input id="u" autocomplete="username"><input type="submit" id="next" value="Next"></form>`)
      fill("#u", "alex@acme.test")
      expect(typeof plan(true)).toBe("object")
    }

    // Inside an iframe (window !== window.top), _top and _parent are rejected as "destination", while _self passes.
    Object.defineProperty(window, "top", { configurable: true, get: () => ({}) })
    expect(window === window.top).toBe(false)
    expect(staysInFrame("_self")).toBe(true)
    expect(staysInFrame("_top")).toBe(false)
    expect(staysInFrame("_parent")).toBe(false)

    for (const target of ["_top", "_parent"]) {
      page(`<form method="post" action="/common/login" target="${target}"><h1>Sign in</h1><input id="u" autocomplete="username"><input type="submit" value="Next"></form>`)
      fill("#u", "alex@acme.test")
      expect(plan(true)).toBe("destination")
    }
    page(`<form method="post" action="/common/login" target="_self"><h1>Sign in</h1><input id="u" autocomplete="username"><input type="submit" value="Next"></form>`)
    fill("#u", "alex@acme.test")
    expect(typeof plan(true)).toBe("object")
  })
})

describe("quoted javascript: no-op form actions", () => {
  test("treats single- and double-quoted javascript: actions as script-handled and holds native submit, without weakening route/origin checks", () => {
    for (const raw of ["'javascript:void(0);'", '"javascript:void(0);"', "  'javascript:void 0'  ", ' " javascript:; " ']) {
      expect(noAction(raw)).toBe(true)
    }
    for (const bad of ["'javascript:void(0)\"", "'javascript:void(0)", "''", '""', "'#'", "'/login'", "'https://evil.test/login'"]) {
      expect(noAction(bad)).toBe(false)
    }

    page(`<form action="'javascript:void(0);'"><h1>Sign in</h1>
      <input name="username" autocomplete="username"><input type="password" name="password" autocomplete="current-password">
      <button type="submit">Sign in</button></form>`)
    fill("input[name=username]", "alex")
    fill("input[name=password]", "correct horse")
    const formEl = document.querySelector("form")!
    expect(scriptHandled(formEl, formEl.querySelector("button"))).toBe(true)
    const p = plan(true)
    expect(typeof p).toBe("object")
    if (typeof p !== "string") expect(p.scripted).toBe(true)
    // Native submit without preventDefault from page JS is still held so browser never GETs /'javascript:void(0);'.
    const ev = new Event("submit", { bubbles: true, cancelable: true })
    formEl.dispatchEvent(ev)
    expect(ev.defaultPrevented).toBe(true)

    // Cross-origin POST actions and quoted path GET actions stay rejected.
    for (const attrs of [`action="'/session'"`, `method="post" action="https://evil.test/session"`]) {
      page(`<form ${attrs}><h1>Sign in</h1><input name="username" autocomplete="username"><input type="password" name="password" autocomplete="current-password"><button type="submit">Sign in</button></form>`)
      fill("input[name=username]", "alex")
      fill("input[name=password]", "correct horse")
      expect(plan(true)).toBe("destination")
    }
  })
})
