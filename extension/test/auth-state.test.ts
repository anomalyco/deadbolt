import { describe, expect, test } from "bun:test"
import { authState, exactSignInOrigin, signInOn, type AuthSignals } from "../src/auth-state"
import { authReport, signInSignal, takeSignInAction } from "../src/content/auth-state"
import type { PageState } from "../src/content/inline"

const blank: AuthSignals = { loginForm: false, loginRoute: false, entry: false, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false }
const state: PageState = { targets: () => [], form: () => 1, kind: () => null, rescan: () => {}, formFields: () => [], formsForm: () => 0 }

test("\"Offer to sign in\" is on unless the person turned it off", () => {
  // Never set (a new install, or one that never touched the toggle) is the default, on.
  expect(signInOn(undefined)).toBe(true)
  expect(signInOn(true)).toBe(true)
  expect(signInOn(false)).toBe(false)
})

describe("auth state (suppression, not an authentication oracle)", () => {
  test("a login route alone and an empty app shell stay quiet", () => {
    expect(authState(blank)).toBe("unknown")
    expect(authState({ ...blank, loginRoute: true })).toBe("unknown")
    expect(authState({ ...blank, entry: true, appShell: true })).toBe("unknown")
  })
  test("a visible login form or explicit entry is actionable", () => {
    expect(authState({ ...blank, loginForm: true })).toBe("signed-out")
    expect(authState({ ...blank, entry: true })).toBe("signed-out")
  })
  test("signed-in evidence always beats even a visible login form", () => {
    expect(authState({ ...blank, loginForm: true, entry: true, signOut: true })).toBe("signed-in")
    expect(authState({ ...blank, loginForm: true }, true)).toBe("signed-in")
  })
  test("uncertainty, challenges and account controls veto offers", () => {
    for (const signal of ["uncertain", "challenge", "accountMenu"] as const)
      expect(authState({ ...blank, entry: true, [signal]: true })).toBe("unknown")
  })
  test("only exact origins, not siblings, lookalikes, schemes or ports", () => {
    expect(exactSignInOrigin("https://example.com/login", "https://example.com")).toBe(true)
    for (const origin of ["https://accounts.example.com", "http://example.com", "https://example.com:444", "https://examp1e.com", "https://example.com.evil"])
      expect(exactSignInOrigin("https://example.com/login", origin)).toBe(false)
  })
  test("a login page's own form outweighs a My Account menu in its navigation, and nothing else does", () => {
    // A bank's signed-out login page: its header's "My Account" menu beside the form.
    const before = location.href
    history.replaceState(null, "", "/account/login")
    const page = (menu: string, username = '<input id="u" autocomplete="username">', extra = "") =>
      (document.body.innerHTML = `<nav>${menu}<a href="/login">Log In</a></nav><form>${username}<input id="p" type="password"><button>Log In</button></form>${extra}`)
    const field = (id: string, role: "username" | "password") => {
      const el = document.getElementById(id) as HTMLInputElement
      return { el, role, owner: { form: el.form, parent: el.parentNode } }
    }
    const login = (...roles: Array<"username" | "password">): PageState => ({ ...state, kind: () => "login", targets: () => roles.map((r) => field(r === "username" ? "u" : "p", r)) })
    page("<button>My Account</button>", undefined, "<button>Continue with Google</button>")
    const facts = authReport(login("username", "password"), true)
    expect(facts.accountMenu).toBe(false)
    expect(authState(facts)).toBe("signed-out")
    // Provider buttons beside an account menu stay unheard.
    expect(facts.providers).toBeUndefined()
    // A signed-in "confirm your password": a password box alone, or the account's username locked or filled in.
    expect(authState(authReport(login("password"), true))).toBe("unknown")
    for (const locked of ['<input id="u" autocomplete="username" readonly>', '<input id="u" autocomplete="username" disabled>', '<input id="u" autocomplete="username" value="alex@acme.test">']) {
      page("<button>My Account</button>", locked)
      expect(authState(authReport(login("username", "password"), true))).toBe("unknown")
    }
    // A signed-in app shell's own menu.
    for (const shell of ['<button>Profile menu</button>', '<button aria-label="User menu"></button>', '<a href="/me" aria-label="Avatar"></a>']) {
      page(shell)
      expect(authState(authReport(login("username", "password"), true))).toBe("unknown")
    }
    // A page whose only sign-in is a link beside the menu.
    document.body.innerHTML = '<nav><button>My Account</button><a href="/login">Log In</a></nav>'
    expect(authState(authReport(state, true))).toBe("unknown")
    // Nor the same form off a login route.
    history.replaceState(null, "", "/home")
    page("<button>My Account</button>")
    expect(authState(authReport(login("username", "password"), true))).toBe("unknown")
    history.replaceState(null, "", before)
  })
  test("a dashboard's stray provider button is not a sign-in entry", () => {
    document.body.innerHTML = '<h1>Dashboard</h1><button>Sign in with Google</button><button>Sign out</button>'
    const facts = authReport(state, true)
    expect(facts.entry).toBe(false)
    expect(authState(facts)).toBe("signed-in")
  })
  test("names the known providers whose buttons show, not on a signed-in page", () => {
    document.body.innerHTML = '<h1>Welcome</h1><button>Continue with Google</button><button>Sign in with GitHub</button><button>Continue with Okta</button>'
    const facts = authReport(state, true)
    expect(facts.providers).toEqual(["github", "google"])
    expect(authState(facts)).toBe("signed-out")
    document.body.innerHTML = '<button>Continue with Google</button><button>Sign out</button>'
    expect(authReport(state, true).providers).toBeUndefined()
  })
  test("vault usernames shown on the page are not consulted", () => {
    document.body.innerHTML = '<p>alex@example.com</p><img alt="alex@example.com" title="alex@example.com"><button>Sign in</button>'
    expect(authState(authReport(state, true))).toBe("signed-out")
  })
  test("a modal launcher can be an entry, but a cross-origin link cannot", () => {
    document.body.innerHTML = '<button>Sign in</button>'
    expect(authReport(state, true).entry).toBe(true)
    document.body.innerHTML = '<a href="https://evil.test/login">Sign in</a>'
    expect(authReport(state, true).entry).toBe(false)
  })
  test("a scan does not replace the picked probe's one-shot action", () => {
    document.body.innerHTML = '<button>Sign in</button>'
    const first = authReport(state, true)
    authReport(state, true)
    expect(takeSignInAction(first.action!, state)).not.toBeNull()
    expect(takeSignInAction(first.action!, state)).toBeNull()
  })
  test("repeat checks reuse the scan until the page, form or entry changes, each with its own action", () => {
    document.body.innerHTML = '<button>Sign in</button>'
    const first = authReport(state, true)
    document.body.insertAdjacentHTML("beforeend", "<button>Sign out</button>")
    const again = authReport(state)
    expect(again.signOut).toBe(false)
    expect(again.action).not.toBe(first.action)
    expect(takeSignInAction(again.action!, state)).not.toBeNull()
    expect(authReport({ ...state, form: () => 2 }).signOut).toBe(true)
    expect(authReport(state, true).signOut).toBe(true)
    document.body.innerHTML = '<button>Sign in</button>'
    authReport(state, true)
    document.body.innerHTML = '<button>Sign out</button>'
    expect(authReport(state).signOut).toBe(true)
  })

  test("action-chooser email entries are clickable while sign-up, newsletter and provider-only pages never mint dead go actions", () => {
    const before = location.href
    try {
      history.replaceState(null, "", "/login")
      document.body.innerHTML = `
        <main>
          <h1>Log in to Acme</h1>
          <button type="button">Continue with Google</button>
          <button type="button" id="email-entry">Continue with email</button>
          <button type="button">Continue with SAML SSO</button>
          <button type="button">Log in with passkey</button>
          <p>No account? <a href="/signup">Sign up</a></p>
        </main>
      `
      const chooserFacts = authReport(state, true)
      expect(chooserFacts.entry).toBe(true)
      expect(chooserFacts.providerOnly).toBeUndefined()
      expect(chooserFacts.providers).toEqual(["google"])
      expect(authState(chooserFacts)).toBe("signed-out")
      expect(takeSignInAction(chooserFacts.action!, state)).toEqual({
        kind: "entry",
        element: document.getElementById("email-entry")!,
      })

      for (const label of [
        "Sign in with email",
        "Log in with email",
        "Continue with work email",
        "Sign in with a password instead",
      ]) {
        document.body.innerHTML = `<main><button type="button" id="btn">${label}</button></main>`
        const facts = authReport(state, true)
        expect(facts.entry).toBe(true)
        expect(facts.providerOnly).toBeUndefined()
        expect(takeSignInAction(facts.action!, state)).toEqual({ kind: "entry", element: document.getElementById("btn")! })
      }

      // Unified "Log in or sign up" modal chooser accepts "Continue with email".
      history.replaceState(null, "", "/")
      document.body.innerHTML = '<div role="dialog"><h2>Log in or sign up</h2><button type="button" id="u">Continue with email</button></div>'
      expect(takeSignInAction(authReport(state, true).action!, state)).toEqual({ kind: "entry", element: document.getElementById("u")! })

      // Provider-only page marks providerOnly and never stores a dead takeSignInAction target.
      history.replaceState(null, "", "/login")
      document.body.innerHTML = "<main><button type='button'>Continue with Google</button><button type='button'>Log in with passkey</button></main>"
      const ssoOnly = authReport(state, true)
      expect(ssoOnly.entry).toBe(true)
      expect(ssoOnly.providerOnly).toBe(true)
      expect(takeSignInAction(ssoOnly.action!, state)).toBeNull()

      // Non-email chooser buttons alone mint no action at all.
      for (const nonEntry of [
        "<button type='button'>Sign up with email</button>",
        "<button type='button'>Continue with login code</button>",
        "<button type='button'>Continue with SAML SSO</button>",
        "<button type='button'>Log in with passkey</button>",
        "<button type='button'>Continue</button>",
        "<a href='/signup'>Continue with email</a>",
      ]) {
        document.body.innerHTML = `<main>${nonEntry}</main>`
        const facts = authReport(state, true)
        expect(facts.entry).toBe(false)
        expect(facts.action).toBeUndefined()
      }

      // Sign-up routes, sign-up chooser headings, newsletter sections, and non-login forms with visible inputs reject "Continue with email".
      history.replaceState(null, "", "/signup")
      document.body.innerHTML = "<main><button type='button'>Continue with email</button></main>"
      expect(authReport(state, true).entry).toBe(false)

      history.replaceState(null, "", "/auth")
      document.body.innerHTML = "<main><h1>Create your account</h1><button type='button'>Continue with email</button></main>"
      expect(authReport(state, true).entry).toBe(false)

      history.replaceState(null, "", "/")
      document.body.innerHTML = "<section class='newsletter-card'><h2>Subscribe to our newsletter</h2><button type='button'>Continue with email</button></section>"
      expect(authReport(state, true).entry).toBe(false)

      document.body.innerHTML = "<form><input type='email' placeholder='Enter your email to subscribe'><button type='submit'>Continue with email</button></form>"
      expect(authReport(state, true).entry).toBe(false)
    } finally {
      document.body.innerHTML = ""
      history.replaceState(null, "", before)
    }
  })

  test("self-linking <a href> entry links on 403/error pages are rejected while modal #login, query links and <button> triggers work", () => {
    const before = location.href
    try {
      history.replaceState(null, "", "/signin")
      for (const href of [
        location.href,
        "/signin",
        "/signin/",
        "/signin#",
        "#",
        "",
      ]) {
        document.body.innerHTML = `<header><a class="btn_sticky" href="${href}">Sign in</a></header><main><h1>403 Forbidden</h1></main>`
        const facts = authReport(state, true)
        expect(facts.entry).toBe(false)
        expect(facts.action).toBeUndefined()
        expect(authState(facts)).toBe("unknown")
      }

      // Off a login route, a self-linking navbar "Sign in" emits an empty signInSignal too.
      history.replaceState(null, "", "/unsupported-browser")
      document.body.innerHTML = '<header><a href="/unsupported-browser">Sign in</a></header>'
      expect(signInSignal(state, false, [document])).toBe("")

      // On /signin, a dead self-linking navbar link is skipped in favor of a real chooser button below it.
      history.replaceState(null, "", "/signin")
      document.body.innerHTML = '<nav><a href="/signin">Sign in</a></nav><main><button type="button" id="real-email">Continue with email</button></main>'
      const skipped = authReport(state, true)
      expect(takeSignInAction(skipped.action!, state)).toEqual({ kind: "entry", element: document.getElementById("real-email")! })

      // Real modal hash links, query-advancing links, cross-path links, and SPA buttons still work.
      for (const html of [
        '<a id="go" href="#login">Sign in</a>',
        '<a id="go" href="/signin#login">Sign in</a>',
        '<a id="go" href="/signin?mode=email">Continue with email</a>',
        '<button id="go" type="button">Sign in</button>',
        '<div id="go" role="button">Continue with email</div>',
      ]) {
        document.body.innerHTML = html
        const facts = authReport(state, true)
        expect(facts.entry).toBe(true)
        expect(takeSignInAction(facts.action!, state)).toEqual({ kind: "entry", element: document.getElementById("go")! })
      }

      history.replaceState(null, "", "/")
      document.body.innerHTML = '<a id="go" href="/signin">Sign in</a>'
      expect(takeSignInAction(authReport(state, true).action!, state)).toEqual({ kind: "entry", element: document.getElementById("go")! })
    } finally {
      document.body.innerHTML = ""
      history.replaceState(null, "", before)
    }
  })

  test("signInSignal and non-fresh authReport re-evaluate immediately when transient Turnstile or errors clear", () => {
    const before = location.href
    try {
      history.replaceState(null, "", "/login")
      document.body.innerHTML = `
        <form>
          <input id="e" type="email" autocomplete="username">
          <input id="p" type="password" autocomplete="current-password">
          <button type="submit">Log in</button>
        </form>
        <div id="turnstile" class="cf-turnstile"></div>
      `
      const field = (id: string, role: "email" | "password") => {
        const el = document.getElementById(id) as HTMLInputElement
        return { el, role, owner: { form: el.form, parent: el.parentNode } }
      }
      const loginState: PageState = {
        ...state,
        kind: () => "login",
        targets: () => [field("e", "email"), field("p", "password")],
      }

      const duringSig = signInSignal(loginState, true, [document])
      expect(duringSig).toEndWith("|login:1,path,provider,challenge")
      // Non-fresh probe (as UniversalSignIn.checkTarget runs) while Turnstile is mounted:
      const duringReport = authReport(loginState, false)
      expect(duringReport.challenge).toBe(true)
      expect(authState(duringReport)).toBe("unknown")

      // Turnstile resolves < 2s later (within REPORT_MS): signal changes AND non-fresh authReport scans fresh!
      document.getElementById("turnstile")!.remove()
      const afterSig = signInSignal(loginState, true, [document])
      expect(afterSig).toEndWith("|login:1,path,provider")
      expect(afterSig).not.toBe(duringSig)
      const afterReport = authReport(loginState, false)
      expect(afterReport.challenge).toBe(false)
      expect(authState(afterReport)).toBe("signed-out")

      // SPA /login shell hydrating an email-entry button also changes signInSignal.
      document.body.innerHTML = "<main></main>"
      const emptyChooserSig = signInSignal(state, true, [document])
      expect(emptyChooserSig).toEndWith("|path,provider")
      expect(authState(authReport(state, false))).toBe("unknown")
      document.body.innerHTML = "<main><button type='button'>Continue with email</button></main>"
      const hydratedChooserSig = signInSignal(state, true, [document])
      expect(hydratedChooserSig).toEndWith("|path,provider,entry")
      expect(authState(authReport(state, false))).toBe("signed-out")
    } finally {
      document.body.innerHTML = ""
      history.replaceState(null, "", before)
    }
  })

  test("agent authReport overrides navigation My Account on remembered-username or homepage login forms without loosening passive offers or safety blocks", () => {
    const before = location.href
    const beforeTitle = document.title
    try {
      const render = (
        menu: string,
        formInner = '<input id="u" autocomplete="username" value="alex****"><input id="p" type="password" value=""><button type="submit">Log In</button>',
        extra = "",
      ) => {
        document.body.innerHTML = `<nav>${menu}</nav><form>${formInner}</form>${extra}`
      }
      const field = (id: string, role: "username" | "password") => {
        const el = document.getElementById(id) as HTMLInputElement
        return { el, role, owner: { form: el.form, parent: el.parentNode } }
      }
      const login = (...roles: Array<"username" | "password">): PageState => ({
        ...state,
        kind: () => "login",
        targets: () => roles.map((r) => field(r === "username" ? "u" : "p", r)),
      })

      // 1. Homepage `/` AND `/login` with remembered editable username + empty password under `<nav>My Account</nav>`:
      //    agent = true returns signed-out, while passive authReport stays unknown (even when called right after, reusing `last`).
      for (const path of ["/", "/en-us/account/login"]) {
        history.replaceState(null, "", path)
        document.title = "American Express — Log In"
        render('<a href="/myca">My Account</a>', undefined, "<button type='button'>Continue with Google</button>")
        const loginState = login("username", "password")
        expect(authState(authReport(loginState, true, false))).toBe("unknown")
        const agentFacts = authReport(loginState, true, true)
        expect(agentFacts.accountMenu).toBe(false)
        expect(agentFacts.providers).toBeUndefined()
        expect(authState(agentFacts)).toBe("signed-out")
        // Cached passive check must NOT inherit the agent override!
        const cachedPassive = authReport(loginState, false, false)
        expect(cachedPassive.accountMenu).toBe(true)
        expect(authState(cachedPassive)).toBe("unknown")
      }

      // 2. Password-only "confirm it's you", readonly/disabled username, pre-filled password, and new-password still refuse.
      history.replaceState(null, "", "/login")
      render('<button type="button">My Account</button>', '<input id="p" type="password" value=""><button type="submit">Continue</button>')
      expect(authState(authReport(login("password"), true, true))).toBe("unknown")

      for (const formHtml of [
        '<input id="u" autocomplete="username" value="alex" readonly><input id="p" type="password" value=""><button>Log In</button>',
        '<input id="u" autocomplete="username" value="alex" disabled><input id="p" type="password" value=""><button>Log In</button>',
        '<input id="u" autocomplete="username" value="alex"><input id="p" type="password" value="already-filled"><button>Log In</button>',
        '<input id="u" autocomplete="username" value="alex"><input id="p" type="password" autocomplete="new-password" value=""><button>Log In</button>',
      ]) {
        render('<button type="button">My Account</button>', formHtml)
        expect(authState(authReport(login("username", "password"), true, true))).toBe("unknown")
      }

      // 3. Signed-in shellMenu (Profile menu / User menu / Account menu / Avatar) and Sign out still refuse.
      for (const shell of [
        "<button>Profile menu</button>",
        '<button aria-label="User menu"></button>',
        "<button>Account menu</button>",
        '<a href="/me" aria-label="Avatar"></a>',
      ]) {
        render(shell)
        expect(authState(authReport(login("username", "password"), true, true))).toBe("unknown")
      }
      render('<a href="/myca">My Account</a><button type="button">Log Out</button>')
      expect(authState(authReport(login("username", "password"), true, true))).toBe("signed-in")

      // 4. NOT_SIGN_IN forms (transfer, payment, disable 2FA, confirm password) still refuse.
      for (const heading of ["Confirm wire transfer", "Authorize payment", "Disable two-factor authentication", "Confirm your password"]) {
        render(
          '<a href="/myca">My Account</a>',
          `<h2>${heading}</h2><input id="u" autocomplete="username" value="alex"><input id="p" type="password" value=""><button type="submit">Continue</button>`,
        )
        expect(authState(authReport(login("username", "password"), true, true))).toBe("unknown")
      }
    } finally {
      document.body.innerHTML = ""
      document.title = beforeTitle
      history.replaceState(null, "", before)
    }
  })
})
