import { describe, expect, test } from "bun:test"
import { authState, exactSignInOrigin, signInOn, type AuthSignals } from "../src/auth-state"
import { authReport, takeSignInAction } from "../src/content/auth-state"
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
  test("a login form with a username box outweighs a My Account menu; a password box alone or a Sign in link doesn't", () => {
    // A bank's signed-out login page: its header's "My Account" menu beside the form.
    document.body.innerHTML = '<nav><button>My Account</button><a href="/login">Log In</a></nav><form><input id="u" autocomplete="username"><input id="p" type="password"><button>Log In</button></form>'
    const field = (id: string, role: "username" | "password") => {
      const el = document.getElementById(id) as HTMLInputElement
      return { el, role, owner: { form: el.form, parent: el.parentNode } }
    }
    const login = (fields: ReturnType<PageState["targets"]>): PageState => ({ ...state, kind: () => "login", targets: () => fields })
    const both = authReport(login([field("u", "username"), field("p", "password")]), true)
    expect(both.accountMenu).toBe(false)
    expect(authState(both)).toBe("signed-out")
    // A signed-in page's "confirm your password" stays quiet.
    expect(authState(authReport(login([field("p", "password")]), true))).toBe("unknown")
    // So does a page whose only sign-in is a link beside the menu.
    document.body.innerHTML = '<nav><button>My Account</button><a href="/login">Log In</a></nav>'
    expect(authState(authReport(state, true))).toBe("unknown")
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
})
