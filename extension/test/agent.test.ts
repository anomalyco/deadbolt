import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { authReport as probeDomAuth } from "../src/content/auth-state"
import type { PageState } from "../src/content/inline"
import { AgentLogins, mergeAgentFacts } from "../src/bg/agent"
import { Autofill } from "../src/bg/autofill"
import { Passkeys } from "../src/bg/passkeys"
import { ProviderChain } from "../src/bg/provider-chain"
import { SignInWith } from "../src/bg/signinwith"
import { UniversalSignIn } from "../src/bg/universal"
import { approvals } from "../src/content/approvals"
import { scanPage } from "../src/content/detect"
import { applyFill, resetFillState, type FillHost } from "../src/content/inline/fill"
import { agentFacts } from "../src/content/outcome"
import type { AgentFacts } from "../src/messages"
import { parseHostMessage, type LoginReport, type RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, NO_FACTS, pageSender, SITE, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome
let host: FakeHost
let autofill: Autofill

const ACCOUNT = { ...ACCOUNTS[0], urls: [SITE] }

function reportsOf(h: FakeHost, request: string): LoginReport[] {
  return h.requests
    .filter((r): r is Extract<typeof r, { type: "login-report" }> => r.type === "login-report" && r.request === request)
    .map((r) => r.report)
}

function statusesOf(h: FakeHost, request: string): Array<{ state: string; reason?: string }> {
  return reportsOf(h, request)
    .filter((r): r is Extract<LoginReport, { kind: "status" }> => r.kind === "status")
    .map((r) => ({ state: r.state, ...(r.reason ? { reason: r.reason } : {}) }))
}

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  const send = host.host.send.bind(host.host)
  host.host.send = (async (req) =>
    req.type === "list" ? { type: "list", site: "example.com", accounts: [ACCOUNT] } : send(req as never)) as typeof host.host.send
  autofill = new Autofill(host.host)
  autofill.signedOut = async () => true
})

const origElementFromPoint = document.elementFromPoint
const origElementsFromPoint = document.elementsFromPoint

afterEach(() => {
  resetFillState()
  document.body.innerHTML = ""
  document.title = ""
  document.elementFromPoint = origElementFromPoint
  document.elementsFromPoint = origElementsFromPoint
})

describe("protocol parseHostMessage for agent login", () => {
  const REQ = "a".repeat(32)
  test("parses pushed login steps and login-report replies, rejecting malformed steps or non-origin URLs", () => {
    expect(
      parseHostMessage({
        type: "login",
        login: { step: "preflight", request: REQ, origin: SITE, conn: 9 },
      }),
    ).toEqual({
      kind: "login",
      login: { step: "preflight", request: REQ, origin: SITE, conn: 9 },
    })
    expect(
      parseHostMessage({
        type: "login",
        login: { step: "focus", request: REQ, origin: SITE, tab: 2, document: "bg-doc" },
      }),
    ).toEqual({
      kind: "login",
      login: { step: "focus", request: REQ, origin: SITE, tab: 2, document: "bg-doc" },
    })
    expect(parseHostMessage({ type: "login", login: { step: "focus", request: REQ, origin: `${SITE}/login`, tab: 2, document: "bg-doc" } })).toBeNull()
    expect(parseHostMessage({ type: "login", login: { step: "focus", request: REQ, origin: SITE, tab: 2 } })).toBeNull()
    expect(
      parseHostMessage({
        type: "login",
        login: { step: "go", request: REQ, origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" },
      }),
    ).toEqual({
      kind: "login",
      login: { step: "go", request: REQ, origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" },
    })
    expect(parseHostMessage({ type: "login", login: { step: "cancel", request: REQ } })).toEqual({
      kind: "login",
      login: { step: "cancel", request: REQ },
    })
    expect(parseHostMessage({ id: 7, type: "login-report" })).toEqual({
      kind: "reply",
      id: 7,
      reply: { type: "login-report" },
    })
    expect(parseHostMessage({ type: "login", login: { step: "preflight", request: "req-1", origin: SITE, conn: 9 } })).toBeNull()
    expect(parseHostMessage({ type: "login", login: { step: "preflight", request: REQ, origin: `${SITE}/path`, conn: 9 } })).toBeNull()
    expect(parseHostMessage({ type: "login", login: { step: "unknown", request: REQ } })).toBeNull()
    expect(parseHostMessage({ type: "login", login: { step: "go", request: REQ, origin: SITE } })).toBeNull()
  })
})

describe("AgentLogins preflight and go", () => {
  let probeFacts: Partial<AgentFacts>
  let authReport: AuthReport

  const AUTH_SIGNED_OUT: AuthReport = {
    loginForm: true,
    loginRoute: true,
    entry: false,
    signOut: false,
    accountMenu: false,
    appShell: false,
    challenge: false,
    uncertain: false,
  }
  const AUTH_SIGNED_IN: AuthReport = {
    ...AUTH_SIGNED_OUT,
    loginForm: false,
    loginRoute: false,
    signOut: true,
  }
  const AUTH_NO_LOGIN: AuthReport = {
    ...AUTH_SIGNED_OUT,
    loginForm: false,
    loginRoute: false,
  }

  function wireContent() {
    fake.answer = (message) => {
      if (message.type === "db:approve") {
        return { approval: `ok-${message.form}`, roles: ["username", "email", "phone", "password", "otp"] }
      }
      if (message.type === "db:auth-probe") return authReport
      if (message.type === "db:probe") return { ...NO_FACTS, ...probeFacts }
      return true
    }
  }

  beforeEach(() => {
    probeFacts = { loginForm: true, loginish: true }
    authReport = AUTH_SIGNED_OUT
    wireContent()
  })

  test("preflight classifies ready, hidden, signed_in, no_sign_in, sign_in_off and >16 truncation", async () => {
    fake.tabs = {
      1: { active: true, windowId: 7 },
      2: { active: false, windowId: 7 },
      3: { active: true, windowId: 8 },
      4: { active: true, windowId: 9 },
      5: { active: true, windowId: 7, incognito: true },
      6: { active: true, windowId: 7 },
    }
    fake.windows = { 7: { state: "normal" }, 8: { state: "normal" }, 9: { state: "normal" } }
    fake.frames = {
      "1:0": { url: `${SITE}/login`, documentId: "doc-ready", parentFrameId: -1 },
      "2:0": { url: `${SITE}/login`, documentId: "doc-bg", parentFrameId: -1 },
      "3:0": { url: `${SITE}/dashboard`, documentId: "doc-signed-in", parentFrameId: -1 },
      "4:0": { url: `${SITE}/transfer`, documentId: "doc-transfer", parentFrameId: -1 },
      "5:0": { url: `${SITE}/login`, documentId: "doc-incog", parentFrameId: -1 },
      "6:0": { url: "https://other.example/login", documentId: "doc-other", parentFrameId: -1 },
    }
    fake.answer = (message, documentId) => {
      if (message.type === "db:auth-probe") {
        if (documentId === "doc-signed-in") return AUTH_SIGNED_IN
        return documentId === "doc-transfer" ? AUTH_NO_LOGIN : AUTH_SIGNED_OUT
      }
      if (message.type === "db:probe") {
        if (documentId === "doc-signed-in") return { ...NO_FACTS, signOut: true, account: true }
        if (documentId === "doc-transfer") return { ...NO_FACTS, loginForm: true, notSignIn: true }
        return { ...NO_FACTS, loginForm: true }
      }
      return true
    }

    const agent = new AgentLogins(host.host, autofill)
    await agent.handle({ step: "preflight", request: "req-pre", origin: SITE, conn: 42 })
    expect(reportsOf(host, "req-pre")).toEqual([
      {
        kind: "candidates",
        conn: 42,
        candidates: [
          { tab: 1, document: "doc-ready", state: "ready" },
          { tab: 2, document: "doc-bg", state: "hidden" },
          { tab: 3, document: "doc-signed-in", state: "signed_in" },
          { tab: 4, document: "doc-transfer", state: "no_sign_in" },
        ],
      },
    ])

    // When Offer to sign in is turned off, preflight reports `sign_in_off` before any card is shown.
    fake.local[SIGNIN_SETTING] = false
    await agent.handle({ step: "preflight", request: "req-off", origin: SITE, conn: 43 })
    expect(reportsOf(host, "req-off")).toEqual([
      {
        kind: "candidates",
        conn: 43,
        candidates: [
          { tab: 1, document: "doc-ready", state: "sign_in_off" },
          { tab: 2, document: "doc-bg", state: "sign_in_off" },
          { tab: 3, document: "doc-signed-in", state: "signed_in" },
          { tab: 4, document: "doc-transfer", state: "no_sign_in" },
        ],
      },
    ])
    delete fake.local[SIGNIN_SETTING]

    // >16 matching tabs scans all of them, marks `truncated: true`, and prioritizes ready tabs first.
    fake.tabs = {}
    fake.frames = {}
    for (let i = 1; i <= 18; i++) {
      fake.tabs[i] = { active: i === 18, windowId: 7 }
      fake.frames[`${i}:0`] = { url: `${SITE}/login`, documentId: `doc-${i}`, parentFrameId: -1 }
    }
    await agent.handle({ step: "preflight", request: "req-trunc", origin: SITE, conn: 44 })
    const truncReport = reportsOf(host, "req-trunc")[0] as Extract<LoginReport, { kind: "candidates" }>
    expect(truncReport.truncated).toBe(true)
    expect(truncReport.candidates).toHaveLength(16)
    expect(truncReport.candidates[0]).toEqual({ tab: 18, document: "doc-18", state: "ready" })
  })

  test("preflight reports ready for email-entry choosers, but no_sign_in for provider-only choosers and self-linking 403 pages", async () => {
    const emptyState: PageState = {
      targets: () => [],
      form: () => 0,
      kind: () => null,
      rescan: () => {},
      formFields: () => [],
      formsForm: () => 0,
    }
    const before = location.href
    const domFor = (url: string, html: string): AuthReport => {
      ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(url)
      document.body.innerHTML = html
      return probeDomAuth(emptyState, true)
    }
    let emailChooserAuth!: AuthReport
    let providerOnlyAuth!: AuthReport
    let selfLink403Auth!: AuthReport
    try {
      emailChooserAuth = domFor(
        `${SITE}/login`,
        "<main><button type='button'>Continue with Google</button><button type='button'>Continue with email</button></main>",
      )
      providerOnlyAuth = domFor(
        `${SITE}/login`,
        "<main><button type='button'>Continue with Google</button><button type='button'>Log in with passkey</button></main>",
      )
      selfLink403Auth = domFor(
        `${SITE}/signin`,
        `<header><a href="${SITE}/signin">Sign in</a></header><main><h1>403 Unsupported Browser</h1></main>`,
      )
    } finally {
      document.body.innerHTML = ""
      ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(before)
    }

    fake.tabs = {
      1: { active: true, windowId: 7 },
      2: { active: true, windowId: 8 },
      3: { active: true, windowId: 9 },
    }
    fake.windows = { 7: { state: "normal" }, 8: { state: "normal" }, 9: { state: "normal" } }
    fake.frames = {
      "1:0": { url: `${SITE}/login`, documentId: "doc-email-chooser", parentFrameId: -1 },
      "2:0": { url: `${SITE}/login`, documentId: "doc-provider-only", parentFrameId: -1 },
      "3:0": { url: `${SITE}/signin`, documentId: "doc-403", parentFrameId: -1 },
    }
    fake.answer = (message, documentId) => {
      if (message.type === "db:auth-probe") {
        if (documentId === "doc-email-chooser") return emailChooserAuth
        if (documentId === "doc-provider-only") return providerOnlyAuth
        return selfLink403Auth
      }
      if (message.type === "db:probe") return { ...NO_FACTS, loginish: true }
      return true
    }

    const agent = new AgentLogins(host.host, autofill)
    await agent.handle({ step: "preflight", request: "req-chooser-403", origin: SITE, conn: 55 })
    expect(reportsOf(host, "req-chooser-403")).toEqual([
      {
        kind: "candidates",
        conn: 55,
        candidates: [
          { tab: 1, document: "doc-email-chooser", state: "ready" },
          { tab: 2, document: "doc-provider-only", state: "no_sign_in" },
          { tab: 3, document: "doc-403", state: "no_sign_in" },
        ],
      },
    ])
  })

  test("go submits the approved login and resolves to signed_in via confirmed signOut or two likely polls", async () => {
    await autofill.page(pageSender(), "login", ["email", "password"], 1)
    let calls = 0
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:probe") {
        calls++
        return calls >= 3 ? { ...NO_FACTS, signOut: true } : { ...NO_FACTS, loginForm: true }
      }
      return true
    }

    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 400 })
    await agent.handle({ step: "go", request: "req-ok", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    expect(statusesOf(host, "req-ok")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // Likely path: navigated off /login to /home without an explicit Sign out button or account chip.
    fake.frames["1:0"] = { url: `${SITE}/login`, documentId: "top-doc-2", parentFrameId: -1 }
    await autofill.page(pageSender({ documentId: "top-doc-2" }), "login", ["email", "password"], 2)
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: `${SITE}/home`, documentId: "home-doc", parentFrameId: -1 }
        return true
      }
      if (message.type === "db:probe") return { ...NO_FACTS }
      return true
    }
    await agent.handle({ step: "go", request: "req-likely", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc-2" })
    expect(statusesOf(host, "req-likely")).toEqual([{ state: "submitted" }, { state: "signed_in" }])
  })

  test("go resolves signed_in after a same-document SPA route change, but not on a clean page at the login path", async () => {
    // pushState keeps the documentId: /login -> /home in the same document,
    // with no account/sign-out control, must settle via the likely polls
    // instead of expiring.
    fake.frames["1:0"] = { url: `${SITE}/login`, documentId: "spa-doc", parentFrameId: -1 }
    await autofill.page(pageSender({ documentId: "spa-doc" }), "login", ["email", "password"], 1)
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: `${SITE}/home`, documentId: "spa-doc", parentFrameId: -1 }
        return true
      }
      if (message.type === "db:probe") return { ...NO_FACTS }
      return true
    }
    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 400 })
    await agent.handle({ step: "go", request: "req-spa", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "spa-doc" })
    expect(statusesOf(host, "req-spa")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // Same clean facts but the pathname never leaves /login: no route
    // change, so the settled-page fallback must not confirm.
    fake.frames["1:0"] = { url: `${SITE}/login`, documentId: "spa-stuck-doc", parentFrameId: -1 }
    await autofill.page(pageSender({ documentId: "spa-stuck-doc" }), "login", ["email", "password"], 2)
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:probe") return { ...NO_FACTS }
      return true
    }
    const stuck = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 60 })
    await stuck.handle({ step: "go", request: "req-spa-stuck", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "spa-stuck-doc" })
    expect(statusesOf(host, "req-spa-stuck")).toEqual([
      { state: "submitted" },
      { state: "refused", reason: "expired" },
    ])
  })

  test("app_push 2FA resists false signed_in from account/signOut links, holds until approved, and expires if unapproved", async () => {
    await autofill.page(pageSender(), "login", ["email", "password"], 1)
    let phase: "login" | "push" | "done" = "login"
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:probe") {
        if (phase === "login") return { ...NO_FACTS, loginForm: true }
        // H3: push interstitial shows the user's email AND a "Not you? Sign out" link: must NOT say signed_in!
        if (phase === "push") return { ...NO_FACTS, appPush: true, account: true, signOut: true }
        return { ...NO_FACTS, signOut: true, account: true }
      }
      return true
    }

    const agent = new AgentLogins(host.host, autofill, { pollMs: 15, stepWatchMs: 45, sessionTtlMs: 400 })
    const running = agent.handle({ step: "go", request: "req-push", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    await new Promise((r) => setTimeout(r, 20))
    phase = "push"
    await new Promise((r) => setTimeout(r, 90))
    expect(statusesOf(host, "req-push")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "app_push" },
    ])
    phase = "done"
    fake.frames["1:0"] = { url: `${SITE}/dashboard`, documentId: "dash-doc", parentFrameId: -1 }
    agent.settled(1)
    await running
    expect(statusesOf(host, "req-push")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "app_push" },
      { state: "signed_in" },
    ])

    // M6: if the app push is never approved within sessionTtlMs, it expires cleanly instead of hanging forever.
    fake.frames["1:0"] = { url: `${SITE}/push`, documentId: "push-only-doc", parentFrameId: -1 }
    phase = "push"
    const expiringAgent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 30, sessionTtlMs: 60 })
    await expiringAgent.handle({ step: "go", request: "req-push-exp", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "push-only-doc" })
    expect(statusesOf(host, "req-push-exp")).toEqual([
      { state: "needs_2fa", reason: "app_push" },
      { state: "refused", reason: "expired" },
    ])
  })

  test("cross-site IdP page during providerChainActive never prematurely confirms signed_in", async () => {
    await autofill.page(pageSender(), "login", ["email", "password"], 1)
    fake.answer = (message, documentId) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: "https://accounts.google.com/o/oauth2/auth", documentId: "idp-doc", parentFrameId: -1 }
        return true
      }
      if (message.type === "db:probe") {
        return documentId === "top-doc" ? { ...NO_FACTS, loginForm: true } : { ...NO_FACTS, account: true, signOut: true }
      }
      return true
    }

    let chainActive = true
    const agent = new AgentLogins(host.host, autofill, {
      pollMs: 15,
      stepWatchMs: 300,
      providerChainActive: () => chainActive,
    })
    const running = agent.handle({ step: "go", request: "req-idp", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    await new Promise((r) => setTimeout(r, 60))
    // Still on accounts.google.com: must NOT have reported signed_in yet!
    expect(statusesOf(host, "req-idp")).toEqual([{ state: "submitted" }])
    chainActive = false
    fake.frames["1:0"] = { url: `${SITE}/dashboard`, documentId: "back-home", parentFrameId: -1 }
    agent.settled(1)
    await running
    expect(statusesOf(host, "req-idp")).toEqual([{ state: "submitted" }, { state: "signed_in" }])
  })

  test("delivered_code SMS/email 2FA settles immediately as needs_2fa(delivered_code) without filling TOTP", async () => {
    await autofill.page(pageSender(), "login", ["email", "password"], 1)
    let submitted = false
    fake.answer = (message) => {
      if (message.type === "db:approve") return { approval: `ok-${message.form}`, roles: ["email", "password"] }
      if (message.type === "db:signin-submit") {
        submitted = true
        return true
      }
      if (message.type === "db:probe") {
        return submitted ? { ...NO_FACTS, mfa: true, code: true, delivered: true } : { ...NO_FACTS, loginForm: true }
      }
      return true
    }

    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 250 })
    await agent.handle({ step: "go", request: "req-sms", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    expect(statusesOf(host, "req-sms")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "delivered_code" },
    ])
    const totpFills = host.requests.filter((r) => r.type === "fill" && r.want.includes("totp"))
    expect(totpFills).toEqual([])
  })

  test("M2 documentId swap inside popupFill refuses origin_mismatch, and superseded flight reports expired while surviving late cancel", async () => {
    await autofill.page(pageSender(), "login", ["email", "password"], 1)
    const agent = new AgentLogins(host.host, autofill, { pollMs: 15, stepWatchMs: 300, sessionTtlMs: 400 })

    // Supersede race: flight A is holding on appPush; flight B arrives on tab 1 -> A reports expired,
    // and a late cancel(A) does NOT cancel B!
    probeFacts = { appPush: true }
    const flightA = agent.handle({ step: "go", request: "r-first", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    await new Promise((r) => setTimeout(r, 25))
    const flightB = agent.handle({ step: "go", request: "r-second", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-doc" })
    await flightA
    await new Promise((r) => setTimeout(r, 25))
    expect(statusesOf(host, "r-first")).toEqual([
      { state: "needs_2fa", reason: "app_push" },
      { state: "refused", reason: "expired" },
    ])
    // Late cancel for A must leave B alive to finish signing in.
    await agent.handle({ step: "cancel", request: "r-first" })
    probeFacts = { signOut: true }
    fake.frames["1:0"] = { url: `${SITE}/dashboard`, documentId: "done-doc", parentFrameId: -1 }
    agent.settled(1)
    await flightB
    expect(statusesOf(host, "r-second")).toEqual([
      { state: "needs_2fa", reason: "app_push" },
      { state: "signed_in" },
    ])

    // M2: document changes during refreshReports inside popupFill -> origin_mismatch, zero fill sent.
    fake.frames["1:0"] = { url: `${SITE}/login`, documentId: "doc-before", parentFrameId: -1 }
    await autofill.page(pageSender({ documentId: "doc-before" }), "login", ["email", "password"], 3)
    probeFacts = { loginForm: true }
    const origAnswer = fake.answer
    fake.answer = (msg, doc) => {
      if (msg.type === "db:report") {
        fake.frames["1:0"] = { url: `${SITE}/login`, documentId: "doc-swapped", parentFrameId: -1 }
      }
      return origAnswer(msg, doc)
    }
    const fillsBefore = host.requests.filter((r) => r.type === "fill").length
    await agent.handle({ step: "go", request: "r-swap", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "doc-before" })
    expect(statusesOf(host, "r-swap")).toEqual([{ state: "refused", reason: "origin_mismatch" }])
    expect(host.requests.filter((r) => r.type === "fill").length).toBe(fillsBefore)
  })

  test("framed 2-step login (App Store Connect -> idmsa.apple.com) completes to signed_in from a cold worker and refuses framed not_sign_in", async () => {
    const ASC = "https://appstoreconnect.apple.com"
    const IDMSA = "https://idmsa.apple.com"
    const BOX = { left: 100, top: 80, right: 420, bottom: 132 }
    const APPLE_LOGIN = { ...ACCOUNTS[1], username: "alex@acme.test", urls: ["https://apple.com"] }
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req) =>
      req.type === "list" ? { type: "list", site: "apple.com", accounts: [APPLE_LOGIN] } : send(req as never)) as typeof host.host.send

    fake.tabs = {
      1: { active: true, windowId: 7 },
      2: { active: true, windowId: 8 },
    }
    fake.windows = { 7: { state: "normal" }, 8: { state: "normal" } }
    fake.frames = {
      "1:0": { url: `${ASC}/login`, documentId: "asc-doc", parentFrameId: -1 },
      "1:3": { url: `${IDMSA}/appleauth/auth/signin`, documentId: "idmsa-doc", parentFrameId: 0 },
      "2:0": { url: `${ASC}/login`, documentId: "asc-delete-top", parentFrameId: -1 },
      "2:3": { url: `${IDMSA}/appleauth/auth/signin`, documentId: "idmsa-delete-doc", parentFrameId: 0 },
    }

    const frameSender = (tabId = 1, doc = "idmsa-doc") =>
      pageSender({ tab: { id: tabId, incognito: false } as chrome.tabs.Tab, frameId: 3, url: `${IDMSA}/appleauth/auth/signin`, origin: IDMSA, documentId: doc })

    type FramedStep = "email" | "password-opening" | "password-ready" | "signed-in"
    let step: FramedStep = "email"
    const stepNow = (): FramedStep => step
    fake.fillAck = () => ({ filled: step === "email" ? ["email"] : ["password"], box: BOX })
    fake.answer = async (msg, doc) => {
      if (msg.type === "db:report") {
        if (doc === "idmsa-doc") {
          await autofill.page(frameSender(1, "idmsa-doc"), "login", step === "email" ? ["email"] : ["email", "password"], step === "email" ? 1 : 2, step !== "email")
        } else if (doc === "idmsa-delete-doc") {
          await autofill.page(frameSender(2, "idmsa-delete-doc"), "login", ["email", "password"], 1)
        }
        return true
      }
      if (msg.type === "db:auth-probe") {
        return { ...AUTH_NO_LOGIN, loginRoute: true }
      }
      if (msg.type === "db:approve") {
        const roles = step === "email" ? ["email"] : ["email", "password"]
        return { approval: `ok-${msg.form}`, roles, boxes: [BOX] }
      }
      if (msg.type === "db:approved" || msg.type === "db:frame-child") return { boxes: [BOX] }
      if (msg.type === "db:signin-submit") {
        if (msg.form === 1) step = "password-opening"
        else if (msg.form === 2) {
          step = "signed-in"
          delete fake.frames["1:3"]
          fake.frames["1:0"] = { url: `${ASC}/apps`, documentId: "asc-apps-doc", parentFrameId: -1 }
        }
        return true
      }
      if (msg.type === "db:probe") {
        if (doc === "idmsa-delete-doc") return { ...NO_FACTS, loginForm: true, notSignIn: true }
        if (doc === "asc-doc" || doc === "asc-delete-top") return { ...NO_FACTS, loginish: true }
        if (doc === "idmsa-doc") {
          // Even if the auth iframe displays an account chip or Sign out link mid-step, it must never self-confirm top!
          if (step === "password-opening") return { ...NO_FACTS, loginForm: true, passwordEmpty: true, account: true, signOut: true, loginish: true }
          return { ...NO_FACTS, loginForm: true, account: true, loginish: true }
        }
        if (doc === "asc-apps-doc") return { ...NO_FACTS, account: true, signOut: true }
      }
      return true
    }

    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 500, failedSettleMs: 30 })
    await agent.handle({ step: "preflight", request: "req-framed-pre", origin: ASC, conn: 7 })
    expect(reportsOf(host, "req-framed-pre")).toEqual([
      {
        kind: "candidates",
        conn: 7,
        candidates: [
          { tab: 1, document: "asc-doc", state: "ready" },
          { tab: 2, document: "asc-delete-top", state: "no_sign_in" },
        ],
      },
    ])

    // Framed not_sign_in in `go` refuses before filling anything.
    await agent.handle({ step: "go", request: "req-framed-del", origin: ASC, login: APPLE_LOGIN.ref, tab: 2, document: "asc-delete-top" })
    expect(statusesOf(host, "req-framed-del")).toEqual([{ state: "refused", reason: "not_sign_in" }])
    expect(host.requests.filter((r) => r.type === "fill")).toEqual([])

    // Cold worker before `go` (no cached `pages`): rediscovers `idmsa.apple.com`, submits step 1, waits past `failedSettleMs`
    // while step 2's empty password slides open (`flowPhase === "secret"`), submits step 2, and settles to `signed_in`.
    autofill = new Autofill(host.host)
    autofill.signedOut = async () => true
    const coldAgent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 600, failedSettleMs: 25 })
    const running = coldAgent.handle({ step: "go", request: "req-framed-go", origin: ASC, login: APPLE_LOGIN.ref, tab: 1, document: "asc-doc" })
    for (let i = 0; i < 40 && stepNow() !== "password-opening"; i++) await new Promise((r) => setTimeout(r, 5))
    expect(stepNow()).toBe("password-opening")
    // Hold in `password-opening` (`passwordEmpty: true` inside iframe) longer than `failedSettleMs` (25ms): must NOT fail!
    await new Promise((r) => setTimeout(r, 45))
    expect(statusesOf(host, "req-framed-go")).toEqual([{ state: "submitted" }])
    step = "password-ready"
    await autofill.page(frameSender(1, "idmsa-doc"), "login", ["email", "password"], 2, true)
    coldAgent.settled(1)
    await running
    expect(statusesOf(host, "req-framed-go")).toEqual([{ state: "submitted" }, { state: "signed_in" }])
    expect(host.requests.filter((r) => r.type === "fill")).toMatchObject([
      { origin: IDMSA, want: ["username"] },
      { origin: IDMSA, want: ["password"] },
    ])
  })

  test("framed 2FA and error states inside the cross-origin auth iframe settle to delivered_code, app_push -> signed_in, and failed", async () => {
    const ASC = "https://appstoreconnect.apple.com"
    const IDMSA = "https://idmsa.apple.com"
    const BOX = { left: 100, top: 80, right: 420, bottom: 132 }
    const APPLE_OTP = { ...ACCOUNTS[0], username: "alex@acme.test", urls: ["https://apple.com"] }
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req) =>
      req.type === "list" ? { type: "list", site: "apple.com", accounts: [APPLE_OTP] } : send(req as never)) as typeof host.host.send

    const frameSender = () =>
      pageSender({ frameId: 3, url: `${IDMSA}/appleauth/auth/signin`, origin: IDMSA, documentId: "idmsa-doc" })

    let iframeFacts: Partial<AgentFacts> = { loginForm: true, loginish: true }
    const resetFramed = async () => {
      autofill.forgetTab(1)
      fake.frames = {
        "1:0": { url: `${ASC}/login`, documentId: "asc-doc", parentFrameId: -1 },
        "1:3": { url: `${IDMSA}/appleauth/auth/signin`, documentId: "idmsa-doc", parentFrameId: 0 },
      }
      iframeFacts = { loginForm: true, loginish: true }
      await autofill.page(frameSender(), "login", ["email", "password"], 1)
    }

    fake.fillAck = () => ({ filled: ["email", "password"], box: BOX })
    fake.answer = (msg, doc) => {
      if (msg.type === "db:auth-probe") return { ...AUTH_NO_LOGIN, loginRoute: true }
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["email", "password"], boxes: [BOX] }
      if (msg.type === "db:approved" || msg.type === "db:frame-child") return { boxes: [BOX] }
      if (msg.type === "db:probe") {
        if (doc === "asc-doc") return { ...NO_FACTS, loginish: true }
        if (doc === "idmsa-doc") return { ...NO_FACTS, ...iframeFacts }
        return { ...NO_FACTS, signOut: true, account: true }
      }
      return true
    }

    // 1. Framed SMS / trusted-device code (`delivered_code`) stops without writing vault TOTP.
    await resetFramed()
    const origAnswer = fake.answer
    fake.answer = (msg, doc) => {
      if (msg.type === "db:signin-submit") {
        iframeFacts = { mfa: true, code: true, delivered: true, loginish: true }
        return true
      }
      return origAnswer(msg, doc)
    }
    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 300, sessionTtlMs: 400, failedSettleMs: 30 })
    await agent.handle({ step: "go", request: "req-framed-sms", origin: ASC, login: APPLE_OTP.ref, tab: 1, document: "asc-doc" })
    expect(statusesOf(host, "req-framed-sms")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "delivered_code" },
    ])
    expect(host.requests.filter((r) => r.type === "fill" && r.want.includes("totp"))).toEqual([])

    // 2. Framed app_push holds without self-confirming from iframe account/signOut, then completes on top redirect.
    await resetFramed()
    fake.answer = (msg, doc) => {
      if (msg.type === "db:signin-submit") {
        iframeFacts = { appPush: true, account: true, signOut: true, loginish: true }
        return true
      }
      return origAnswer(msg, doc)
    }
    const pushRun = agent.handle({ step: "go", request: "req-framed-push", origin: ASC, login: APPLE_OTP.ref, tab: 1, document: "asc-doc" })
    await new Promise((r) => setTimeout(r, 40))
    expect(statusesOf(host, "req-framed-push")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "app_push" },
    ])
    delete fake.frames["1:3"]
    fake.frames["1:0"] = { url: `${ASC}/apps`, documentId: "asc-apps-doc", parentFrameId: -1 }
    agent.settled(1)
    await pushRun
    expect(statusesOf(host, "req-framed-push")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "app_push" },
      { state: "signed_in" },
    ])

    // 3. Framed wrong-password error inside the auth iframe settles cleanly to refused(failed) instead of hanging to expired.
    await resetFramed()
    fake.answer = (msg, doc) => {
      if (msg.type === "db:signin-submit") {
        iframeFacts = { loginForm: true, error: true, passwordEmpty: true, loginish: true }
        return true
      }
      return origAnswer(msg, doc)
    }
    await agent.handle({ step: "go", request: "req-framed-err", origin: ASC, login: APPLE_OTP.ref, tab: 1, document: "asc-doc" })
    expect(statusesOf(host, "req-framed-err")).toEqual([
      { state: "submitted" },
      { state: "refused", reason: "failed" },
    ])

    // 4. Transient null probe from the pinned auth frame (mid-commit) never false-confirms an SPA top shell;
    //    and a re-mounted auth iframe (new frameId, same origin) showing SMS 2FA still settles to delivered_code.
    await resetFramed()
    let pinnedNull = false
    let topSignOut = false
    fake.answer = (msg, doc) => {
      if (msg.type === "db:signin-submit") {
        pinnedNull = true
        topSignOut = true
        return true
      }
      if (msg.type === "db:probe") {
        if (doc === "asc-doc") return { ...NO_FACTS, loginish: true, signOut: topSignOut }
        if (doc === "idmsa-doc") return pinnedNull ? null : { ...NO_FACTS, ...iframeFacts }
        if (doc === "idmsa-remount-doc") return { ...NO_FACTS, mfa: true, code: true, delivered: true }
      }
      return origAnswer(msg, doc)
    }
    const transientRun = agent.handle({ step: "go", request: "req-framed-transient", origin: ASC, login: APPLE_OTP.ref, tab: 1, document: "asc-doc" })
    await new Promise((r) => setTimeout(r, 35))
    // While idmsa-doc is still mounted on IDMSA and transiently returning null, top's signOut must NOT confirm signed_in!
    expect(statusesOf(host, "req-framed-transient")).toEqual([{ state: "submitted" }])
    // Site re-mounts the auth iframe element (frameId 3 removed, frameId 4 mounted with SMS code).
    topSignOut = false
    delete fake.frames["1:3"]
    fake.frames["1:4"] = { url: `${IDMSA}/appleauth/auth/verify/phone`, documentId: "idmsa-remount-doc", parentFrameId: 0 }
    agent.settled(1)
    await transientRun
    expect(statusesOf(host, "req-framed-transient")).toEqual([
      { state: "submitted" },
      { state: "needs_2fa", reason: "delivered_code" },
    ])
  })

  test("burst subframe wakes cannot bypass pollMs on likely confirmation, and mergeAgentFacts is order-independent", async () => {
    const base: AgentFacts = {
      ...NO_FACTS,
      hidden: false,
      code: false,
      delivered: false,
      appPush: false,
      passkey: false,
      notSignIn: false,
    }
    const subLogin: AgentFacts = { ...base, loginForm: true, passwordEmpty: true }
    const subPush: AgentFacts = { ...base, appPush: true, passkey: true }
    expect(mergeAgentFacts(base, [subLogin, subPush])).toEqual(mergeAgentFacts(base, [subPush, subLogin]))
    expect(mergeAgentFacts(base, [subLogin, subPush]).appPush).toBe(true)

    // Burst subframe commits on a new top document must still wait >= pollMs before confirming via `likely`.
    fake.frames = { "1:0": { url: `${SITE}/login`, documentId: "top-burst", parentFrameId: -1 } }
    await autofill.page(pageSender({ documentId: "top-burst" }), "login", ["email", "password"], 1)
    fake.answer = (msg) => {
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["email", "password"] }
      if (msg.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: `${SITE}/home`, documentId: "home-burst", parentFrameId: -1 }
        return true
      }
      if (msg.type === "db:probe") return { ...NO_FACTS }
      return true
    }
    const agent = new AgentLogins(host.host, autofill, { pollMs: 60, stepWatchMs: 500 })
    const running = agent.handle({ step: "go", request: "req-burst", origin: SITE, login: ACCOUNT.ref, tab: 1, document: "top-burst" })
    await new Promise((r) => setTimeout(r, 10))
    // Spam rapid subframe commits and top settled wakes within <25ms (well below pollMs = 60ms):
    for (let i = 0; i < 6; i++) {
      agent.navigated({ tabId: 1, frameId: 9 + i, url: "https://ads.example.net/pixel", transitionType: "auto_subframe" })
      agent.settled(1, 0)
      await new Promise((r) => setTimeout(r, 2))
    }
    expect(statusesOf(host, "req-burst")).toEqual([{ state: "submitted" }])
    await running
    expect(statusesOf(host, "req-burst")).toEqual([{ state: "submitted" }, { state: "signed_in" }])
  })

  test("sibling HTTPS subdomains (Chase & Fidelity) auto-submit for agent: true while PSL public suffixes, HTTP and passive offers refuse", async () => {
    const CHASE_ACCOUNT = { ...ACCOUNTS[0], ref: "chase-1", urls: ["https://chaseonline.chase.com/"] }
    const FIDELITY_ACCOUNT = { ...ACCOUNTS[0], ref: "fid-1", urls: ["https://www.fidelity.com/"] }
    const GH_PAGES_ACCOUNT = { ...ACCOUNTS[0], ref: "ghp-1", urls: ["https://evil.github.io/login"] }
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req: RequestBody) => {
      if (req.type === "list") {
        if (req.origin.includes("chase.com")) return { type: "list", site: "chase.com", accounts: [CHASE_ACCOUNT] }
        if (req.origin.includes("fidelity.com")) return { type: "list", site: "fidelity.com", accounts: [FIDELITY_ACCOUNT] }
        if (req.origin.includes("github.io")) return { type: "list", site: "good.github.io", accounts: [GH_PAGES_ACCOUNT] }
      }
      return send(req as never)
    }) as typeof host.host.send

    Object.assign(chrome.storage, { onChanged: { addListener: () => {} } })
    const providers = new ProviderChain(host.host, new Passkeys(host.host), new SignInWith(host.host))
    const universal = new UniversalSignIn(host.host, autofill, () => false, providers)
    autofill.signedOut = (t, framed, isAgent) => universal.signedOutNow(t, framed, isAgent)

    // 1. Passive Corner Offer on https://secure.chase.com stays quiet (saved URL is https://chaseonline.chase.com/).
    fake.frames = { "1:0": { url: "https://secure.chase.com/web/auth/dashboard", documentId: "chase-doc", parentFrameId: -1 } }
    await autofill.page(
      pageSender({ url: "https://secure.chase.com/web/auth/dashboard", origin: "https://secure.chase.com", documentId: "chase-doc" }),
      "login",
      ["username", "password"],
      1,
    )
    await universal.check(pageSender({ url: "https://secure.chase.com/web/auth/dashboard", origin: "https://secure.chase.com", documentId: "chase-doc" }))
    expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toEqual([])

    // Non-agent popupFill on sibling subdomain only fills (no db:signin-submit).
    const nonAgentPick = await autofill.popupFill(1, CHASE_ACCOUNT.ref)
    expect(nonAgentPick.ok).toBe(true)
    expect(nonAgentPick.ok && nonAgentPick.submitted).toBeUndefined()
    expect(fake.delivered.filter((d) => d.message.type === "db:signin-submit")).toEqual([])

    // 2. Human-approved `browser-fill` (`AgentLogins.go`) on https://secure.chase.com auto-submits and reaches signed_in!
    fake.answer = (msg) => {
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["username", "password"] }
      if (msg.type === "db:auth-probe") return AUTH_SIGNED_OUT
      if (msg.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: "https://secure.chase.com/web/auth/accounts", documentId: "chase-home", parentFrameId: -1 }
        return true
      }
      if (msg.type === "db:probe") {
        return fake.frames["1:0"]?.documentId === "chase-home" ? { ...NO_FACTS, signOut: true } : { ...NO_FACTS, loginForm: true }
      }
      return true
    }
    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 300 })
    await agent.handle({
      step: "go",
      request: "req-chase",
      origin: "https://secure.chase.com",
      login: CHASE_ACCOUNT.ref,
      tab: 1,
      document: "chase-doc",
    })
    expect(statusesOf(host, "req-chase")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // 2b. Chase same-site `#logonbox` subframe (`https://secure05ea.chase.com`) under `https://secure.chase.com` top also auto-submits for `agent: true`.
    autofill.forgetTab(1)
    const BOX = { left: 80, top: 80, right: 380, bottom: 132 }
    fake.frames = {
      "1:0": { url: "https://secure.chase.com/web/auth/dashboard", documentId: "chase-framed-top", parentFrameId: -1 },
      "1:3": { url: "https://secure05ea.chase.com/web/auth/logonbox", documentId: "chase-logonbox", parentFrameId: 0 },
    }
    await autofill.page(
      pageSender({
        frameId: 3,
        url: "https://secure05ea.chase.com/web/auth/logonbox",
        origin: "https://secure05ea.chase.com",
        documentId: "chase-logonbox",
      }),
      "login",
      ["username", "password"],
      1,
    )
    fake.fillAck = () => ({ filled: ["username", "password"], box: BOX })
    fake.answer = (msg) => {
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["username", "password"], boxes: [BOX] }
      if (msg.type === "db:approved" || msg.type === "db:frame-child") return { boxes: [BOX] }
      if (msg.type === "db:auth-probe") return { ...AUTH_SIGNED_OUT, loginForm: false }
      if (msg.type === "db:signin-submit") {
        delete fake.frames["1:3"]
        fake.frames["1:0"] = { url: "https://secure.chase.com/web/auth/accounts", documentId: "chase-framed-home", parentFrameId: -1 }
        return true
      }
      if (msg.type === "db:probe") {
        return fake.frames["1:0"]?.documentId === "chase-framed-home" ? { ...NO_FACTS, signOut: true } : { ...NO_FACTS, loginForm: true }
      }
      return true
    }
    await agent.handle({
      step: "go",
      request: "req-chase-framed",
      origin: "https://secure.chase.com",
      login: CHASE_ACCOUNT.ref,
      tab: 1,
      document: "chase-framed-top",
    })
    expect(statusesOf(host, "req-chase-framed")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // 3. Fidelity (`https://www.fidelity.com/` saved -> `https://digital.fidelity.com` login page) also auto-submits!
    autofill.forgetTab(1)
    fake.frames = {
      "1:0": {
        url: "https://digital.fidelity.com/prgw/digital/login/full-page",
        documentId: "fid-doc",
        parentFrameId: -1,
      },
    }
    await autofill.page(
      pageSender({
        url: "https://digital.fidelity.com/prgw/digital/login/full-page",
        origin: "https://digital.fidelity.com",
        documentId: "fid-doc",
      }),
      "login",
      ["username", "password"],
      1,
    )
    fake.answer = (msg) => {
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["username", "password"] }
      if (msg.type === "db:auth-probe") return AUTH_SIGNED_OUT
      if (msg.type === "db:signin-submit") {
        fake.frames["1:0"] = { url: "https://digital.fidelity.com/ftgw/digital/portfolio", documentId: "fid-home", parentFrameId: -1 }
        return true
      }
      if (msg.type === "db:probe") {
        return fake.frames["1:0"]?.documentId === "fid-home" ? { ...NO_FACTS, signOut: true } : { ...NO_FACTS, loginForm: true }
      }
      return true
    }
    await agent.handle({
      step: "go",
      request: "req-fidelity",
      origin: "https://digital.fidelity.com",
      login: FIDELITY_ACCOUNT.ref,
      tab: 1,
      document: "fid-doc",
    })
    expect(statusesOf(host, "req-fidelity")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // 4. Multi-tenant PSL public suffix (`evil.github.io` saved -> `good.github.io` tab) refuses with origin_mismatch and zero fills.
    autofill.forgetTab(1)
    fake.frames = { "1:0": { url: "https://good.github.io/login", documentId: "ghp-doc", parentFrameId: -1 } }
    await autofill.page(
      pageSender({ url: "https://good.github.io/login", origin: "https://good.github.io", documentId: "ghp-doc" }),
      "login",
      ["username", "password"],
      1,
    )
    const fillsBefore = host.requests.filter((r) => r.type === "fill").length
    await agent.handle({
      step: "go",
      request: "req-ghp",
      origin: "https://good.github.io",
      login: GH_PAGES_ACCOUNT.ref,
      tab: 1,
      document: "ghp-doc",
    })
    expect(statusesOf(host, "req-ghp")).toEqual([{ state: "refused", reason: "origin_mismatch" }])
    expect(host.requests.filter((r) => r.type === "fill").length).toBe(fillsBefore)
  })

  test("Amex homepage remembered-username login under My Account nav auto-submits for agent: true while passive offer and re-auth/shell/notSignIn blocks stay conservative", async () => {
    const AMEX_ORIGIN = "https://www.americanexpress.com"
    const AMEX_ACCOUNT = { ...ACCOUNTS[0], ref: "amex-1", urls: [`${AMEX_ORIGIN}/`] }
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req) =>
      req.type === "list" ? { type: "list", site: "americanexpress.com", accounts: [AMEX_ACCOUNT] } : send(req as never)) as typeof host.host.send

    Object.assign(chrome.storage, { onChanged: { addListener: () => {} } })
    const providers = new ProviderChain(host.host, new Passkeys(host.host), new SignInWith(host.host))
    const universal = new UniversalSignIn(host.host, autofill, () => false, providers)
    autofill.signedOut = (t, framed, isAgent) => universal.signedOutNow(t, framed, isAgent)

    const beforeUrl = location.href
    let liveScan = scanPage()
    const domState: PageState = {
      targets: () => liveScan.fields,
      form: () => 1,
      kind: () => liveScan.kind,
      rescan: () => {
        liveScan = scanPage()
      },
      formFields: () => [],
      formsForm: () => 0,
    }

    try {
      ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(`${AMEX_ORIGIN}/`)
      document.title = "American Express Credit Cards, Rewards & Banking"
      document.body.innerHTML = `
        <header><nav><a href="/en-us/account/login">My Account</a></nav></header>
        <main>
          <form method="post" action="/en-us/account/login">
            <h2>Log In</h2>
            <label for="eliloUserID">User ID</label>
            <input id="eliloUserID" name="eliloUserID" autocomplete="username" value="kit****">
            <label for="eliloPassword">Password</label>
            <input id="eliloPassword" name="eliloPassword" type="password" value="">
            <button type="submit">Log In</button>
          </form>
        </main>
      `
      liveScan = scanPage()
      expect(liveScan.kind).toBe("login")

      fake.frames = { "1:0": { url: `${AMEX_ORIGIN}/`, documentId: "amex-home-login", parentFrameId: -1 } }
      // Even if a prior sign-in on this origin set UniversalSignIn's 5-min passive cooldown,
      // passive check stays quiet while explicit human-approved browser-fill still auto-submits.
      await universal.signedIn(1)

      let signedIn = false
      fake.answer = (msg) => {
        if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["username", "password"] }
        if (msg.type === "db:auth-probe") return probeDomAuth(domState, msg.fresh === true, msg.agent === true)
        if (msg.type === "db:signin-submit") {
          signedIn = true
          fake.frames["1:0"] = { url: `${AMEX_ORIGIN}/dashboard`, documentId: "amex-dash", parentFrameId: -1 }
          return true
        }
        if (msg.type === "db:probe") {
          return signedIn ? { ...NO_FACTS, signOut: true } : agentFacts(liveScan.kind, liveScan.fields, AMEX_ACCOUNT.username)
        }
        return true
      }

      const amexSender = pageSender({ url: `${AMEX_ORIGIN}/`, origin: AMEX_ORIGIN, documentId: "amex-home-login" })
      await autofill.page(amexSender, "login", ["username", "password"], 1)

      // Passive Corner Offer stays quiet (`accountMenu: true` without `agent: true`).
      await universal.check(amexSender)
      expect(fake.delivered.filter((d) => d.message.type === "db:signin-offer")).toEqual([])

      // Human-approved `browser-fill` auto-submits and reaches `signed_in`!
      const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 300 })
      await agent.handle({
        step: "go",
        request: "req-amex",
        origin: AMEX_ORIGIN,
        login: AMEX_ACCOUNT.ref,
        tab: 1,
        document: "amex-home-login",
      })
      expect(statusesOf(host, "req-amex")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

      // Signed-in `shellMenu` ("Profile menu") beside a password/username re-auth form never auto-submits.
      signedIn = false
      autofill.forgetTab(1)
      fake.frames = { "1:0": { url: `${AMEX_ORIGIN}/settings`, documentId: "amex-shell", parentFrameId: -1 } }
      ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(`${AMEX_ORIGIN}/settings`)
      document.body.innerHTML = `
        <header><button type="button">Profile menu</button></header>
        <main>
          <form method="post" action="/settings">
            <label for="u">User ID</label><input id="u" autocomplete="username" value="kit****">
            <label for="p">Password</label><input id="p" type="password" value="">
            <button type="submit">Log In</button>
          </form>
        </main>
      `
      liveScan = scanPage()
      await autofill.page(
        pageSender({ url: `${AMEX_ORIGIN}/settings`, origin: AMEX_ORIGIN, documentId: "amex-shell" }),
        "login",
        ["username", "password"],
        1,
      )
      await agent.handle({
        step: "go",
        request: "req-amex-shell",
        origin: AMEX_ORIGIN,
        login: AMEX_ACCOUNT.ref,
        tab: 1,
        document: "amex-shell",
      })
      expect(statusesOf(host, "req-amex-shell")).toEqual([{ state: "filled" }])
    } finally {
      document.body.innerHTML = ""
      document.title = ""
      ;(window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(beforeUrl)
    }
  })

  test("background tab preflight handles document.hidden uncertainty, focus opens tab without filling, and go auto-focuses the existing tab", async () => {
    // 1. Preflight on a background email-entry chooser where `document.hidden` marked `auth.uncertain = true`:
    //    classifies as `hidden` (eligible when sole candidate), while still rejecting background provider-only & 403 tabs.
    fake.tabs = {
      1: { active: false, windowId: 7 },
      2: { active: false, windowId: 7 },
      3: { active: false, windowId: 8 },
    }
    fake.windows = { 7: { state: "minimized", focused: false }, 8: { state: "normal", focused: false } }
    fake.frames = {
      "1:0": { url: `${SITE}/login`, documentId: "doc-bg-entry", parentFrameId: -1 },
      "2:0": { url: `${SITE}/login`, documentId: "doc-bg-provider", parentFrameId: -1 },
      "3:0": { url: `${SITE}/signin`, documentId: "doc-bg-403", parentFrameId: -1 },
    }
    fake.answer = (msg, doc) => {
      if (msg.type === "db:auth-probe") {
        if (doc === "doc-bg-entry") {
          return {
            ...AUTH_NO_LOGIN,
            loginRoute: true,
            entry: true,
            action: "act-email",
            uncertain: true, // set by content script because document.hidden === true
          }
        }
        if (doc === "doc-bg-provider") {
          return {
            ...AUTH_NO_LOGIN,
            loginRoute: true,
            entry: true,
            providerOnly: true,
            uncertain: true,
          }
        }
        return { ...AUTH_NO_LOGIN, loginRoute: true, uncertain: true }
      }
      if (msg.type === "db:probe") return { ...NO_FACTS, loginish: true, hidden: true }
      return true
    }

    const agent = new AgentLogins(host.host, autofill, { pollMs: 10, stepWatchMs: 300, focusWaitMs: 80 })
    await agent.handle({ step: "preflight", request: "req-bg-pre", origin: SITE, conn: 12 })
    expect(reportsOf(host, "req-bg-pre")).toEqual([
      {
        kind: "candidates",
        conn: 12,
        candidates: [
          { tab: 1, document: "doc-bg-entry", state: "hidden" },
          { tab: 2, document: "doc-bg-provider", state: "no_sign_in" },
          { tab: 3, document: "doc-bg-403", state: "no_sign_in" },
        ],
      },
    ])

    // 2. `focus` (`Open tab` on Deadbolt's floating card) unminimizes + focuses window 7 and activates tab 1
    //    without creating tabs, filling credentials, or emitting status reports; and ignores off-origin or incognito tabs.
    fake.tabs[4] = { active: false, windowId: 8, incognito: true }
    fake.frames["4:0"] = { url: `${SITE}/login`, documentId: "doc-incog", parentFrameId: -1 }
    fake.tabs[5] = { active: false, windowId: 8 }
    fake.frames["5:0"] = { url: "https://other.example/login", documentId: "doc-off", parentFrameId: -1 }

    await agent.handle({ step: "focus", request: "req-focus-ignore-1", origin: SITE, tab: 4, document: "doc-incog" })
    await agent.handle({ step: "focus", request: "req-focus-ignore-2", origin: SITE, tab: 5, document: "doc-off" })
    expect(fake.updatedTabs).toEqual([])
    expect(fake.updatedWindows).toEqual([])

    await agent.handle({ step: "focus", request: "req-focus-ok", origin: SITE, tab: 1, document: "doc-bg-entry" })
    expect(fake.updatedWindows).toEqual([{ windowId: 7, update: { focused: true, state: "normal" } }])
    expect(fake.updatedTabs).toEqual([{ tabId: 1, update: { active: true } }])
    expect(fake.tabs[1].active).toBe(true)
    expect(fake.windows[7]).toEqual({ state: "normal", focused: true })
    expect(fake.opened).toEqual([])
    expect(host.requests.filter((r) => r.type === "fill")).toEqual([])
    expect(reportsOf(host, "req-focus-ok")).toEqual([])

    // 3. Auto-focus on `go`: tab 2 starts inactive (`active: false`) in a background window, with `document.hidden`
    //    clearing one tick after `tabs.update({ active: true })`. `go` focuses the existing tab ID and signs in!
    fake.updatedWindows = []
    fake.updatedTabs = []
    fake.tabs = {
      1: { active: true, windowId: 7 },
      2: { active: false, windowId: 7 },
    }
    fake.windows = { 7: { state: "normal", focused: false } }
    fake.frames = {
      "1:0": { url: "https://other.example/", documentId: "other-doc", parentFrameId: -1 },
      "2:0": { url: `${SITE}/login`, documentId: "bg-login-doc", parentFrameId: -1 },
    }
    let hiddenReadsAfterActivate = 0
    fake.answer = async (msg, doc) => {
      if (msg.type === "db:report" && doc === "bg-login-doc") {
        await autofill.page(
          pageSender({
            tab: { id: 2, incognito: false } as chrome.tabs.Tab,
            url: `${SITE}/login`,
            origin: SITE,
            documentId: "bg-login-doc",
          }),
          "login",
          ["email", "password"],
          1,
        )
        return true
      }
      if (msg.type === "db:auth-probe") {
        return { ...AUTH_SIGNED_OUT, uncertain: !fake.tabs[2].active }
      }
      if (msg.type === "db:approve") return { approval: `ok-${msg.form}`, roles: ["email", "password"] }
      if (msg.type === "db:signin-submit") {
        fake.frames["2:0"] = { url: `${SITE}/dashboard`, documentId: "bg-signed-in", parentFrameId: -1 }
        return true
      }
      if (msg.type === "db:probe") {
        if (doc === "bg-signed-in") return { ...NO_FACTS, signOut: true, account: true }
        // Simulate Chromium taking one short tick after tab activation before `document.hidden` flips to false.
        const stillHidden = !fake.tabs[2].active || hiddenReadsAfterActivate++ < 1
        return { ...NO_FACTS, loginForm: true, loginish: true, hidden: stillHidden }
      }
      return true
    }

    await agent.handle({ step: "go", request: "req-bg-go", origin: SITE, login: ACCOUNT.ref, tab: 2, document: "bg-login-doc" })
    expect(fake.updatedWindows).toEqual([{ windowId: 7, update: { focused: true } }])
    expect(fake.updatedTabs).toEqual([{ tabId: 2, update: { active: true } }])
    expect(fake.tabs[2].active).toBe(true)
    expect(fake.opened).toEqual([])
    expect(statusesOf(host, "req-bg-go")).toEqual([{ state: "submitted" }, { state: "signed_in" }])

    // 4. If a background tab navigated off-origin before `go`, it refuses `origin_mismatch` WITHOUT focusing it.
    fake.updatedWindows = []
    fake.updatedTabs = []
    fake.tabs[2].active = false
    fake.frames["2:0"] = { url: "https://evil.example/login", documentId: "evil-doc", parentFrameId: -1 }
    await agent.handle({ step: "go", request: "req-bg-moved", origin: SITE, login: ACCOUNT.ref, tab: 2, document: "bg-login-doc" })
    expect(statusesOf(host, "req-bg-moved")).toEqual([{ state: "refused", reason: "origin_mismatch" }])
    expect(fake.updatedTabs).toEqual([])
    expect(fake.updatedWindows).toEqual([])

    // 5. If `document.hidden` never clears within `focusWaitMs` (e.g. window remains occluded/hidden), refuses `tab_hidden`.
    fake.tabs[2].active = false
    fake.frames["2:0"] = { url: `${SITE}/login`, documentId: "stuck-hidden-doc", parentFrameId: -1 }
    fake.answer = async (msg, doc) => {
      if (msg.type === "db:report" && doc === "stuck-hidden-doc") {
        await autofill.page(
          pageSender({
            tab: { id: 2, incognito: false } as chrome.tabs.Tab,
            url: `${SITE}/login`,
            origin: SITE,
            documentId: "stuck-hidden-doc",
          }),
          "login",
          ["email", "password"],
          1,
        )
        return true
      }
      if (msg.type === "db:probe") return { ...NO_FACTS, loginForm: true, loginish: true, hidden: true }
      return AUTH_SIGNED_OUT
    }
    await agent.handle({ step: "go", request: "req-stuck-hidden", origin: SITE, login: ACCOUNT.ref, tab: 2, document: "stuck-hidden-doc" })
    expect(statusesOf(host, "req-stuck-hidden")).toEqual([{ state: "refused", reason: "tab_hidden" }])
  })
})

describe("content agentFacts and H2/H4 fill guards", () => {
  test("agentFacts flags SMS/app-push/wire-transfer forms while ignoring marketing or dashboard 'Payments' headings", () => {
    // Bank login page with a marketing "Payments" heading outside the login <form> -> NOT notSignIn!
    document.title = "Acme Bank — Sign in"
    document.body.innerHTML = `
      <aside><h2>Fast international payments & transfers</h2></aside>
      <main>
        <form>
          <h1>Sign in</h1>
          <label for="u">Username</label><input id="u" name="username" autocomplete="username">
          <label for="p">Password</label><input id="p" type="password" name="password" autocomplete="current-password">
          <button type="submit">Sign in</button>
        </form>
      </main>
    `
    const bankLogin = scanPage()
    const bankLoginFacts = agentFacts(bankLogin.kind, bankLogin.fields, "alex@example.com")
    expect(bankLoginFacts.loginForm).toBe(true)
    expect(bankLoginFacts.notSignIn).toBe(false)

    // Signed-in bank dashboard with "Recent payments" heading and no login fields -> NOT notSignIn!
    document.title = "Acme Bank — Dashboard"
    document.body.innerHTML = `
      <header><button type="button">Sign out</button></header>
      <main><h1>Recent payments</h1><p>Transfer history</p></main>
    `
    const dash = scanPage()
    const dashFacts = agentFacts(dash.kind, dash.fields, "alex@example.com")
    expect(dashFacts.signOut).toBe(true)
    expect(dashFacts.notSignIn).toBe(false)

    // Push page with "Not you? Sign out" link still flags appPush: true!
    document.title = "Approve sign-in"
    document.body.innerHTML = `
      <header><a href="/logout">Sign out</a></header>
      <main>
        <h1>Check your Acme app</h1>
        <p>We sent a push notification to your phone for alex@example.com. Waiting for your approval…</p>
      </main>
    `
    const pushFacts = agentFacts(null, [], "alex@example.com")
    expect(pushFacts.appPush).toBe(true)

    // Actual wire-transfer confirmation form -> notSignIn: true!
    document.title = "Acme Bank"
    document.body.innerHTML = `
      <main>
        <form>
          <h2>Confirm wire transfer</h2>
          <input type="password" name="password" autocomplete="current-password">
          <button type="submit">Transfer $5,000</button>
        </form>
      </main>
    `
    const wire = scanPage()
    const wireFacts = agentFacts(wire.kind, wire.fields, "alex@example.com")
    expect(wireFacts.notSignIn).toBe(true)
  })

  test("H4: person-driven automatic fill is untouched, while agent fill blocks masked-phone OTP and allows account-chip TOTP", async () => {
    resetFillState()
    const makeHost = (getForm: () => number | null, getTargets: () => ReturnType<typeof scanPage>["fields"], rescan: () => void): FillHost => ({
      state: () =>
        ({
          form: getForm,
          targets: getTargets,
          rescan,
          formFields: () => [],
          formsForm: () => null,
        }) as unknown as ReturnType<FillHost["state"]>,
      mode: () => "accounts",
      isTop: true,
      host: () => null,
      closeMenu: () => {},
      clearGesture: () => {},
      pillSettled: async () => {},
      filling: () => {},
      ownPill: () => null,
      openPill: () => {},
    })

    // 1. Google-style authenticator step showing the user's email chip (`@` in text, no `values.username` on code-only step):
    // BOTH person-driven (`agent` omitted) AND agent-driven (`agent: true, account: "alex@example.com"`) MUST fill TOTP!
    document.body.innerHTML = `
      <main>
        <div data-profile-identifier>alex@example.com</div>
        <p>alex@example.com</p>
        <form>
          <label for="totp">Enter the code from your authenticator app</label>
          <input id="totp" name="totpPin" autocomplete="one-time-code">
        </form>
      </main>
    `
    let scan = scanPage()
    expect(scan.fields.map((f) => f.role)).toEqual(["otp"])
    const totpInput = document.querySelector<HTMLInputElement>("#totp")!
    document.elementFromPoint = () => totpInput
    document.elementsFromPoint = () => [totpInput]

    const personApproval = approvals.grant(10, scan.fields)
    const personAck = await applyFill(
      makeHost(() => 10, () => scan.fields, () => void (scan = scanPage())),
      { type: "db:fill", form: 10, approval: personApproval, automatic: true, values: { totp: "123456" } },
    )
    expect(personAck.filled).toEqual(["otp"])
    expect(totpInput.value).toBe("123456")

    totpInput.value = ""
    const agentTotpApproval = approvals.grant(11, scan.fields)
    const agentTotpAck = await applyFill(
      makeHost(() => 11, () => scan.fields, () => void (scan = scanPage())),
      {
        type: "db:fill",
        form: 11,
        approval: agentTotpApproval,
        automatic: true,
        agent: true,
        account: "alex@example.com",
        values: { totp: "654321" },
      },
    )
    expect(agentTotpAck.filled).toEqual(["otp"])
    expect(totpInput.value).toBe("654321")

    // 2. Masked-phone code box (`••• 4829`, which `heldCode` does NOT strip so `scan.fields` HAS `role: "otp"`!):
    // `agent: true` MUST strip `otp` via `deliveredCode` and write nothing!
    document.body.innerHTML = `
      <main>
        <form>
          <label for="masked">Enter verification code for •••• 4829</label>
          <input id="masked" name="code" autocomplete="one-time-code">
        </form>
      </main>
    `
    scan = scanPage()
    expect(scan.fields.map((f) => f.role)).toEqual(["otp"])
    const maskedInput = document.querySelector<HTMLInputElement>("#masked")!
    document.elementFromPoint = () => maskedInput
    document.elementsFromPoint = () => [maskedInput]
    const maskedApproval = approvals.grant(12, scan.fields)
    const maskedAck = await applyFill(
      makeHost(() => 12, () => scan.fields, () => void (scan = scanPage())),
      {
        type: "db:fill",
        form: 12,
        approval: maskedApproval,
        automatic: true,
        agent: true,
        account: "alex@example.com",
        values: { totp: "999999" },
      },
    )
    expect(maskedAck.filled).toEqual([])
    expect(maskedInput.value).toBe("")
  })
})