import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { SIGNIN_SETTING, type AuthReport } from "../src/auth-state"
import { AgentLogins } from "../src/bg/agent"
import { Autofill } from "../src/bg/autofill"
import { approvals } from "../src/content/approvals"
import { scanPage } from "../src/content/detect"
import { applyFill, resetFillState, type FillHost } from "../src/content/inline/fill"
import { agentFacts } from "../src/content/outcome"
import type { AgentFacts } from "../src/messages"
import { parseHostMessage, type LoginReport } from "../src/protocol"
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