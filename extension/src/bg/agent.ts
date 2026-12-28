// Agent-triggered browser sign-in (`deadbolt browser-fill`, docs/browser-fill.md).
//
// Phase 1 (`preflight`): inspect open non-incognito tabs on the exact origin in
// parallel and report value-free candidate states (`ready`, `hidden`,
// `signed_in`, `no_sign_in`, `sign_in_off`) so the daemon only asks the person
// when one visible signed-out tab exists across all enrolled browser profiles.
//
// Phase 2 (`go`): after single-use approval on Deadbolt's card (+ Touch ID),
// re-verify tab visibility, `documentId`, `origin`, `signInAllowed`, and
// `!notSignIn`, run `autofill.popupFill` pinned to `{ origin, documentId, agent: true }`,
// and stream value-free `FillState` / `FillReason` reports back to the daemon.

import { authState, signInEnabled, type AuthReport } from "../auth-state"
import type { AgentFacts } from "../messages"
import type { BrowserLogin, CandidateState, FieldRules, FillReason, FillState, LoginCandidate } from "../protocol"
import { diag } from "./diag"
import type { DiagReason } from "../protocol"
import type { Autofill } from "./autofill"
import type { VaultBackend } from "./backend"
import { SESSION_TTL_MS, userNavigation } from "./flow"
import { refreshReports, sendToFrame, topTarget, type FrameTarget } from "./frames"
import { unreachableTab } from "./reinject"
import { cleanFacts, judge } from "./outcome"
import { fillableOrigin, loginFrameChain, siteOf } from "./site"

const MAX_CANDIDATES = 16
const MAX_LOGIN_SUBFRAMES = 4
const MAX_FRAME_DEPTH = 8
const DEFAULT_POLL_MS = 400
const DEFAULT_STEP_WATCH_MS = 30_000
const DEFAULT_FAILED_SETTLE_MS = 1_200
const DEFAULT_FOCUS_WAIT_MS = 1_500

type ProbeMode =
  | "auto"
  | { kind: "top" }
  | { kind: "frame"; frameId: number; origin: string; topDocumentId: string }

export interface AgentOptions {
  hasPasskeyPrompt?: (tabId: number) => boolean
  providerChainActive?: (tabId: number) => boolean
  onIdle?: () => void
  pollMs?: number
  stepWatchMs?: number
  sessionTtlMs?: number
  failedSettleMs?: number
  focusWaitMs?: number
}

interface Flight {
  request: string
  tabId: number
  pinnedFrameId?: number
  cancelled: boolean
  closed: boolean
  userMoved: boolean
  signedInEvent: boolean
  report?: (state: FillState, reason?: FillReason) => Promise<void>
  wake?: () => void
}

export function cleanAgentFacts(raw: unknown): AgentFacts | null {
  const base = cleanFacts(raw)
  if (!base) return null
  const r = raw as Record<string, unknown>
  return {
    ...base,
    hidden: r.hidden === true,
    code: r.code === true,
    delivered: r.delivered === true,
    appPush: r.appPush === true,
    passkey: r.passkey === true,
    notSignIn: r.notSignIn === true,
  }
}

export function mergeAgentFacts(top: AgentFacts, subs: readonly AgentFacts[]): AgentFacts {
  if (!subs.length) return top
  const subLoginForm = subs.some((s) => s.loginForm)
  const subPasswordEmpty = subs.some((s) => s.loginForm && s.passwordEmpty)
  const subCode = subs.some((s) => s.code)
  const subDelivered = subs.some((s) => s.code && s.delivered)
  const subAppPush = subs.some((s) => s.appPush)
  const subPasskey = subs.some((s) => s.passkey)
  return {
    loginForm: top.loginForm || subLoginForm,
    passwordEmpty: top.loginForm ? top.passwordEmpty : subPasswordEmpty,
    mfa: top.mfa || subs.some((s) => s.mfa),
    error: top.error || subs.some((s) => s.error),
    challenge: top.challenge || subs.some((s) => s.challenge),
    // Signed-in confirmation (`account` / `signOut`) comes only from the top page, never an auth iframe's chip or link.
    account: top.account,
    signOut: top.signOut,
    loginish: top.loginish || subs.some((s) => s.loginish),
    hidden: top.hidden,
    code: top.code || subCode,
    delivered: (top.code && top.delivered) || subDelivered,
    appPush: top.appPush || (!top.loginForm && subAppPush),
    passkey: top.passkey || (!top.loginForm && subPasskey),
    notSignIn: top.notSignIn || subs.some((s) => s.notSignIn),
  }
}

interface RawFrame {
  frameId: number
  parentFrameId: number
  url: string
  documentId?: string
  errorOccurred?: boolean
}

function verifiedSubframe(
  tabId: number,
  frameId: number,
  byId: ReadonlyMap<number, RawFrame>,
  topDocumentId: string,
): FrameTarget | null {
  if (frameId === 0) return null
  const leaf = byId.get(frameId)
  if (!leaf?.documentId || leaf.errorOccurred) return null
  const seen = new Set<number>()
  const urls: URL[] = []
  let leafOrigin = ""
  for (let id: number | undefined = frameId; ; id = byId.get(id)?.parentFrameId) {
    const info = id === undefined ? undefined : byId.get(id)
    if (id === undefined || seen.has(id) || !info?.documentId || urls.length > MAX_FRAME_DEPTH) return null
    if (id !== 0 && info.errorOccurred) return null
    if (id === 0 && info.documentId !== topDocumentId) return null
    seen.add(id)
    let u: URL
    try {
      u = new URL(info.url)
      if (!fillableOrigin(u)) return null
    } catch {
      return null
    }
    if (urls.length === 0) leafOrigin = u.origin
    urls.push(u)
    if (id === 0) break
  }
  return loginFrameChain(urls) ? { tabId, frameId, documentId: leaf.documentId, origin: leafOrigin } : null
}

function discoverLoginFrames(
  top: FrameTarget,
  frames: readonly RawFrame[],
  preferred?: ReadonlySet<number>,
): FrameTarget[] {
  const byId = new Map(frames.map((f) => [f.frameId, f]))
  const all: FrameTarget[] = []
  for (const frame of frames) {
    if (frame.frameId === 0) continue
    const verified = verifiedSubframe(top.tabId, frame.frameId, byId, top.documentId)
    if (verified) all.push(verified)
  }
  if (preferred?.size) {
    all.sort((a, b) => Number(preferred.has(b.frameId)) - Number(preferred.has(a.frameId)))
  }
  return all.slice(0, MAX_LOGIN_SUBFRAMES)
}

async function probeTab(
  top: FrameTarget,
  opts: { username?: string; shell?: boolean; mode?: ProbeMode; preferred?: ReadonlySet<number> } = {},
): Promise<AgentFacts | null> {
  const mode = opts.mode ?? "auto"
  const topFacts = cleanAgentFacts(
    await sendToFrame(top, {
      type: "db:probe",
      ...(opts.username ? { username: opts.username } : {}),
      ...(opts.shell ? { shell: true as const } : {}),
      agent: true,
    }),
  )
  if (!topFacts) return null
  if (mode !== "auto" && mode.kind === "top") return topFacts

  const subMsg = {
    type: "db:probe" as const,
    ...(opts.username ? { username: opts.username } : {}),
    agent: true as const,
  }

  const frames = (await chrome.webNavigation.getAllFrames({ tabId: top.tabId }).catch(() => null)) as RawFrame[] | null
  if (!frames) return topFacts

  if (mode !== "auto" && mode.kind === "frame" && top.documentId === mode.topDocumentId) {
    const byId = new Map(frames.map((f) => [f.frameId, f]))
    const pinned = verifiedSubframe(top.tabId, mode.frameId, byId, top.documentId)
    if (pinned && pinned.origin === mode.origin) {
      const sub = cleanAgentFacts(await sendToFrame(pinned, subMsg))
      // If the pinned auth frame is still mounted on `mode.origin` but mid-commit / loading its script,
      // skip judging this tick rather than evaluating the top shell in isolation.
      return sub ? mergeAgentFacts(topFacts, [sub]) : null
    }
  }

  if (topFacts.loginForm || topFacts.signOut) return topFacts
  const subs = discoverLoginFrames(top, frames, opts.preferred)
  if (!subs.length) return topFacts
  const subFacts = (await Promise.all(subs.map((s) => sendToFrame(s, subMsg).then(cleanAgentFacts)))).filter(
    (f): f is AgentFacts => f !== null,
  )
  return mergeAgentFacts(topFacts, subFacts)
}

async function windowVisible(windowId: number | undefined): Promise<boolean> {
  if (windowId === undefined || !chrome.windows?.get) return true
  const win = await chrome.windows.get(windowId).catch(() => null)
  return win !== null && win.state !== "minimized"
}

async function focusTab(tabId: number, windowId: number | undefined): Promise<void> {
  if (windowId !== undefined && chrome.windows?.update) {
    const win = chrome.windows.get ? await chrome.windows.get(windowId).catch(() => null) : null
    await chrome.windows
      .update(windowId, {
        focused: true,
        ...(win?.state === "minimized" ? { state: "normal" } : {}),
      })
      .catch(() => null)
  }
  if (chrome.tabs?.update) {
    await chrome.tabs.update(tabId, { active: true }).catch(() => null)
  }
}

const STATE_PRIORITY: Record<CandidateState, number> = {
  ready: 0,
  sign_in_off: 1,
  hidden: 2,
  signed_in: 3,
  no_sign_in: 4,
}

export class AgentLogins {
  private flights = new Map<string, Flight>()
  private tabFlights = new Map<number, Flight>()
  private preflighting = 0
  private readonly pollMs: number
  private readonly stepWatchMs: number
  private readonly sessionTtlMs: number
  private readonly failedSettleMs: number
  private readonly focusWaitMs: number

  constructor(
    private readonly host: VaultBackend,
    private readonly autofill: Autofill,
    private readonly opts: AgentOptions = {},
  ) {
    this.pollMs = opts.pollMs ?? DEFAULT_POLL_MS
    this.stepWatchMs = opts.stepWatchMs ?? DEFAULT_STEP_WATCH_MS
    this.sessionTtlMs = opts.sessionTtlMs ?? SESSION_TTL_MS
    this.failedSettleMs = opts.failedSettleMs ?? DEFAULT_FAILED_SETTLE_MS
    this.focusWaitMs = opts.focusWaitMs ?? DEFAULT_FOCUS_WAIT_MS
  }

  busy(): boolean {
    return this.preflighting > 0 || this.flights.size > 0
  }

  async handle(login: BrowserLogin): Promise<void> {
    if (!this.host.capabilities.includes("agent-login")) return
    switch (login.step) {
      case "password-probe":
        return this.preflight(login.request, login.origin, login.conn, true)
      case "password-prepare":
      case "password-fill":
        return this.password(login)
      case "preflight":
        return this.preflight(login.request, login.origin, login.conn)
      case "focus":
        return this.focus(login)
      case "go":
        return this.go(login)
      case "cancel":
        return this.cancel(login.request)
    }
  }

  private async focus(login: Extract<BrowserLogin, { step: "focus" }>): Promise<void> {
    const tabInfo = await chrome.tabs.get(login.tab).catch(() => null)
    if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito) return
    const { target: top } = await topTarget(login.tab)
    if (!top || top.origin !== login.origin || top.documentId !== login.document) return
    await focusTab(login.tab, tabInfo.windowId)
  }

  cancel(request: string): void {
    const flight = this.flights.get(request)
    if (!flight) return
    flight.cancelled = true
    flight.wake?.()
    // Only stop the tab's automatic session if this flight still owns the tab.
    if (this.tabFlights.get(flight.tabId) === flight) {
      this.tabFlights.delete(flight.tabId)
      void this.autofill.stopAutomatic(flight.tabId)
    }
  }

  settled(tabId: number, frameId = 0): void {
    const flight = this.tabFlights.get(tabId)
    if (!flight) return
    if (frameId === 0 || flight.pinnedFrameId === undefined || frameId === flight.pinnedFrameId) {
      flight.wake?.()
    }
  }

  signedIn(tabId: number): void {
    const flight = this.tabFlights.get(tabId)
    if (flight) {
      flight.signedInEvent = true
      flight.wake?.()
    }
  }

  navigated(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }): void {
    const flight = this.tabFlights.get(d.tabId)
    if (!flight) return
    if (d.frameId !== 0) {
      if (flight.pinnedFrameId !== undefined && d.frameId === flight.pinnedFrameId) {
        flight.wake?.()
      }
      return
    }
    // A page's own `location.reload()` has no address-bar or back/forward qualifier.
    const pageReload =
      d.transitionType === "reload" &&
      !d.transitionQualifiers?.includes("from_address_bar") &&
      !d.transitionQualifiers?.includes("forward_back")
    if (!pageReload && userNavigation(d)) flight.userMoved = true
    flight.wake?.()
  }

  closed(tabId: number): void {
    const flight = this.tabFlights.get(tabId)
    if (flight) {
      flight.closed = true
      flight.wake?.()
    }
  }

  private async password(login: Extract<BrowserLogin, { step: "password-prepare" | "password-fill" }>) {
    this.preflighting++
    try {
      const { request, tab, document, origin } = login
      const info = await chrome.tabs.get(tab).catch(() => null)
      const { target, url } = await topTarget(tab)
      const page = url?.origin === origin && !info?.incognito ? url.href : origin
      let refusal: DiagReason | undefined
      if (!info || info.incognito) refusal = "no_matching_tab"
      else if (!info.active || !(await windowVisible(info.windowId))) refusal = "tab_not_visible"
      else if (this.host.status.state !== "ready") refusal = this.host.status.state === "locked" ? "locked" : "disconnected"
      else if (!(await signInEnabled())) refusal = "sign_in_off"
      else if (this.tabFlights.has(tab) || this.opts.providerChainActive?.(tab) || this.opts.hasPasskeyPrompt?.(tab)) refusal = "busy"
      else if (target?.origin !== origin) refusal = "origin_mismatch"
      else if (target.documentId !== document) refusal = "page_changed"
      const pinned = refusal ? null : target
      if (login.step === "password-prepare") {
        const result = pinned && await sendToFrame<FieldRules | DiagReason>(pinned, {
          type: "db:password", step: "prepare", request, username: login.username, create: login.create,
        })
        const field = typeof result === "string" ? null : result
        if (!field) diag("set_password_refused", "agent", refusal ?? (typeof result === "string" ? result : "page_changed"), page)
        await this.host.send({ type: "login-report", request, report: { kind: "password-ready", field } }).catch(() => {})
      } else {
        const filled = pinned && await sendToFrame<boolean | DiagReason>(pinned, {
          type: "db:password", step: "fill", request, password: login.password,
        })
        if (filled === true) diag("set_password_ok", "agent", "ok", page)
        else diag("set_password_refused", "agent", refusal ?? (typeof filled === "string" ? filled : "page_changed"), page)
        await this.host.send({ type: "login-report", request, report: { kind: "status", state: filled === true ? "filled" : "refused" } }).catch(() => {})
      }
    } finally {
      this.preflighting--
      this.opts.onIdle?.()
    }
  }

  private async preflight(request: string, origin: string, conn: number, password = false): Promise<void> {
    this.preflighting++
    try {
      let candidates: LoginCandidate[] = []
      let truncated = false
      let probeReason: DiagReason | undefined
      let probePage = origin
      let missed: DiagReason = this.host.status.state === "locked" ? "locked" : this.host.status.state === "ready" ? "no_matching_tab" : "disconnected"
      if (this.host.status.state === "ready") {
        const [enabled, tabs] = await Promise.all([
          signInEnabled(),
          chrome.tabs.query({}).catch(() => [] as chrome.tabs.Tab[]),
        ])
        const inspected = await Promise.all(
          tabs.map(async (tab): Promise<LoginCandidate | null> => {
            if (tab.id === undefined || tab.incognito) return null
            const { target: initial } = await topTarget(tab.id)
            if (!initial || initial.origin !== origin) return null
            await unreachableTab(tab.id, this.host.status.state)
            const { target: current, url } = await topTarget(tab.id)
            if (!current || current.origin !== origin) {
              missed = "origin_mismatch"
              return null
            }
            const tabVisible = tab.active === true && (await windowVisible(tab.windowId))
            if (password) {
              if (!tabVisible || !origin.startsWith("https://") || this.tabFlights.has(tab.id)) {
                missed = !tabVisible ? "tab_not_visible" : this.tabFlights.has(tab.id) ? "busy" : "forbidden"
                return null
              }
              const ready = enabled && await sendToFrame<boolean | DiagReason>(current, { type: "db:password", step: "probe", request })
              if (typeof ready === "string") {
                probeReason = ready
                probePage = url?.href ?? origin
              }
              return { tab: tab.id, document: current.documentId, state: !enabled ? "sign_in_off" : ready === true ? "ready" : "no_sign_in" }
            }
            const preferred = this.autofill.reportedFrameIds(tab.id)
            const [auth, probe] = await Promise.all([
              enabled ? sendToFrame<AuthReport>(current, { type: "db:auth-probe", fresh: true, agent: true }) : Promise.resolve(null),
              probeTab(current, { shell: true, preferred }),
            ])
            const state = classifyCandidate(enabled, tabVisible, this.autofill.showsLogin(tab.id), auth, probe)
            return { tab: tab.id, document: current.documentId, state }
          }),
        )
        const found = inspected.filter((c): c is LoginCandidate => c !== null)
        if (found.length > MAX_CANDIDATES) {
          truncated = true
          found.sort((a, b) => STATE_PRIORITY[a.state] - STATE_PRIORITY[b.state])
          candidates = found.slice(0, MAX_CANDIDATES)
        } else {
          candidates = found
        }
      }
      const ready = candidates.filter(c => c.state === "ready").length
      if (ready !== 1) {
        const reason = ready > 1 ? "ambiguous_tab" : candidates.some(c => c.state === "sign_in_off") ? "sign_in_off"
          : candidates.some(c => c.state === "hidden") ? "tab_not_visible"
          : candidates.some(c => c.state === "signed_in") ? "already_signed_in" : candidates.length ? probeReason ?? "no_form" : missed
        diag(password ? "set_password_refused" : "fill_refused", "agent", reason, probePage)
      }
      await this.host
        .send({
          type: "login-report",
          request,
          report: { kind: "candidates", conn, candidates, ...(truncated ? { truncated: true } : {}) },
        })
        .catch(() => {})
    } finally {
      this.preflighting--
      this.opts.onIdle?.()
    }
  }

  private async go(login: Extract<BrowserLogin, { step: "go" }>): Promise<void> {
    for (const [id, prior] of this.flights) {
      if (id === login.request || prior.tabId === login.tab) {
        await prior.report?.("refused", "expired")
        prior.cancelled = true
        prior.wake?.()
      }
    }
    const flight: Flight = {
      request: login.request,
      tabId: login.tab,
      cancelled: false,
      closed: false,
      userMoved: false,
      signedInEvent: false,
    }
    let lastSent = ""
    const report = async (state: FillState, reason?: FillReason) => {
      if (flight.cancelled) return
      const key = `${state}:${reason ?? ""}`
      if (key === lastSent) return
      lastSent = key
      if (state === "refused") diag("fill_refused", "agent", reason ?? "failed", login.origin)
      await this.host
        .send({
          type: "login-report",
          request: login.request,
          report: { kind: "status", state, ...(reason ? { reason } : {}) },
        })
        .catch(() => {})
    }
    flight.report = report
    this.flights.set(login.request, flight)
    this.tabFlights.set(login.tab, flight)

    const stopOwnSession = async () => {
      if (this.tabFlights.get(login.tab) === flight) {
        await this.autofill.stopAutomatic(login.tab)
      }
    }

    try {
      const hostState = () => this.host.status.state
      if (hostState() === "locked") return await report("refused", "locked")
      if (hostState() !== "ready") return await report("refused", "failed")
      if (!(await signInEnabled())) return await report("refused", "sign_in_off")

      let tabInfo = await chrome.tabs.get(login.tab).catch(() => null)
      if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito) {
        return await report("refused", "no_tab")
      }

      let { target: top, url: initialUrl } = await topTarget(login.tab)
      if (!top || top.origin !== login.origin || top.documentId !== login.document) {
        return await report("refused", "origin_mismatch")
      }
      const site = siteOf(new URL(login.origin).hostname)
      if (!site) return await report("refused", "origin_mismatch")

      // Bring a background or minimized tab into view automatically on approval
      // so `browse`'s existing tab ID stays intact and passes live DOM + IO v2 checks.
      let focusedTab = false
      if (tabInfo.active !== true || !(await windowVisible(tabInfo.windowId))) {
        focusedTab = true
        await focusTab(login.tab, tabInfo.windowId)
        tabInfo = await chrome.tabs.get(login.tab).catch(() => null)
        if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito) {
          return await report("refused", "no_tab")
        }
        await refreshReports(login.tab)
        top = (await topTarget(login.tab)).target
        if (!top || top.origin !== login.origin || top.documentId !== login.document) {
          return await report("refused", "origin_mismatch")
        }
      }
      const pinnedTop = top

      const resolveFramed = async () => {
        let framed = await this.autofill.loginFrameOf(pinnedTop)
        if (!framed) {
          await refreshReports(login.tab)
          const refreshed = (await topTarget(login.tab)).target
          if (!refreshed || refreshed.origin !== login.origin || refreshed.documentId !== login.document) return "changed" as const
          framed = await this.autofill.loginFrameOf(pinnedTop)
        }
        return framed
      }

      let listed = await this.autofill.list(login.origin, true).catch(() => null)
      let account = listed?.accounts.find((a) => a.ref === login.login)
      let cachedFramed: Awaited<ReturnType<typeof resolveFramed>> | undefined
      if (!account) {
        cachedFramed = await resolveFramed()
        if (cachedFramed === "changed") return await report("refused", "origin_mismatch")
        if (cachedFramed && cachedFramed.origin !== login.origin) {
          listed = await this.autofill.list(cachedFramed.origin, true).catch(() => null)
          account = listed?.accounts.find((a) => a.ref === login.login)
        }
      }
      if (!account) return await report("refused", "no_login")

      let allowed = await this.autofill.signInAllowedForAgent(pinnedTop, account)
      if (!allowed) {
        const framed = cachedFramed !== undefined ? cachedFramed : await resolveFramed()
        if (framed === "changed") return await report("refused", "origin_mismatch")
        if (framed) allowed = await this.autofill.signInAllowedForAgent(framed, account)
      }
      if (!allowed) {
        return await report("refused", (await signInEnabled()) ? "origin_mismatch" : "sign_in_off")
      }

      let probeMode: ProbeMode = "auto"
      let pre = await probeTab(pinnedTop, {
        username: account.username,
        shell: true,
        mode: probeMode,
        preferred: this.autofill.reportedFrameIds(login.tab),
      })
      if (flight.cancelled) return
      if (!focusedTab && pre?.hidden) {
        focusedTab = true
        await focusTab(login.tab, tabInfo.windowId)
      }
      if (focusedTab && (tabInfo.active !== true || !(await windowVisible(tabInfo.windowId)) || pre?.hidden)) {
        const focusDeadline = Date.now() + this.focusWaitMs
        const focusStepMs = Math.max(10, Math.min(50, this.pollMs))
        while (!flight.cancelled && !flight.closed && Date.now() < focusDeadline) {
          await waitWake(flight, Math.min(focusStepMs, Math.max(1, focusDeadline - Date.now())))
          if (flight.cancelled) return
          tabInfo = await chrome.tabs.get(login.tab).catch(() => null)
          if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito || flight.closed) {
            return await report("refused", "no_tab")
          }
          const latestTop = (await topTarget(login.tab)).target
          if (!latestTop || latestTop.origin !== login.origin || latestTop.documentId !== login.document) {
            return await report("refused", "origin_mismatch")
          }
          if (tabInfo.active !== true || !(await windowVisible(tabInfo.windowId))) continue
          pre = await probeTab(pinnedTop, {
            username: account.username,
            shell: true,
            mode: probeMode,
            preferred: this.autofill.reportedFrameIds(login.tab),
          })
          if (pre && !pre.hidden) break
        }
      }
      if (flight.cancelled) return
      if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito || flight.closed) {
        return await report("refused", "no_tab")
      }
      if (tabInfo.active !== true || !(await windowVisible(tabInfo.windowId))) {
        return await report("refused", "tab_hidden")
      }
      if (focusedTab) {
        await refreshReports(login.tab)
        const refreshedTop = (await topTarget(login.tab)).target
        if (!refreshedTop || refreshedTop.origin !== login.origin || refreshedTop.documentId !== login.document) {
          return await report("refused", "origin_mismatch")
        }
        await sendToFrame<AuthReport>(pinnedTop, { type: "db:auth-probe", fresh: true, agent: true })
        pre = await probeTab(pinnedTop, {
          username: account.username,
          shell: true,
          mode: probeMode,
          preferred: this.autofill.reportedFrameIds(login.tab),
        })
        if (flight.cancelled) return
      }
      if (!pre) return await report("refused", "failed")
      if (pre.hidden) return await report("refused", "tab_hidden")
      if (pre.notSignIn) return await report("refused", "not_sign_in")
      if (pre.signOut && !pre.loginForm && !pre.appPush && !pre.passkey && !pre.code) {
        return await report("refused", "already_signed_in")
      }
      if (pre.challenge && !pre.loginForm) return await report("captcha")
      if ((this.opts.hasPasskeyPrompt?.(login.tab) ?? false) || (pre.passkey && !pre.loginForm)) {
        return await report("needs_2fa", "passkey")
      }
      if (pre.code && pre.delivered && !pre.appPush && !pre.loginForm) {
        return await report("needs_2fa", "delivered_code")
      }

      let holdingPush = false
      let submittedTopFrame = false
      let mfaExtended = false
      let postSubmitAt = Date.now()
      let lastStepAt = postSubmitAt
      let deadline = postSubmitAt + this.stepWatchMs

      if (pre.appPush && !pre.loginForm) {
        holdingPush = true
        deadline = postSubmitAt + this.sessionTtlMs
        await report("needs_2fa", "app_push")
      } else {
        const pick = await this.autofill.popupFill(login.tab, login.login, {
          origin: login.origin,
          documentId: login.document,
          agent: true,
          onTarget: (target) => {
            flight.pinnedFrameId = target.frameId
            probeMode =
              target.frameId === 0
                ? { kind: "top" }
                : { kind: "frame", frameId: target.frameId, origin: target.origin, topDocumentId: login.document }
          },
        })
        if (flight.cancelled) return
        postSubmitAt = Date.now()
        lastStepAt = postSubmitAt
        deadline = postSubmitAt + this.stepWatchMs
        const currentTop = (await topTarget(login.tab)).target
        const post =
          currentTop &&
          (await probeTab(currentTop, {
            username: account.username,
            shell: currentTop.documentId === login.document,
            mode: probeMode,
            preferred: this.autofill.reportedFrameIds(login.tab),
          }))
        if (!pick.ok) {
          if (currentTop && (currentTop.origin !== login.origin || currentTop.documentId !== login.document)) {
            return await report("refused", "origin_mismatch")
          }
          if (post?.notSignIn) return await report("refused", "not_sign_in")
          if (post?.hidden) return await report("refused", "tab_hidden")
          if (post?.challenge) return await report("captcha")
          if (hostState() === "locked") return await report("refused", "locked")
          return await report("refused", "failed")
        }
        const auto = await this.autofill.isAutomatic(login.tab)
        if (pick.submitted === false || (pick.submitted === undefined && !auto)) {
          if (post?.notSignIn) return await report("refused", "not_sign_in")
          if (post?.challenge) return await report("captcha")
          if (post?.appPush) {
            holdingPush = true
            deadline = postSubmitAt + this.sessionTtlMs
            await report("needs_2fa", "app_push")
          } else if (post?.code && post.delivered) {
            return await report("needs_2fa", "delivered_code")
          } else {
            return await report("filled")
          }
        } else if (pick.submitted === true) {
          submittedTopFrame = flight.pinnedFrameId === 0
          await report("submitted")
        }
      }

      let seenPostSubmit = false
      let likelyHits = 0
      let likelySince: number | null = null
      let lastPhase = await this.autofill.flowPhase(login.tab, account)
      while (!flight.cancelled && Date.now() < deadline) {
        if (hostState() === "locked") {
          await stopOwnSession()
          return await report("refused", "locked")
        }
        if (flight.closed) {
          await stopOwnSession()
          return await report("refused", "no_tab")
        }
        if (flight.userMoved) {
          await stopOwnSession()
          return await report("refused", "origin_mismatch")
        }
        if (this.opts.hasPasskeyPrompt?.(login.tab)) {
          await stopOwnSession()
          return await report("needs_2fa", "passkey")
        }

        const { target: currentTop, url: currentUrl } = await topTarget(login.tab)
        if (currentTop) {
          const currentSite = siteOf(new URL(currentTop.origin).hostname)
          const sameSiteNow = currentSite === site
          if (!sameSiteNow && !(this.opts.providerChainActive?.(login.tab) ?? false)) {
            await stopOwnSession()
            return await report("refused", "origin_mismatch")
          }
          if (sameSiteNow && flight.signedInEvent) {
            await stopOwnSession()
            return await report("signed_in")
          }
          if (sameSiteNow) {
            // A same-document SPA route change (history.pushState) keeps the
            // documentId, so it never satisfied the new-document settled-page
            // check below and a successful sign-in expired. After an
            // acknowledged top-frame submit, a same-origin pathname change
            // counts as moving off the login page; the destination sample
            // still has to clear the login/challenge/error checks and stay
            // stable across polls before it confirms.
            const routeChanged =
              submittedTopFrame &&
              currentTop.documentId === login.document &&
              currentTop.origin === login.origin &&
              initialUrl !== undefined &&
              currentUrl !== undefined &&
              currentUrl.pathname !== initialUrl.pathname
            const facts = await probeTab(currentTop, {
              username: account.username,
              shell: currentTop.documentId === login.document,
              mode: probeMode,
              preferred: this.autofill.reportedFrameIds(login.tab),
            })
            if (facts) {
              if (facts.notSignIn && (facts.loginForm || facts.code)) {
                await stopOwnSession()
                return await report("refused", "not_sign_in")
              }
              if (facts.challenge) {
                await stopOwnSession()
                return await report("captcha")
              }
              if (facts.passkey) {
                await stopOwnSession()
                return await report("needs_2fa", "passkey")
              }
              if (facts.appPush) {
                if (!holdingPush) {
                  holdingPush = true
                  deadline = Math.max(deadline, postSubmitAt + this.sessionTtlMs)
                  await report("needs_2fa", "app_push")
                }
                likelyHits = 0
                likelySince = null
              } else if (facts.code && facts.delivered) {
                await stopOwnSession()
                return await report("needs_2fa", "delivered_code")
              } else if ((facts.mfa || facts.code) && !facts.delivered) {
                if (!account.hasTotp) {
                  await stopOwnSession()
                  return await report("needs_2fa")
                }
                if (!mfaExtended) {
                  mfaExtended = true
                  deadline = Math.max(deadline, Date.now() + Math.min(15_000, this.stepWatchMs))
                }
                likelyHits = 0
                likelySince = null
              } else {
                // Only count `account` once off login-like surfaces on a new document,
                // so "Check your inbox, alex@…" or a login account chip never self-confirms.
                const phase = await this.autofill.flowPhase(login.tab, account)
                if (phase !== lastPhase) {
                  lastPhase = phase
                  lastStepAt = Date.now()
                }
                const awaitingCredential = phase === "identifier" || phase === "secret"
                const canTrustAccount = !facts.loginish && currentTop.documentId !== login.document
                const judged = judge({ ...facts, account: facts.account && canTrustAccount }, seenPostSubmit, false)
                if (judged === "confirmed") {
                  await stopOwnSession()
                  return await report("signed_in")
                }
                if (judged === "failed") {
                  const settledFailure =
                    (facts.error && currentTop.documentId !== login.document) ||
                    Date.now() - lastStepAt >= this.failedSettleMs
                  if (settledFailure && !awaitingCredential) {
                    await stopOwnSession()
                    return await report("refused", "failed")
                  }
                  likelyHits = 0
                  likelySince = null
                } else if (
                  !facts.loginForm &&
                  !facts.loginish &&
                  !holdingPush &&
                  !awaitingCredential &&
                  (currentTop.documentId !== login.document || routeChanged)
                ) {
                  const now = Date.now()
                  seenPostSubmit = true
                  likelySince ??= now
                  if (judged === "likely") {
                    likelyHits++
                    if (likelyHits >= 2 && now - likelySince >= this.pollMs) {
                      await stopOwnSession()
                      return await report("signed_in")
                    }
                  }
                } else {
                  likelyHits = 0
                  likelySince = null
                }
              }
            }
          }
        }

        const remaining = deadline - Date.now()
        if (remaining <= 0) break
        await waitWake(flight, Math.min(this.pollMs, remaining))
      }

      if (!flight.cancelled) {
        await stopOwnSession()
        await report("refused", "expired")
      }
    } finally {
      if (this.flights.get(login.request) === flight) this.flights.delete(login.request)
      if (this.tabFlights.get(login.tab) === flight) this.tabFlights.delete(login.tab)
      this.opts.onIdle?.()
    }
  }
}

function classifyCandidate(
  enabled: boolean,
  tabVisible: boolean,
  reportedLogin: boolean,
  auth: AuthReport | null,
  probe: AgentFacts | null,
): CandidateState {
  if (!auth && !probe) return "no_sign_in"
  if (probe?.notSignIn) return "no_sign_in"
  const isVisibleNow = tabVisible && probe?.hidden !== true
  const hasForm = reportedLogin || auth?.loginForm === true || probe?.loginForm === true || probe?.mfa === true || probe?.code === true
  if ((auth?.signOut || probe?.signOut) && !hasForm) return "signed_in"
  if (!hasForm && !auth?.entry && auth && authState(auth) === "signed-in") return "signed_in"
  // In a background tab, `document.hidden` marks `auth.uncertain = true`; allow
  // signed-out entry surfaces to classify as `hidden` during preflight and
  // re-verify live DOM + IO v2 visibility after focusing the tab in `go`.
  const effectiveAuth =
    auth && !isVisibleNow && !probe?.error && !probe?.mfa
      ? { ...auth, uncertain: false }
      : auth
  const actionableEntry = Boolean(
    effectiveAuth && !effectiveAuth.providerOnly && effectiveAuth.action && authState(effectiveAuth) === "signed-out",
  )
  const hasSignIn =
    !auth?.signOut &&
    !probe?.signOut &&
    Boolean(hasForm || actionableEntry)
  if (hasSignIn) {
    if (!enabled) return "sign_in_off"
    return isVisibleNow ? "ready" : "hidden"
  }
  if ((auth?.accountMenu || auth?.appShell) && !auth?.loginRoute) return "signed_in"
  return "no_sign_in"
}

function waitWake(flight: Flight, ms: number): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer)
      if (flight.wake === done) flight.wake = undefined
      resolve()
    }
    const timer = setTimeout(done, ms)
    flight.wake = done
  })
}
