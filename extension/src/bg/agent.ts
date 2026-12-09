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
import type { BrowserLogin, CandidateState, FillReason, FillState, LoginCandidate } from "../protocol"
import type { Autofill } from "./autofill"
import type { VaultBackend } from "./backend"
import { SESSION_TTL_MS, userNavigation } from "./flow"
import { loginFrameTop, refreshReports, sendToFrame, topTarget, type FrameTarget } from "./frames"
import { unreachableTab } from "./reinject"
import { cleanFacts, judge } from "./save"
import { fillableOrigin, loginFrame, siteOf } from "./site"

const MAX_CANDIDATES = 16
const MAX_LOGIN_SUBFRAMES = 4
const DEFAULT_POLL_MS = 400
const DEFAULT_STEP_WATCH_MS = 30_000
const DEFAULT_FAILED_SETTLE_MS = 1_200

type ProbeMode = "auto" | { kind: "top" } | { kind: "frame"; frameId: number; origin: string }

export interface AgentOptions {
  hasPasskeyPrompt?: (tabId: number) => boolean
  providerChainActive?: (tabId: number) => boolean
  onIdle?: () => void
  pollMs?: number
  stepWatchMs?: number
  sessionTtlMs?: number
  failedSettleMs?: number
}

interface Flight {
  request: string
  tabId: number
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

function mergeAgentFacts(top: AgentFacts, sub: AgentFacts): AgentFacts {
  const code = top.code || sub.code
  return {
    loginForm: top.loginForm || sub.loginForm,
    passwordEmpty: top.loginForm ? top.passwordEmpty : top.passwordEmpty || (sub.loginForm && sub.passwordEmpty),
    mfa: top.mfa || sub.mfa,
    error: top.error || sub.error,
    challenge: top.challenge || sub.challenge,
    // Signed-in confirmation (`account` / `signOut`) comes only from the top page, never an auth iframe's chip or link.
    account: top.account,
    signOut: top.signOut,
    loginish: top.loginish || sub.loginish,
    hidden: top.hidden,
    code,
    delivered: (top.code && top.delivered) || (sub.code && sub.delivered),
    appPush: top.appPush || (!top.loginForm && sub.appPush),
    passkey: top.passkey || (!top.loginForm && sub.passkey),
    notSignIn: top.notSignIn || sub.notSignIn,
  }
}

async function childLoginFrames(top: FrameTarget, mode: ProbeMode): Promise<FrameTarget[]> {
  if (mode !== "auto" && mode.kind === "top") return []
  if (mode !== "auto" && mode.kind === "frame") {
    const frame = await chrome.webNavigation.getFrame({ tabId: top.tabId, frameId: mode.frameId }).catch(() => null)
    if (!frame?.url || !frame.documentId || frame.errorOccurred) return []
    let origin: string
    try {
      const u = new URL(frame.url)
      if (!fillableOrigin(u) || u.origin !== mode.origin) return []
      origin = u.origin
    } catch {
      return []
    }
    const target: FrameTarget = { tabId: top.tabId, frameId: mode.frameId, documentId: frame.documentId, origin }
    return (await loginFrameTop(target))?.documentId === top.documentId ? [target] : []
  }
  let topUrl: URL
  try {
    topUrl = new URL(top.origin)
  } catch {
    return []
  }
  const frames = await chrome.webNavigation.getAllFrames({ tabId: top.tabId }).catch(() => null)
  if (!frames) return []
  const candidates: FrameTarget[] = []
  for (const frame of frames) {
    if (frame.frameId === 0 || !frame.documentId || frame.errorOccurred) continue
    try {
      const u = new URL(frame.url)
      if (!fillableOrigin(u) || !loginFrame(u, topUrl)) continue
      const target: FrameTarget = { tabId: top.tabId, frameId: frame.frameId, documentId: frame.documentId, origin: u.origin }
      if ((await loginFrameTop(target))?.documentId === top.documentId) {
        candidates.push(target)
        if (candidates.length >= MAX_LOGIN_SUBFRAMES) break
      }
    } catch {}
  }
  return candidates
}

async function probeTab(
  top: FrameTarget,
  opts: { username?: string; shell?: boolean; mode?: ProbeMode } = {},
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
  if (mode === "auto" && (topFacts.loginForm || topFacts.signOut)) return topFacts
  const subs = await childLoginFrames(top, mode)
  if (!subs.length) return topFacts
  const subMsg = {
    type: "db:probe" as const,
    ...(opts.username ? { username: opts.username } : {}),
    agent: true as const,
  }
  const subFacts = (await Promise.all(subs.map((s) => sendToFrame(s, subMsg).then(cleanAgentFacts)))).filter(
    (f): f is AgentFacts => f !== null,
  )
  return subFacts.reduce(mergeAgentFacts, topFacts)
}

async function windowVisible(windowId: number | undefined): Promise<boolean> {
  if (windowId === undefined || !chrome.windows?.get) return true
  const win = await chrome.windows.get(windowId).catch(() => null)
  return win !== null && win.state !== "minimized"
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

  constructor(
    private readonly host: VaultBackend,
    private readonly autofill: Autofill,
    private readonly opts: AgentOptions = {},
  ) {
    this.pollMs = opts.pollMs ?? DEFAULT_POLL_MS
    this.stepWatchMs = opts.stepWatchMs ?? DEFAULT_STEP_WATCH_MS
    this.sessionTtlMs = opts.sessionTtlMs ?? SESSION_TTL_MS
    this.failedSettleMs = opts.failedSettleMs ?? DEFAULT_FAILED_SETTLE_MS
  }

  busy(): boolean {
    return this.preflighting > 0 || this.flights.size > 0
  }

  async handle(login: BrowserLogin): Promise<void> {
    if (!this.host.capabilities.includes("agent-login")) return
    switch (login.step) {
      case "preflight":
        return this.preflight(login.request, login.origin, login.conn)
      case "go":
        return this.go(login)
      case "cancel":
        return this.cancel(login.request)
    }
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

  settled(tabId: number): void {
    const flight = this.tabFlights.get(tabId)
    flight?.wake?.()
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
      flight.wake?.()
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

  private async preflight(request: string, origin: string, conn: number): Promise<void> {
    this.preflighting++
    try {
      let candidates: LoginCandidate[] = []
      let truncated = false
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
            const { target: current } = await topTarget(tab.id)
            if (!current || current.origin !== origin) return null
            const tabVisible = tab.active === true && (await windowVisible(tab.windowId))
            const [auth, probe] = await Promise.all([
              enabled ? sendToFrame<AuthReport>(current, { type: "db:auth-probe", fresh: true }) : Promise.resolve(null),
              probeTab(current, { shell: true }),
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

      const tabInfo = await chrome.tabs.get(login.tab).catch(() => null)
      if (!tabInfo || tabInfo.id === undefined || tabInfo.incognito) {
        return await report("refused", "no_tab")
      }
      if (tabInfo.active !== true || !(await windowVisible(tabInfo.windowId))) {
        return await report("refused", "tab_hidden")
      }

      const { target: top } = await topTarget(login.tab)
      if (!top || top.origin !== login.origin || top.documentId !== login.document) {
        return await report("refused", "origin_mismatch")
      }
      const site = siteOf(new URL(login.origin).hostname)
      if (!site) return await report("refused", "origin_mismatch")

      const resolveFramed = async () => {
        let framed = await this.autofill.loginFrameOf(top)
        if (!framed) {
          await refreshReports(login.tab)
          const refreshed = (await topTarget(login.tab)).target
          if (!refreshed || refreshed.origin !== login.origin || refreshed.documentId !== login.document) return "changed" as const
          framed = await this.autofill.loginFrameOf(top)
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

      let allowed = await this.autofill.signInAllowed(top, account)
      if (!allowed) {
        const framed = cachedFramed !== undefined ? cachedFramed : await resolveFramed()
        if (framed === "changed") return await report("refused", "origin_mismatch")
        if (framed) allowed = await this.autofill.signInAllowed(framed, account)
      }
      if (!allowed) {
        return await report("refused", (await signInEnabled()) ? "origin_mismatch" : "sign_in_off")
      }

      let probeMode: ProbeMode = "auto"
      const pre = await probeTab(top, { username: account.username, shell: true, mode: probeMode })
      if (flight.cancelled) return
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
            probeMode =
              target.frameId === 0
                ? { kind: "top" }
                : { kind: "frame", frameId: target.frameId, origin: target.origin }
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
          await report("submitted")
        }
      }

      let seenPostSubmit = false
      let likelyHits = 0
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

        const currentTop = (await topTarget(login.tab)).target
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
            const facts = await probeTab(currentTop, {
              username: account.username,
              shell: currentTop.documentId === login.document,
              mode: probeMode,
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
                } else if (
                  !facts.loginForm &&
                  !facts.loginish &&
                  !holdingPush &&
                  !awaitingCredential &&
                  currentTop.documentId !== login.document
                ) {
                  seenPostSubmit = true
                  if (judged === "likely") {
                    likelyHits++
                    if (likelyHits >= 2) {
                      await stopOwnSession()
                      return await report("signed_in")
                    }
                  }
                } else {
                  likelyHits = 0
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
  const hasForm = reportedLogin || auth?.loginForm === true || probe?.loginForm === true || probe?.mfa === true || probe?.code === true
  if ((auth?.signOut || probe?.signOut) && !hasForm) return "signed_in"
  if (!hasForm && !auth?.entry && auth && authState(auth) === "signed-in") return "signed_in"
  const hasSignIn =
    !auth?.signOut &&
    !probe?.signOut &&
    Boolean(hasForm || auth?.entry || (auth && authState(auth) === "signed-out"))
  if (hasSignIn) {
    if (!enabled) return "sign_in_off"
    return tabVisible && probe?.hidden !== true ? "ready" : "hidden"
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