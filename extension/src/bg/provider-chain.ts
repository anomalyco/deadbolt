// One guarded corner pick, one provider account, one short-lived chain. This
// authority is deliberately memory-only: a restarted worker cannot resume it.
import { authState, exactSignInOrigin, SIGNIN_SETTING, signInEnabled, signInOn, type AuthReport } from "../auth-state"
import { IDENTIFIER_ROLES, type FillValues, type PickReply, type ProviderReport } from "../messages"
import type { Account, Passkey } from "../protocol"
import { isProviderPage, isSignInPage, listAtProvider, pageAccountOf, provider, providerOriginOf, returnsTo, savedAtProvider, secure, type Provider } from "../signin"
import { namedBy, wantFor } from "./autofill"
import { flowFor, userNavigation } from "./flow"
import type { VaultBackend } from "./backend"
import { sendToFrame, targetFor, topTarget, type FrameTarget } from "./frames"
import type { Passkeys } from "./passkeys"
import { ownsProviderSite, siteOf, siteOfSaved } from "./site"
import type { SignInWith } from "./signinwith"

export const PROVIDER_CHAIN_TTL_MS = 120_000
export const PROVIDER_CHAIN_ACTIONS = 8
/** A same-site auth hop (sso.example.com) is taken only this soon after the site's provider button was clicked, and at most this many. */
const HOP_MS = 20_000
const MAX_HOPS = 2

/**
 * How a chain ended: signed in (the only end that links the site to its
 * provider, see end), or stopped, with what the page's status line says.
 * Typed, so changing the words shown can't change what a sign-in persists.
 */
type ChainEnd = { kind: "signed-in" } | { kind: "stopped"; label: string }
const SIGNED_IN: ChainEnd = { kind: "signed-in" }
const STOPPED: ChainEnd = { kind: "stopped", label: "" }
const stopped = (label: string): ChainEnd => ({ kind: "stopped", label })
const NEEDS = { consent: "Review access", phone: "Approve on your phone", sms: "Enter your code", "security-key": "Use your security key", captcha: "Complete the verification", unknown: "", choose: "Choose your account" }

interface Chain {
  id: string
  home: FrameTarget
  /** The home origin's registrable domain: where the provider's return URLs must lead. */
  site: string
  tab: number
  popup?: number
  popupClaimed?: boolean
  documentId?: string
  provider: Provider
  username: string
  ref?: string
  /**
   * Picked as one of the person's provider accounts on a site with no login
   * for it (an unlinked chain): held to stricter rules (see step, the
   * probe's `home`), and once signed in the site is linked to it (see link).
   */
  link?: string
  /**
   * Where an unlinked chain's provider pages may send the person back: the
   * home origin, and any origin of the home's site the chain itself saw the
   * site's own navigation or popup pass through on the way to the provider.
   */
  origins: Set<string>
  /** Same-site origins the chain passed through on the way to the provider (an auth handler on sso.example.com). */
  hops: number
  /** The popup's first document committed: only that one, or a redirect, can be a hop (see hop). */
  popupCommitted?: boolean
  /** The site's email-first step was filled and submitted: its next document is still the entry. */
  identifierSent?: boolean
  /** Actions taken on the provider's own pages (chooser, form, passkey): a link needs one. */
  providerActions: number
  /** The provider sign-in page the chain's tab last committed. */
  lastProviderUrl?: string
  /** True once an unlinked chain's provider entry URL verified `returnsTo === "home"` (opaque follow-up steps returning "none" may then continue). */
  verifiedHome?: boolean
  /** The home tab came back from a provider page whose return URL led home, after a provider action: only then is a sign-in linked. */
  returnedHome?: boolean
  /** The chooser document waiting for the person to pick their own tile (an unlinked site's sharing notice). */
  choosing?: string
  /** The person picked on the chooser: the next form must show the account picked, never ask for it. */
  chose?: boolean
  phase: "entry" | "provider" | "return"
  until: number
  actions: number
  opening?: number
  busy: boolean
  again: boolean
  used: Set<string>
  filled: Set<string>
  passkeyDocument?: string
  filling?: boolean
  stop: AbortController
  timer?: ReturnType<typeof setTimeout>
}

export class ProviderChain {
  /**
   * Fills a site's email-first step with the chain's account and submits it,
   * with the automatic session's checks (Autofill.submitIdentifier). Unset,
   * an email-first site's chain stops there.
   */
  submitIdentifier?: (target: FrameTarget, username: string, form: number, signal?: AbortSignal) => Promise<boolean>
  /** Cancels any ordinary AuthFlow in this tab when a provider chain starts. */
  onStart?: (tabId: number) => void
  /** Notifies when a tab gains or loses an active (or starting) provider chain, to arm content-script gesture stops. */
  onActive?: (tabId: number, on: boolean) => void
  /** Records a local on-device use once a provider chain engages (so cookie-only sign-ins update frecency). */
  onUsed?: (origin: string, ref: string, provider?: Provider) => void
  /** Drops cached login lists for `origin` after a direct provider fill updates daemon frecency. */
  onFilled?: (origin: string) => void
  private chains = new Set<Chain>()
  private generations = new Map<number, number>()
  constructor(private host: VaultBackend, private passkeys: Passkeys, private linked: SignInWith) {
    host.onChange((status) => { if (status.state !== "ready") this.endAll() })
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && SIGNIN_SETTING in changes && !signInOn(changes[SIGNIN_SETTING].newValue)) this.endAll()
    })
    passkeys.automatic = (target, keys, optional) => this.passkey(target, keys, optional)
    passkeys.automaticSession = (target) => {
      const s = this.chain(target.tabId)
      return s && this.ownsProvider(s, target) ? s.stop.signal : undefined
    }
  }

  private starting = new Map<number, number>()
  private chain(tab: number) { return [...this.chains].find((s) => s.home.tabId === tab || s.popup === tab) }
  active(tab: number) { return !!this.chain(tab) }
  /** Whether a tab has an active chain or one currently starting (awaiting signInEnabled). */
  armed(tab: number) { return this.active(tab) || (this.starting.get(tab) ?? 0) > 0 }
  /** Whether a provider sign-in chain is going in any tab: a reload waits for it (bg/reload.ts). */
  busy(): boolean { return this.chains.size > 0 }
  private ownsProvider(s: Chain, target: FrameTarget) {
    return target.frameId === 0 && target.tabId === s.tab && target.documentId === s.documentId && s.phase === "provider" && isProviderPage(s.provider, target.origin)
  }
  private live(s: Chain) { return this.chains.has(s) && !s.stop.signal.aborted && Date.now() < s.until && this.host.status.state === "ready" }
  private async ready(s: Chain) {
    return this.live(s) && await signInEnabled() && this.live(s)
  }
  private allowed(s: Chain, origin: string) { return origin === s.home.origin || isProviderPage(s.provider, origin) }
  /**
   * A provider page the chain may act on: a sign-in or OAuth path whose
   * return URLs, if any, lead to the home site. An unlinked chain needs
   * one that leads to its home's exact host.
   */
  private step(s: Chain, url: string, allowOpaque = false) {
    if (!isSignInPage(s.provider, url)) return false
    if (!s.link) return returnsTo(s.provider, url, s.site) !== "foreign"
    const back = returnsTo(s.provider, url, s.site, [...s.origins])
    if (back === "home") {
      s.verifiedHome = true
      return true
    }
    return back === "none" && allowOpaque && s.verifiedHome === true
  }
  private consume(s: Chain) {
    if (!this.live(s) || s.actions >= PROVIDER_CHAIN_ACTIONS) { this.end(s); return false }
    s.actions++
    return true
  }
  stop(tab: number) {
    this.generations.set(tab, (this.generations.get(tab) ?? 0) + 1)
    const s = this.chain(tab)
    if (s) this.end(s)
  }
  private endAll() {
    for (const tab of this.generations.keys()) this.generations.set(tab, this.generations.get(tab)! + 1)
    for (const s of this.chains) this.end(s)
  }
  private end(s: Chain, how: ChainEnd = STOPPED) {
    const label = how.kind === "signed-in" ? "Signed in" : how.label
    if (!this.chains.delete(s)) return
    if (how.kind === "stopped") console.info(`Deadbolt: provider chain stopped (${s.phase}${how.label ? `: ${how.label}` : ""})`)
    clearTimeout(s.timer)
    s.stop.abort()
    this.linked.end(s.home.tabId)
    if (s.popup !== undefined) this.linked.end(s.popup)
    // Linked only after a sign-in that went through the provider and came back home from it.
    if (how.kind === "signed-in" && s.link && s.returnedHome) void this.link(s, s.link).catch(() => {})
    for (const tab of new Set([s.home.tabId, s.tab])) {
      if (!this.armed(tab)) this.onActive?.(tab, false)
      void topTarget(tab).then(({ target }) => {
        if (target && this.allowed(s, target.origin)) void sendToFrame(target, { type: "db:provider-status", session: s.id, label, done: true })
      })
    }
  }

  /**
   * Called only for a guarded pick of a login linked to a provider with known
   * sign-in hosts, after the menu frame's dwell and confirmPick: the corner
   * offer's (UniversalSignIn) or the inline menu's (Autofill.menuSignIn).
   * `unlinked`: the corner offer's pick of one of the person's provider
   * accounts on a site with no login for it. That account (`account.ref`,
   * the provider login itself) must then be saved at the provider's own
   * sign-in host instead of the site's exact origin; the chain's home is
   * still the page's exact origin, and the provider steps fill only that login.
   */
  async start(target: FrameTarget, account: Account, unlinked = false): Promise<PickReply> {
    this.stop(target.tabId)
    this.onStart?.(target.tabId)
    const generation = this.generations.get(target.tabId)
    const p = account.signIn ? provider(account.signIn.provider) : undefined
    const username = account.signIn?.account
    const site = siteOf(new URL(target.origin).hostname)
    const saved = unlinked ? !!p && account.urls.some((u) => savedAtProvider(p, u)) : account.urls.some((u) => exactSignInOrigin(u, target.origin))
    // A provider account never signs in to a site of the provider's own (gist.github.com, sites.google.com): those pages are the provider's.
    const ownSite = unlinked && !!p && ownsProviderSite(p, site)
    if (!p?.hosts.length || !username || !site || target.frameId !== 0 || !saved || ownSite ||
        this.host.status.state !== "ready") return { ok: true }
    this.starting.set(target.tabId, (this.starting.get(target.tabId) ?? 0) + 1)
    let s: Chain | undefined
    try {
      this.onActive?.(target.tabId, true)
      if (!(await signInEnabled()) || generation !== this.generations.get(target.tabId) || this.host.status.state !== "ready") {
        return { ok: true }
      }
      s = { id: crypto.randomUUID(), home: target, site, origins: new Set([target.origin]), tab: target.tabId, provider: p, username,
        phase: "entry", until: Date.now() + PROVIDER_CHAIN_TTL_MS, actions: 0, providerActions: 0, hops: 0, busy: false, again: false,
        used: new Set(), filled: new Set(), stop: new AbortController(), ...(unlinked ? { ref: account.ref, link: account.ref } : {}) }
      this.chains.add(s)
    } finally {
      const left = (this.starting.get(target.tabId) ?? 1) - 1
      if (left > 0) this.starting.set(target.tabId, left)
      else this.starting.delete(target.tabId)
      if (!s && !this.armed(target.tabId)) this.onActive?.(target.tabId, false)
    }
    s.timer = setTimeout(() => this.end(s), PROVIDER_CHAIN_TTL_MS)
    this.linked.start(target.tabId, { provider: p.id, account: username }, site)
    await this.advance(s, target)
    if (this.live(s) || s.actions > 0) {
      this.onUsed?.(unlinked ? providerOriginOf(p, account.urls) : target.origin, account.ref, unlinked ? p : undefined)
    }
    // Ambiguity is a quiet handoff, not an error in the old account menu.
    return { ok: true }
  }

  async check(sender: chrome.runtime.MessageSender) {
    const s = sender.tab?.id === undefined ? undefined : this.chain(sender.tab.id)
    if (!s) return
    const target = await targetFor(sender)
    if (target?.frameId === 0 && target.tabId === s.tab) await this.advance(s, target)
  }
  private async checkTop(s: Chain) {
    const { target } = await topTarget(s.tab)
    if (target) await this.advance(s, target)
  }

  private async advance(s: Chain, target: FrameTarget) {
    if (!this.live(s)) return this.end(s)
    if (s.busy) { s.again = true; return }
    s.busy = true
    try {
      // Passing through the site's own auth host: nothing to do there.
      if (target.tabId === s.tab && this.transit(s, target.origin)) return
      if (!await this.ready(s)) return this.end(s)
      // A check of the home tab queued before the chain moved into the site's popup: stale, nothing to do there.
      if (s.popup !== undefined && target.tabId === s.home.tabId && target.tabId !== s.tab) return
      if (target.tabId !== s.tab || !this.allowed(s, target.origin)) return this.end(s)
      if (s.phase === "entry" && (target.origin !== s.home.origin || target.documentId !== s.home.documentId)) return this.end(s)
      if (s.phase === "provider" && !isProviderPage(s.provider, target.origin)) return this.end(s)
      // Waiting on the person's own pick in this chooser: nothing more to do here.
      if (s.choosing === target.documentId) return
      if (s.phase === "return") {
        if (target.origin !== s.home.origin) return this.end(s)
        await sendToFrame(target, { type: "db:provider-status", session: s.id, label: `Signing in with ${s.provider.name}…` })
        const facts = await sendToFrame<AuthReport>(target, { type: "db:auth-probe", fresh: true })
        if (facts && authState(facts) === "signed-in" && !facts.challenge && !facts.uncertain) this.end(s, SIGNED_IN)
        else if (facts && (facts.loginForm || facts.challenge || facts.entry)) this.end(s)
        return
      }
      await sendToFrame(target, { type: "db:provider-status", session: s.id, label: `Signing in with ${s.provider.name}…` })
      if (!await this.ready(s)) return this.end(s)
      const report = await sendToFrame<ProviderReport>(target, { type: "db:provider-probe", session: s.id, provider: s.provider.id, site: s.site,
        ...(s.phase === "entry" ? { entry: true } : { account: s.username }), ...(s.link ? { home: [...s.origins], ...(s.verifiedHome ? { verifiedHome: true as const } : {}) } : {}) })
      if (!this.live(s)) return
      // An acknowledged click can unload its document before a queued scan's
      // probe answers. It grants no further action; the next committed page
      // must supply its own report. Explicit unknown/consent still ends now.
      if (!report && [...s.used].some((key) => key.startsWith(`${target.documentId}:`))) return
      // An unlinked site's chooser asks the person to share their account
      // with it: that's theirs to agree to. Deadbolt waits for their own
      // pick of a tile and goes on from the page it leads to.
      if (report?.kind === "stop" && report.reason === "choose" && s.link && s.phase === "provider") {
        s.choosing = target.documentId
        s.chose = true
        return void (await sendToFrame(target, { type: "db:provider-status", session: s.id, label: NEEDS.choose, hold: true }))
      }
      if (!report || report.kind === "stop") return this.end(s, stopped(NEEDS[report?.reason ?? "unknown"]))
      if (report.kind === "success") { if (target.origin === s.home.origin) this.end(s, SIGNED_IN); return }
      // Email-first, with no provider button at all: a linked chain's
      // account name goes, once, with the automatic session's checks; the
      // next step is asked again. Never for a provider account the site
      // isn't linked to: the site would learn it before the person chose.
      if (report.kind === "identifier") {
        if (s.link) return this.end(s)
        const key = `${target.documentId}:identifier:${report.form ?? ""}`
        if (s.phase !== "entry" || s.identifierSent || s.used.has(key) || report.form === undefined || !this.submitIdentifier || !await this.ready(s)) return this.end(s)
        const name = await this.accountName(s)
        if (!name || !this.live(s) || !this.consume(s)) return this.end(s)
        s.used.add(key)
        s.identifierSent = true
        if (!await this.submitIdentifier(target, name, report.form, s.stop.signal)) return this.end(s)
        return
      }
      if (!report.action) return this.end(s)
      const key = `${target.documentId}:${report.kind}:${report.form ?? ""}`
      if (s.used.has(key) || s.passkeyDocument === target.documentId) return
      if (s.phase === "provider" && (report.kind === "form" || report.kind === "passkey") && await this.passkeys.resumeAutomatic(target)) return
      if (!this.live(s) || s.passkeyDocument === target.documentId) return
      let values: FillValues | undefined
      if (report.kind === "form") {
        if (s.phase !== "provider") return this.end(s)
        const roles = report.roles ?? []
        // After the person's own pick, the account comes from the provider's page: a form asking for it again is someone else's.
        if (s.chose && roles.some((r) => IDENTIFIER_ROLES.includes(r))) return this.end(s)
        if (!roles.length || roles.some((r) => ![...IDENTIFIER_ROLES, "password", "otp"].includes(r)) ||
            roles.some((r) => s.filled.has(r) && (!IDENTIFIER_ROLES.includes(r) || s.filled.has("password")))) return this.end(s)
        const accounts = (await this.host.send({ type: "list", origin: target.origin })).accounts
        const matches = namedBy(accounts, s.username).filter((a) => (!s.ref || a.ref === s.ref) && a.urls.some((u) => savedAtProvider(s.provider, u)))
        if (matches.length !== 1) return this.end(s)
        const account = matches[0]
        if (roles.includes("password") && !account.hasPassword || roles.includes("otp") && (!account.hasTotp || (await flowFor(siteOf(new URL(target.origin).hostname)!))?.code !== true)) return this.end(s)
        s.ref = account.ref
        const want = wantFor(roles, account)
        if (!want.length || !await this.ready(s)) return this.end(s)
        s.filling = true
        const reply = await this.host.send({ type: "fill", origin: target.origin, ref: account.ref, want }, { signal: s.stop.signal })
        this.onFilled?.(target.origin)
        values = { ...(want.includes("username") ? { username: reply.username } : {}), ...(want.includes("password") ? { password: reply.password } : {}), ...(want.includes("totp") ? { totp: reply.totp } : {}) }
        if (want.some((w) => !values?.[w])) return this.end(s)
      } else if (report.kind === "passkey") {
        if (s.phase !== "provider" || !this.host.capabilities.includes("passkeys")) return this.end(s)
        const listed = await this.host.send({ type: "passkey-list", origin: target.origin })
        if (listed.passkeys.filter((k) => this.sameAccount(k.username, s.username)).length !== 1) return this.end(s)
      } else if (report.kind !== (s.phase === "entry" ? "entry" : "chooser")) return this.end(s)
      if (!await this.ready(s) || s.passkeyDocument === target.documentId || !this.consume(s)) return
      s.used.add(key)
      if (s.phase === "entry") s.opening = Date.now()
      const acted = await sendToFrame<boolean>(target, { type: "db:provider-act", session: s.id, action: report.action, ...(values ? { values } : {}) })
      if (!this.live(s)) return
      if (!acted) return this.end(s)
      if (s.phase === "provider") s.providerActions++
      for (const role of report.roles ?? []) s.filled.add(role)
    } catch { this.end(s) }
    finally {
      s.filling = false
      s.busy = false
      if (s.again && this.live(s)) { s.again = false; void this.checkTop(s) }
    }
  }

  /**
   * The site's sign-in through one of the person's provider accounts worked:
   * save a login for the site that signs in with it (`signIn`, no password),
   * so the site lists it as its own next time. Not if one already does.
   */
  private async link(s: Chain, ref: string) {
    const origin = s.home.origin
    const listed = (await this.host.send({ type: "list", origin })).accounts
    // Only a link saved for this site itself: one on a site sharing its
    // credentials is listed here too, but it isn't this site's link.
    const site = siteOf(new URL(origin).hostname)
    if (listed.some((a) => a.signIn?.provider === s.provider.id && this.sameAccount(a.signIn.account, s.username) && a.urls.some((u) => siteOfSaved(u) === site))) return
    await this.host.send({ type: "save", origin, entry: { title: new URL(origin).hostname, url: origin, signIn: { provider: s.provider.id, account: ref } } })
  }

  private sameAccount(a: string | undefined, b: string) { return !!a && a.trim().toLowerCase() === b.trim().toLowerCase() }
  /**
   * What an email-first step gets: the provider login's own username, the
   * one login saved at the provider's sign-in host that the chain's account
   * names, and only if it reads as an account name (pageAccountOf). Never
   * a title, which a linked login's account falls back to.
   */
  private async accountName(s: Chain): Promise<string | undefined> {
    const found = (await listAtProvider(s.provider, async (origin) => (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? [], { password: false }))
      .filter((a) => this.sameAccount(a.username, s.username))
    return found.length === 1 ? pageAccountOf(found[0].username) : undefined
  }
  private async passkey(target: FrameTarget, keys: Passkey[], optional = false) {
    const s = this.chain(target.tabId)
    if (!s) return undefined
    if (!this.ownsProvider(s, target)) return undefined
    if (optional && !keys.some((k) => this.sameAccount(k.username, s.username))) return undefined
    if (!keys.length) { this.end(s); return null }
    if (s.passkeyDocument === target.documentId) return null
    if (!await this.ready(s)) { this.end(s); return null }
    if (s.filling) { this.end(s); return null }
    await sendToFrame(target, { type: "db:provider-status", session: s.id, label: `Signing in with ${s.provider.name}…` })
    const report = await sendToFrame<ProviderReport>(target, { type: "db:provider-probe", session: s.id, provider: s.provider.id, site: s.site, account: s.username, ...(s.link ? { home: [...s.origins], ...(s.verifiedHome ? { verifiedHome: true as const } : {}) } : {}) })
    const matches = keys.filter((k) => this.sameAccount(k.username, s.username))
    if (optional && report?.kind === "chooser") return undefined
    if (!report || !["form", "passkey"].includes(report.kind) || matches.length !== 1 || !await this.ready(s)) { this.end(s); return null }
    if (s.passkeyDocument === target.documentId) return null
    if (s.filling || !this.consume(s)) { this.end(s); return null }
    s.providerActions++
    s.passkeyDocument = target.documentId
    return { ref: matches[0].ref, signal: s.stop.signal }
  }

  /** Browser-owned popup provenance, only during the one provider-button action. */
  async opened(d: { sourceTabId: number; sourceFrameId: number; tabId: number }) {
    const s = this.chain(d.sourceTabId)
    if (!s || s.home.tabId !== d.sourceTabId || d.sourceFrameId !== 0 || s.phase !== "entry" || s.popupClaimed || !s.opening || Date.now() - s.opening > 5000) return
    s.popupClaimed = true
    const { target } = await topTarget(d.sourceTabId)
    if (!this.live(s) || target?.documentId !== s.home.documentId || target.origin !== s.home.origin) return this.end(s)
    s.popup = d.tabId
    s.tab = d.tabId
    s.phase = "provider"
    this.onActive?.(d.tabId, true)
    this.linked.opened(d.sourceTabId, d.tabId)
    // The first committed document may have arrived while provenance was checked.
    const current = await topTarget(d.tabId)
    if (current.target && current.url && current.url.protocol !== "about:") s.popupCommitted = true
    if (current.target && current.url && this.hop(s, current.url, true)) return
    if (current.target && (!isProviderPage(s.provider, current.target.origin) || !current.url || !this.step(s, current.url.href))) return this.end(s)
    s.documentId = current.target?.documentId
    s.lastProviderUrl = current.target ? current.url?.href : undefined
    // A content-script scan / DOMContentLoaded drives the first action, not an about:blank popup.
  }

  navigated(d: { tabId: number; frameId: number; url: string; documentId?: string; transitionType?: string; transitionQualifiers?: string[] }) {
    const s = this.chain(d.tabId)
    if (!s || d.frameId !== 0) return
    let origin: string
    try { origin = new URL(d.url).origin } catch { return this.end(s) }
    if (userNavigation(d)) return this.end(s)
    // The site's own auth host on the way to the provider, or back through
    // it: passed, never acted on. A new one only as the popup's first
    // document or through a redirect, never a link the page offered.
    const first = d.tabId === s.popup && !s.popupCommitted && !d.url.startsWith("about:")
    if (d.tabId === s.popup && !d.url.startsWith("about:")) s.popupCommitted = true
    const redirect = !!d.transitionQualifiers?.some((q) => q === "server_redirect" || q === "client_redirect")
    if (d.tabId === s.tab && (this.transit(s, origin) || this.hop(s, new URL(d.url), first || redirect))) {
      // Passing back through a site transit hop breaks verified provider flow continuity.
      if (s.lastProviderUrl) s.verifiedHome = undefined
      return
    }
    if (!this.allowed(s, origin)) return this.end(s)
    if (d.tabId !== s.tab) {
      if (origin !== s.home.origin) this.end(s)
      return
    }
    if (isProviderPage(s.provider, origin)) {
      // Never re-enter a provider page after already returning home.
      if (s.phase === "return") return this.end(s)
      // On an unlinked chain, opaque follow-up steps (returnsTo === "none") are permitted only
      // within the verified provider flow: same-document SPA transitions (e.g. pushState to
      // challenge/pwd?TL=...), or non-popup form submissions / server redirects without
      // client_redirect (never a script-driven client_redirect or cross-document popup navigation).
      const sameDoc = !!d.documentId && d.documentId === s.documentId
      const serverRedirect = !!d.transitionQualifiers?.includes("server_redirect") && !d.transitionQualifiers?.includes("client_redirect")
      const allowOpaque = s.phase === "provider" && (sameDoc || (d.tabId !== s.popup && (d.transitionType === "form_submit" || serverRedirect)))
      // Off the provider's sign-in pages, or sending the person anywhere but home: stop, untouched.
      if (!this.step(s, d.url, allowOpaque)) return this.end(s)
      s.phase = "provider"
      s.documentId = d.documentId
      s.lastProviderUrl = d.url
      s.choosing = undefined
    }
    else if (s.phase === "provider" && origin === s.home.origin) {
      s.phase = "return"
      // Home again in the chain's own tab, by a navigation off a provider
      // page that sent it here (not a popup coming back or closing).
      const back = s.lastProviderUrl ? returnsTo(s.provider, s.lastProviderUrl, s.site, s.link ? [...s.origins] : undefined) : "none"
      s.returnedHome = d.tabId === s.home.tabId && s.providerActions > 0 && (back === "home" || (back === "none" && s.verifiedHome === true))
    }
    // An email-first site's next step, after the chain submitted its email: still the entry.
    else if (s.phase === "entry" && s.identifierSent && origin === s.home.origin && d.tabId === s.home.tabId && d.documentId) s.home = { ...s.home, documentId: d.documentId }
    else if (s.phase === "entry") this.end(s)
  }

  /**
   * An origin of the home's site, not the home itself, that the site's own
   * popup or navigation passes through on its way to the provider (an auth
   * handler on sso.example.com): taken only as the popup's first document
   * or through a redirect (`way`), soon after the chain clicked the site's
   * provider button, before any provider page, at most twice. From then its
   * return URLs count as home for an unlinked chain (see step). Origins,
   * not hosts: the home's host over http or on another port is no hop.
   */
  private hop(s: Chain, url: URL, way: boolean): boolean {
    if (s.origins.has(url.origin)) return url.origin !== s.home.origin
    if (!way || s.lastProviderUrl || !s.opening || Date.now() - s.opening > HOP_MS || s.hops >= MAX_HOPS) return false
    if (!secure(url) || url.hostname.toLowerCase() === new URL(s.home.origin).hostname || siteOf(url.hostname.toLowerCase()) !== s.site || isProviderPage(s.provider, url.href)) return false
    s.hops++
    s.origins.add(url.origin)
    return true
  }
  /** A same-site origin the chain already passed through (see hop). */
  private transit(s: Chain, origin: string): boolean {
    return origin !== s.home.origin && s.origins.has(origin)
  }

  async loaded(d: { tabId: number; frameId: number }) {
    const s = this.chain(d.tabId)
    if (s && d.frameId === 0 && d.tabId === s.tab) await this.checkTop(s)
  }
  async closed(tab: number) {
    this.generations.delete(tab)
    const s = this.chain(tab)
    if (!s) return
    if (tab === s.home.tabId) return this.end(s)
    s.tab = s.home.tabId
    s.phase = "return"
    await this.checkTop(s)
  }
  /** Existing outcome judge may confirm the destination, never the provider. */
  async signedIn(tab: number) {
    const s = this.chain(tab)
    if (!s || tab !== s.home.tabId || s.phase !== "return") return
    const { target } = await topTarget(tab)
    if (target?.origin === s.home.origin && this.live(s)) this.end(s, SIGNED_IN)
  }
}


