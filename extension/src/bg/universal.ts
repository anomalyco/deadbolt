import { authState, SIGNED_IN_MS, SIGNIN_SETTING, signInOn, type AuthReport } from "../auth-state"
import { isSignInPage, listAtProvider, provider as providerOf, providerForPage, savedForSignInOrigin } from "../signin"
import { Unlocker, type PendingUnlock } from "./unlock"
import type { ProviderChain } from "./provider-chain"
import type { MenuLoadReply, PickReply, SignInReply, UnlockReply } from "../messages"
import type { Account } from "../protocol"
import { Autofill, fillError, menuIcons, oneRowEach, resizeMessage } from "./autofill"
import { iconSettings } from "../ui/icon-store"
import { HostError, type VaultBackend } from "./backend"
import { menuFrameOf, sendToFrame, targetFor, topTarget, type FrameTarget } from "./frames"
import { pageOf } from "./pages"
import { hostHash } from "./site-icons"
import { ownsProviderSite, siteOf } from "./site"

interface Offer extends FrameTarget {
  at: number
  accounts: Account[]
  /** The known providers whose buttons the page showed (see providerAccounts). */
  providers: string[]
  /** The page it was offered on: its URL less any #fragment (see pageOf). */
  page: string
  menuDocumentId?: string
  /** The login frame whose sign-in form the offer fills, on a page with no form of its own (see Autofill.framedLogin). */
  frame?: FrameTarget
  picked?: boolean
  cancelled?: boolean
  locked?: boolean
  resuming?: Promise<void>
}
interface Memory {
  signedIn?: number
  /** A site's provider buttons as first probed (see allowedProviders). */
  probedProviders?: { ids: string[]; until: number }
}
/** An offer's authority lasts this long between renewals (see UniversalSignIn.token). */
const OFFER_MS = 60_000
/** How long a site's first set of provider buttons is the most it may ask about (see allowedProviders). */
const PROVIDERS_PINNED_MS = 10 * 60_000
/** At most this many tabs' page loads are remembered as offered. */
const MAX_OFFERED = 500

/** The corner offer, with "Offer to sign in" on. */
export class UniversalSignIn {
  private offers = new Map<string, Offer>()
  /** Each tab's check under way: one at a time, and a check that comes meanwhile waits for it (see checkTarget). */
  private checking = new Map<number, Promise<void>>()
  /** Tabs whose check (a frame's recheck, or the page's own) deferred while an inline fill menu was open: the page URL, and whether it showed a provider button. */
  private pendingRecheck = new Map<number, { page: string; provider: boolean }>()
  private recheckSeq = new Map<number, number>()
  private lists = new Map<string, { at: number; accounts: Account[] }>()
  /** Pages (by what of a sign-in they show, URL included, see content.ts) that got no offer: not probed again until the vault changes, or ten minutes. */
  private nothing = new Map<string, number>()
  /**
   * Each tab's page load that has had an offer (offerKey): one each, however
   * it went (put away, picked, or closed by the page). A reload, a page back
   * from the back/forward cache (navigated), or an app's move to another path
   * or query is a new page load and may get one again; a #fragment or a
   * re-render of the same URL is not. An offer closed under the person (lock,
   * the setting going off) gives its page load back (closeAll).
   */
  private offered = new Map<number, string>()
  /** Non-login page loads already judged ineligible while locked: skipped without probing until navigation or unlock. */
  private lockedSkipped = new Map<number, string>()
  private on?: Promise<boolean>
  private waitingTabs = new Map<number, FrameTarget>()
  private lockedShown = new Set<string>()
  readonly unlocker: Unlocker
  constructor(private host: VaultBackend, private autofill: Autofill, private occupied: (tab: number) => boolean, private providers: ProviderChain) {
    let wasConnecting = host.status.state === "connecting"
    host.onChange((status) => {
      const connected = wasConnecting && status.state !== "connecting"
      wasConnecting = status.state === "connecting"
      this.lists.clear()
      this.nothing.clear()
      this.lockedSkipped.clear()
      if (status.state !== "ready") {
        this.pendingRecheck.clear()
        this.closeOffers()
        if (connected && status.state === "locked" && this.host.capabilities.includes("unlock-prompt")) {
          for (const target of this.waitingTabs.values()) void sendToFrame(target, { type: "db:signin-retry" })
        }
        return
      }
      this.lockedShown.clear()
      for (const target of this.waitingTabs.values()) void sendToFrame(target, { type: "db:signin-retry" })
      this.waitingTabs.clear()
      for (const [token, o] of this.offers) if (o.locked) void this.resumeUnlock({ token, tabId: o.tabId, at: Date.now() })
    })
    // Refresh the offer before Unlocker resumes the menu that requested focus.
    // An offer kept to be read goes once read, unless it's a locked one again.
    this.unlocker = new Unlocker(host, (p) => this.resumeUnlock(p, true), () => {
      if (this.host.status.state !== "locked") this.closeOffers()
    })
    chrome.storage.onChanged?.addListener((changes, area) => {
      if (area !== "local" || !(SIGNIN_SETTING in changes)) return
      this.on = undefined
      if (!signInOn(changes[SIGNIN_SETTING].newValue)) {
        this.offered.clear()
        this.lockedSkipped.clear()
        this.lockedShown.clear()
        this.pendingRecheck.clear()
        this.recheckSeq.clear()
        void this.closeAll()
      }
    })
  }

  /** Memoized until the setting changes; a failed read is retried next time. */
  private enabled() {
    const on = this.on ??= chrome.storage.local.get(SIGNIN_SETTING).then((s) => signInOn(s[SIGNIN_SETTING]))
    on.catch(() => { if (this.on === on) this.on = undefined })
    return on.catch(() => false)
  }
  /** Each origin's memory key, hashed once (see hostHash). */
  private keys = new Map<string, Promise<string>>()
  private key(origin: string) {
    let key = this.keys.get(origin)
    if (!key) {
      if (this.keys.size >= 100) this.keys.delete(this.keys.keys().next().value!)
      key = hostHash(origin).then((h) => `signin-memory:${h}`)
      key.catch(() => this.keys.delete(origin))
      this.keys.set(origin, key)
    }
    return key
  }
  private async memory(origin: string): Promise<Memory> {
    const key = await this.key(origin)
    return (await chrome.storage.session.get(key))[key] ?? {}
  }
  /** Writes one at a time: two read-modify-writes of the same entry never lose either change. */
  private memoryWrites = Promise.resolve()
  private remember(origin: string, change: Memory) {
    const write = this.memoryWrites.then(() => this.writeMemory(origin, change))
    this.memoryWrites = write.catch(() => {})
    return write
  }
  private async writeMemory(origin: string, change: Memory) {
    const key = await this.key(origin)
    await chrome.storage.session.set({ [key]: { ...await this.memory(origin), ...change } })
    const all = await chrome.storage.session.get(null)
    const now = Date.now()
    const entries = Object.entries(all).filter(([k]) => k.startsWith("signin-memory:")) as Array<[string, Memory]>
    const lasts = (v: Memory) => Math.max(v.signedIn ? v.signedIn + SIGNED_IN_MS : 0, v.probedProviders?.until ?? 0)
    // The newest hundred of each kind, apart: sign-ins on a site's many subdomains never evict its provider pin.
    const stale = (list: Array<[string, Memory]>) =>
      list.sort((a, b) => lasts(b[1]) - lasts(a[1])).filter(([, v], i) => i >= 100 || lasts(v) < now).map(([k]) => k)
    const old = [...stale(entries.filter(([, v]) => !v.probedProviders)), ...stale(entries.filter(([, v]) => !!v.probedProviders))]
    if (old.length) await chrome.storage.session.remove(old)
  }

  /**
   * For a pick that would sign in (Autofill.signedOut): a fresh probe of the
   * top page finds it signed out, and no sign-in is remembered there lately.
   */
  async signedOutNow(target: FrameTarget, framed = false, agent = false): Promise<boolean> {
    if (target.frameId !== 0) return false
    const facts = await this.probe(target, true, agent)
    if (!facts) return false
    const recent = agent ? false : this.quiet(await this.memory(target.origin))
    return framed ? !recent && framedSignedOut(facts, true) : authState(facts, recent) === "signed-out"
  }

  /** The existing save/outcome judge confirmed a sign-in; no new heuristic. */
  async signedIn(tabId: number) {
    if (!await this.enabled()) return
    const { target } = await topTarget(tabId)
    if (target) await this.remember(target.origin, { signedIn: Date.now() })
  }

  async signedOut(sender: chrome.runtime.MessageSender) {
    const target = await targetFor(sender)
    if (target?.frameId === 0) await this.remember(target.origin, { signedIn: 0 })
  }

  /** Drops cached lists for `origin` so updated daemon frecency ranking takes effect immediately. */
  forgetList(origin: string) {
    this.lists.delete(origin)
    this.lists.delete(`provider:${origin}`)
  }

  /** A site with none keeps its empty list until the vault changes (see the constructor); others for five seconds. */
  private async accounts(origin: string, fresh = false): Promise<Account[]> {
    const cached = this.lists.get(origin)
    if (!fresh && cached && (!cached.accounts.length || Date.now() - cached.at < 5000)) return cached.accounts
    const list = await this.host.send({ type: "list", origin })
    const accounts = list.accounts.filter((a) => (a.hasPassword || a.signIn) && a.urls.some((u) => savedForSignInOrigin(u, origin)))
    if (this.lists.size >= 100) this.lists.delete(this.lists.keys().next().value!)
    this.lists.set(origin, { at: Date.now(), accounts })
    return accounts
  }
  /**
   * The person's own accounts at the providers whose "Sign in with …"
   * buttons the page shows: logins saved at a provider's own sign-in host
   * (savedAtProvider), each offered as "Sign in with Google · <account>",
   * a pick of which starts the provider chain for it (see pick). Not one a
   * site login already links to. Most used first, as the vault lists them.
   */
  private async providerAccounts(ids: string[], site: Account[], home: string, fresh = false): Promise<Account[]> {
    const linked = (p: string, username: string) => site.some((a) => a.signIn?.provider === p && a.signIn.account?.trim().toLowerCase() === username.trim().toLowerCase())
    const found: Account[] = []
    const homeSite = siteOf(new URL(home).hostname)
    for (const id of ids) {
      const p = providerOf(id)
      // Never on a site of the provider's own (gist.github.com, sites.google.com).
      if (ownsProviderSite(p, homeSite)) continue
      const at = await listAtProvider(p, async (origin) => {
        // Kept apart from the site lists (see accounts), which are filtered.
        // Until the vault changes (see the constructor), not per check.
        const key = `provider:${origin}`
        const cached = this.lists.get(key)
        const listed = !fresh && cached ? cached.accounts : (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? []
        if (this.lists.size >= 100) this.lists.delete(this.lists.keys().next().value!)
        this.lists.set(key, { at: Date.now(), accounts: listed })
        return listed
      })
      for (const a of at) {
        const username = a.username!.trim()
        // A provider login saved for the site too is already listed as the site's own.
        if (linked(p.id, username) || site.some((x) => x.ref === a.ref) || found.some((f) => f.ref === a.ref)) continue
        found.push({ ...a, title: p.name, hasPassword: false, hasTotp: false, signIn: { provider: p.id, account: username } })
      }
    }
    return found
  }
  /** `fresh` skips the page's short report cache, for the guarded pick. */
  private probe(target: FrameTarget, fresh = false, agent = false) {
    return sendToFrame<AuthReport>(target, { type: "db:auth-probe", ...(fresh ? { fresh } : {}), ...(agent ? { agent: true as const } : {}) })
  }
  private rememberNothing(signal: string) {
    if (this.nothing.size >= 200) this.nothing.delete(this.nothing.keys().next().value!)
    this.nothing.set(signal, Date.now() + 10 * 60_000)
  }
  private open(tabId: number) { return [...this.offers.values()].some((o) => o.tabId === tabId) }
  /**
   * Closes the offers of a vault that isn't ready. Kept: a locked offer
   * while the vault is locked, while it waits on the unlock it asked for, or
   * just told why that failed (bg/unlock.ts told).
   */
  private closeOffers() {
    const state = this.host.status.state
    if (state === "ready") return
    for (const [token, o] of this.offers) {
      if (o.locked && (state === "locked" || this.unlocker.waiting(token) || this.unlocker.told(token))) continue
      if (!o.picked && !o.cancelled) {
        this.offered.delete(o.tabId)
        if (o.locked) this.lockedShown.delete(siteOf(new URL(o.origin).hostname)!)
      }
      o.cancelled = true
      this.providers.stop(o.tabId)
      this.autofill.clearCornerPill(o.tabId, token)
      this.offers.delete(token)
      void sendToFrame(o, { type: "db:close-menu", token })
    }
  }

  private remembered(tabId: number, key: string) {
    this.offered.delete(tabId)
    if (this.offered.size >= MAX_OFFERED) this.offered.delete(this.offered.keys().next().value!)
    this.offered.set(tabId, key)
  }
  /** Picks on their way (a fresh probe, a chain or a sign-in started): a reload waits for them (bg/reload.ts). */
  private picking = 0
  /** Only a pick or unlock prompt holds reload; passive offers close before it. */
  busy(): boolean { return this.picking > 0 || this.unlocker.waiting() }
  /** Runs `work` counted as a pick on its way. */
  private async duringPick<T>(work: () => Promise<T>): Promise<T> {
    this.picking++
    try {
      return await work()
    } finally {
      this.picking--
    }
  }
  /** A fresh sign-in on this origin: don't probe at all. */
  private quiet(memory: Memory) {
    return Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS
  }

  /**
   * A page that shows something of a sign-in asks once per change (see
   * content.ts askAboutSignIn). "retry": a transient ceremony is under way on
   * this tab; locked/disconnected tabs register in waitingTabs and wake via
   * db:signin-retry push instead of polling.
   */
  async check(sender: chrome.runtime.MessageSender, signal?: unknown, provider = false): Promise<"retry" | undefined> {
    const target = await targetFor(sender)
    if (!target || target.frameId !== 0) return
    return this.checkTarget(target, pageOf(sender.url ?? target.origin), signal, provider)
  }

  /**
   * A login frame of the tab reported its sign-in form, which may come after
   * the top page's own check found nothing to offer: the top page is checked
   * again (see Autofill.framedLogin).
   */
  async recheck(tabId: number, provider = false) {
    // A check deferred meanwhile that saw a provider button keeps saying so.
    provider ||= this.pendingRecheck.get(tabId)?.provider === true
    this.pendingRecheck.delete(tabId)
    const seq = (this.recheckSeq.get(tabId) ?? 0) + 1
    this.recheckSeq.set(tabId, seq)
    // A check already under way may have looked before the frame reported: try again once it's done.
    for (let tries = 0; tries < 4; tries++) {
      const { target, url } = await topTarget(tabId)
      if (!target || !url || this.recheckSeq.get(tabId) !== seq) return
      const page = pageOf(url.href)
      const res = await this.checkTarget(target, page, undefined, provider, true)
      if (this.recheckSeq.get(tabId) !== seq) return
      if (res !== "retry") {
        this.pendingRecheck.delete(tabId)
        return
      }
      if (this.autofill.menuOpen(tabId)) {
        this.pendingRecheck.set(tabId, { page, provider })
        return
      }
      if (tries < 3) await new Promise((r) => setTimeout(r, 400))
    }
  }

  /** An inline menu closed without a pick: run one deferred framed recheck if waiting. */
  menuClosed(tabId: number) {
    const pending = this.pendingRecheck.get(tabId)
    if (!pending) return
    this.pendingRecheck.delete(tabId)
    void this.recheck(tabId, pending.provider)
  }

  /** Drops any deferred framed recheck for `tabId` (e.g. after a fill). */
  clearPendingRecheck(tabId: number) {
    this.pendingRecheck.delete(tabId)
    this.recheckSeq.set(tabId, (this.recheckSeq.get(tabId) ?? 0) + 1)
  }

  /** Whether the tab shows a corner offer now (not one picked or put away). */
  showing(tabId: number): boolean {
    return [...this.offers.values()].some((o) => o.tabId === tabId && !o.picked && !o.cancelled)
  }

  private async checkTarget(target: FrameTarget, page: string, signal?: unknown, provider = false, fromFrame = false, waited = false): Promise<"retry" | undefined> {
    // Another check of the tab under way (the locked offer's probe as the
    // vault unlocks, a frame's recheck): this one looks again once it's done,
    // rather than answering "retry" and leaving the page to ask in five seconds.
    const running = this.checking.get(target.tabId)
    if (running) {
      if (waited) return "retry"
      await running
      // Unless the tab has moved on meanwhile (an app's route): this check is for the page it was asked for.
      const now = await topTarget(target.tabId)
      if (now.target?.documentId !== target.documentId || !now.url || pageOf(now.url.href) !== page) return "retry"
      return this.checkTarget(target, page, signal, provider, fromFrame, true)
    }
    const key = offerKey(target.documentId, page)
    // A page load the browser hasn't told of yet (an app's move can be
    // reported after its own first check, see navigated): the one before it
    // is done. Another document counts only if it is the tab's current one,
    // so a late word from one unloading never ends its successor's offer.
    const before = this.offered.get(target.tabId) ?? this.lockedSkipped.get(target.tabId)
    if (before !== undefined && before !== key) {
      if (before.startsWith(`${target.documentId}\n`)) await this.navigated(target.tabId, page)
      else if ((await chrome.webNavigation.getFrame({ tabId: target.tabId, frameId: 0 }).catch(() => null))?.documentId === target.documentId) await this.navigated(target.tabId)
      else return
    }
    // Cheapest first. An open offer stays until navigation, pick, dismissal,
    // lock or the setting going off; it is never re-probed, and its page load gets no other.
    if (this.showing(target.tabId) || this.offered.get(target.tabId) === key) return
    // A pick's pill from the page before (an app's move, see navigated) is still saying how it went: ask again once it's gone.
    if (this.open(target.tabId) || this.checking.has(target.tabId)) return "retry"
    if (this.occupied(target.tabId) || this.providers.active(target.tabId)) {
      // An inline menu open (its own Unlock row, say): the page is checked again the moment it closes unpicked (menuClosed).
      if (this.autofill.menuOpen(target.tabId)) this.pendingRecheck.set(target.tabId, { page, provider: provider || this.pendingRecheck.get(target.tabId)?.provider === true })
      return "retry"
    }
    const shown = typeof signal === "string" && signal.length <= 4096 ? signal : undefined
    if (this.host.status.state !== "ready") {
      if (this.waitingTabs.size >= 100) this.waitingTabs.delete(this.waitingTabs.keys().next().value!)
      this.waitingTabs.set(target.tabId, target)
      if (!shown || (this.nothing.get(shown) ?? 0) <= Date.now()) await this.offerLocked(target, page, key, shown, fromFrame)
      return
    }
    // A page as it is that got no offer before isn't probed again (see nothing),
    // unless a login frame just reported its form after the top page's first check.
    if (shown && !fromFrame && (this.nothing.get(shown) ?? 0) > Date.now()) return
    if (shown && fromFrame) this.nothing.delete(shown)
    const done = this.startCheck(target.tabId)
    try {
      if (!await this.enabled() || this.quiet(await this.memory(target.origin))) return
      if (await this.autofill.signingIn(target.tabId)) return "retry"
      const own = await this.accounts(target.origin)
      // A page may also host its sign-in inside a verified login frame (even when a login is saved for the top origin).
      const framed = await this.autofill.framedLogin(target)
      // Nothing saved for the site: only a provider button or framed login could offer anything, so no probe without one.
      if (own.length > 50 || (!own.length && !provider && !framed?.accounts.length)) return
      const facts = await this.probe(target)
      if (!facts) return
      // This page as it is got no offer: don't probe it again (see nothing),
      // unless a transient challenge or uncertainty blocked judgement.
      const transient = facts.challenge || facts.uncertain
      const none = () => {
        if (shown && !transient) this.rememberNothing(shown)
        return !fromFrame && facts.challenge ? "retry" : undefined
      }
      if (facts.signOut) await this.remember(target.origin, { signedIn: Date.now() })
      const useFramed = !facts.loginForm && !!framed?.accounts.length && framedSignedOut(facts, framed)
      if (!useFramed && (authState(facts) !== "signed-out" || !facts.action)) return none()
      if (this.open(target.tabId)) return
      // The site's own logins first, then the person's provider accounts for its provider buttons; at most 50.
      const providers = await this.allowedProviders(target.origin, facts.providers)
      // When the top page has no login form of its own and a verified login frame is open, offer framed fill directly
      // rather than attempting top-page automatic sign-in against a missing top form.
      const frame = useFramed ? framed!.frame : undefined
      const siteAccounts = facts.providerOnly ? own.filter((a) => !!a.signIn).map((a) => (a.hasPassword ? { ...a, hasPassword: false, hasTotp: false } : a)) : own
      const accounts = frame
        ? framed!.accounts.slice(0, 50)
        : [...oneRowEach(siteAccounts, target.origin), ...(await this.providerAccounts(providers, own, target.origin))].slice(0, 50)
      if (!accounts.length) return none()
      if (this.open(target.tabId) || this.offered.get(target.tabId) === key) return
      if (!await this.enabled() || this.host.status.state !== "ready" || this.quiet(await this.memory(target.origin))) return
      if (this.occupied(target.tabId)) return "retry"
      const token = crypto.randomUUID()
      // Listed and remembered before it's sent, so a lock, a move or a closed tab meanwhile finds it.
      this.offers.set(token, { ...target, page, at: Date.now(), accounts, providers, ...(frame ? { frame } : {}) })
      this.remembered(target.tabId, key)
      if (!await sendToFrame(target, { type: "db:signin-offer", token })) {
        this.offers.delete(token)
        if (this.offered.get(target.tabId) === key) this.offered.delete(target.tabId)
      } else if (!this.offers.has(token)) {
        // Put away while it was on its way: the page takes it down again.
        await sendToFrame(target, { type: "db:close-menu", token })
      }
    } finally { done() }
  }

  /** Marks the tab's check under way until the returned function says it's done. */
  private startCheck(tabId: number): () => void {
    let finish!: () => void
    const running = new Promise<void>((r) => (finish = r))
    this.checking.set(tabId, running)
    return () => {
      if (this.checking.get(tabId) === running) this.checking.delete(tabId)
      finish()
    }
  }

  /**
   * The provider buttons a site may ask about: those its pages first showed,
   * pinned for ten minutes across every origin of the site, and only while a
   * page still shows every one of them. A page that rotated its buttons, or
   * its subdomains, through the providers, or showed them all and then one at
   * a time, could otherwise learn from whether an offer came which ones the
   * vault holds an account at; one that leaves out any of the first-shown
   * buttons gets none. Concurrent checks for one site share one turn.
   */
  private providerTurns = new Map<string, Promise<string[]>>()
  private async allowedProviders(origin: string, raw: unknown): Promise<string[]> {
    const ids = cleanProviders(raw)
    if (!ids.length) return ids
    const site = `providers:${siteOf(new URL(origin).hostname) ?? origin}`
    let turn = this.providerTurns.get(site)
    if (!turn) {
      turn = (async () => {
        const prior = (await this.memory(site)).probedProviders
        if (prior && prior.until > Date.now()) return prior.ids
        await this.remember(site, { probedProviders: { ids, until: Date.now() + PROVIDERS_PINNED_MS } })
        return ids
      })()
      this.providerTurns.set(site, turn)
    }
    try {
      const allowed = await turn
      return allowed.every((id) => ids.includes(id)) ? ids.filter((id) => allowed.includes(id)) : []
    } finally {
      if (this.providerTurns.get(site) === turn) this.providerTurns.delete(site)
    }
  }

  /**
   * The tab's top page moved. With no `url`, a document committed (a load,
   * a reload, or a page back from the back/forward cache, which keeps its
   * document): whatever was offered is done, and the page may be offered
   * again. With `url`, an app moved without loading (history.pushState):
   * only a move to another path or query is a new page, and an offer a
   * quicker check already opened for that page stays.
   */
  async navigated(tabId: number, url?: string) {
    if (url === undefined) {
      this.clearPendingRecheck(tabId)
      this.offered.delete(tabId)
      this.lockedSkipped.delete(tabId)
      return this.closeTab(tabId)
    }
    const page = pageOf(url)
    if (this.pendingRecheck.has(tabId) && this.pendingRecheck.get(tabId)?.page !== page) this.clearPendingRecheck(tabId)
    const offered = this.offered.get(tabId)
    if (offered !== undefined && offered.slice(offered.indexOf("\n") + 1) !== page) {
      this.clearPendingRecheck(tabId)
      this.offered.delete(tabId)
    }
    const skipped = this.lockedSkipped.get(tabId)
    if (skipped !== undefined && skipped.slice(skipped.indexOf("\n") + 1) !== page) this.lockedSkipped.delete(tabId)
    for (const [token, o] of this.offers) if (o.tabId === tabId && o.page !== page) {
      // A pick's pill rides out the move its sign-in made (an app going from
      // /login to /apps): it ends itself as the sign-in does (bg/corner-pill.ts).
      if (o.picked && !o.cancelled) continue
      this.autofill.clearCornerPill(o.tabId, token)
      this.offers.delete(token)
      await sendToFrame(o, { type: "db:close-menu", token })
    }
  }

  /** The tab closed: nothing of it is kept. */
  forgetTab(tabId: number) {
    this.pendingRecheck.delete(tabId)
    this.recheckSeq.delete(tabId)
    this.offered.delete(tabId)
    this.lockedSkipped.delete(tabId)
    void this.closeTab(tabId)
  }

  async popupProviderAccounts(tabId: number, origin: string, own: Account[]): Promise<Account[]> {
    if (this.host.status.state !== "ready" || !(await this.enabled())) return []
    const target = (await topTarget(tabId)).target
    if (!target || target.origin !== origin) return []
    const facts = await this.probe(target, true)
    if (!facts || authState(facts) !== "signed-out") return []
    return this.providerAccounts(await this.allowedProviders(origin, facts.providers), own, origin, true)
  }

  async popupSignIn(tabId: number, ref: string): Promise<PickReply> {
    const target = (await topTarget(tabId)).target
    if (!target) return { ok: false, message: "This sign-in isn't available here." }
    const listed = await this.autofill.list(target.origin, true).catch((err: HostError) => err)
    if (listed instanceof Error) return { ok: false, message: fillError(listed) }
    const own = listed.accounts
    const extra = own.some((a) => a.ref === ref) ? [] : await this.popupProviderAccounts(tabId, target.origin, own)
    const account = [...own, ...extra].find((a) => a.ref === ref)
    return account ? this.autofill.popupSignIn(tabId, account, !own.some((a) => a.ref === ref)) : { ok: false, message: "That login isn't here anymore." }
  }

  /**
   * The locked offer, "Unlock Deadbolt": on a sign-in page that looks signed
   * out, once per site until the vault unlocks. A page whose sign-in is in a
   * login frame (Apple's, in App Store Connect) qualifies once that frame
   * reports its form (`fromFrame`, see recheck), even a page load already
   * skipped as no sign-in page before it did: the frame is the sign-in.
   */
  private async offerLocked(target: FrameTarget, page: string, key: string, shown?: string, fromFrame = false) {
    if (this.lockedSkipped.get(target.tabId) === key && !fromFrame) return
    const site = siteOf(new URL(target.origin).hostname)
    if (!site || this.lockedShown.has(site) || this.host.status.state !== "locked" || !this.host.capabilities.includes("unlock-prompt")) return
    // Marked before anything is awaited: a frame's recheck coming meanwhile waits for this one.
    const done = this.startCheck(target.tabId)
    try {
      if (!await this.enabled() || this.quiet(await this.memory(target.origin))) return
      const facts = await this.probe(target)
      const p = providerForPage(page)
      const provider = !!p && isSignInPage(p, page)
      // As an open vault's offer would list that frame's logins (see checkTarget): its form, and no session showing round it.
      const framed = !!facts && !facts.loginForm && framedSignedOut(facts, await this.autofill.loginFrameOf(target))
      // Unlocked meanwhile: what a locked look found says nothing of the open vault's offer, which the check waiting on this one makes.
      if (!facts || this.host.status.state !== "locked") return
      const transient = facts.challenge || facts.uncertain
      if (!(facts.loginRoute || provider || framed)) {
        if (!transient) {
          this.lockedSkipped.delete(target.tabId)
          if (this.lockedSkipped.size >= MAX_OFFERED) this.lockedSkipped.delete(this.lockedSkipped.keys().next().value!)
          this.lockedSkipped.set(target.tabId, key)
          if (shown) this.rememberNothing(shown)
        }
        return
      }
      if (!framed && (!facts.action || authState(facts) !== "signed-out" || !(facts.loginForm || facts.providers?.length || provider))) {
        if (shown && !transient) this.rememberNothing(shown)
        return
      }
      if (this.lockedSkipped.get(target.tabId) === key) this.lockedSkipped.delete(target.tabId)
      if (this.host.status.state !== "locked" || !await this.enabled() || this.open(target.tabId) || this.lockedShown.has(site)) return
      if (this.lockedShown.size >= 100) this.lockedShown.delete(this.lockedShown.values().next().value!)
      this.lockedShown.add(site)
      const token = crypto.randomUUID()
      this.offers.set(token, { ...target, page, at: Date.now(), accounts: [], providers: cleanProviders(facts.providers), locked: true })
      this.remembered(target.tabId, key)
      if (!await sendToFrame(target, { type: "db:signin-offer", token })) {
        this.offers.delete(token)
        if (this.offered.get(target.tabId) === key) this.offered.delete(target.tabId)
        this.lockedShown.delete(site)
      } else if (!this.offers.has(token)) {
        await sendToFrame(target, { type: "db:close-menu", token })
      }
    } finally { done() }
  }

  async menuUnlock(token: string, sender: chrome.runtime.MessageSender): Promise<UnlockReply> {
    const o = await this.token(token, sender)
    if (!o?.locked || o.picked) return { ok: false, message: "This menu has expired." }
    o.at = Date.now()
    if (this.host.status.state !== "ready") return this.unlocker.prompt({ tabId: o.tabId, token })
    await this.resumeUnlock({ tabId: o.tabId, token, at: Date.now() }, true)
    return { ok: true, app: false }
  }

  private async resumeUnlock(p: PendingUnlock, focus = false): Promise<void> {
    const o = this.offers.get(p.token)
    if (!o?.locked || o.cancelled || o.tabId !== p.tabId) return
    if (!o.resuming) o.resuming = (async () => {
      if (!await this.renew(o)) { await this.closeTab(o.tabId); return }
      if (this.offers.get(p.token) !== o || o.cancelled || this.host.status.state !== "ready") return
      o.locked = false
      await chrome.runtime.sendMessage({ type: "db:menu-refresh", token: p.token }).catch(() => {})
    })()
    try {
      await o.resuming
      if (focus && this.offers.get(p.token) === o && !o.locked && !o.cancelled && this.host.status.state === "ready")
        await sendToFrame(o, { type: "db:menu-resumed", token: p.token })
    } finally { o.resuming = undefined }
  }

  owns(token: string) { return this.offers.has(token) }
  private async token(token: string, sender: chrome.runtime.MessageSender, parent?: string) {
    const o = this.offers.get(token)
    if (!o || !sender.documentId || sender.tab?.id !== o.tabId) return null
    if (!o.menuDocumentId) {
      if (parent === undefined || !await menuFrameOf(sender, o, parent)) return null
      o.menuDocumentId = sender.documentId
    }
    if (o.menuDocumentId !== sender.documentId) return null
    // Out of time and not yet picked: renewed quietly while the page still
    // qualifies, else the offer goes. It never says it expired.
    if (Date.now() - o.at > OFFER_MS && !o.picked && !o.locked && !(await this.renew(o))) {
      await this.closeTab(o.tabId)
      return null
    }
    return o
  }
  /** An open offer past its time: the page still signed out (a fresh probe) with accounts to offer, so it lives on with them. */
  private async renew(o: Offer): Promise<boolean> {
    try {
      if (o.cancelled || !await this.enabled() || this.host.status.state !== "ready") return false
      const facts = await this.probe(o, true)
      const memory = await this.memory(o.origin)
      const recent = Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS
      const own = await this.accounts(o.origin, true)
      const framed = await this.autofill.framedLogin(o)
      const useFramed = !!facts && !facts.loginForm && !!framed?.accounts.length && framedSignedOut(facts, framed)
      if (!facts || recent || (!useFramed && (!facts.action || authState(facts) !== "signed-out"))) return false
      if (o.locked) o.providers = await this.allowedProviders(o.origin, facts.providers)
      // A locked offer on a page whose sign-in is framed (with no top login form) lists that frame's logins once unlocked.
      o.frame = useFramed ? framed!.frame : undefined
      const siteAccounts = facts.providerOnly ? own.filter((a) => !!a.signIn).map((a) => (a.hasPassword ? { ...a, hasPassword: false, hasTotp: false } : a)) : own
      const accounts = o.frame
        ? framed!.accounts.slice(0, 50)
        : [...oneRowEach(siteAccounts, o.origin), ...(await this.providerAccounts(o.providers, own, o.origin, true))].slice(0, 50)
      if (!accounts.length || o.cancelled || this.host.status.state !== "ready") return false
      o.accounts = accounts
      o.at = Date.now()
      return true
    } catch {
      return false
    }
  }
  async load(token: string, sender: chrome.runtime.MessageSender, parent: string): Promise<MenuLoadReply | null> {
    let o = await this.token(token, sender, parent)
    if (o?.resuming) {
      await o.resuming
      o = this.offers.get(token) ?? null
    }
    if (o?.locked && !o.picked && await this.enabled() && this.host.status.state === "locked")
      return { kind: "status", status: this.host.status, unlock: true, universal: true, site: new URL(o.origin).hostname }
    if (!(o && !o.locked && !o.picked && await this.enabled() && this.host.status.state === "ready")) return null
    const icons = (await iconSettings()).menu ? await menuIcons(o.accounts) : undefined
    const allowed = o.frame ? await Promise.all(o.accounts.map((a) => this.autofill.signInAllowed(o.frame!, a))) : null
    const signsInRefs = allowed ? o.accounts.filter((_, i) => allowed[i]).map((a) => a.ref) : undefined
    const fillsOnly = !!o.frame && !signsInRefs?.length
    return { kind: "accounts", site: new URL((o.frame ?? o).origin).hostname, accounts: o.accounts, focused: "username", universal: true, ...(fillsOnly ? { fillsOnly: true } : signsInRefs && signsInRefs.length < o.accounts.length ? { signsIn: signsInRefs } : {}), ...(icons ? { icons } : {}) }
  }
  async pick(token: string, ref: string, sender: chrome.runtime.MessageSender, provider = false, submit?: boolean): Promise<PickReply> {
    return this.duringPick(() => this.pickOffered(token, ref, sender, provider, submit))
  }

  private async pickOffered(token: string, ref: string, sender: chrome.runtime.MessageSender, provider = false, submit?: boolean): Promise<PickReply> {
    const o = await this.token(token, sender)
    // Gone (see token): the surface is on its way out, and says nothing.
    if (!o || o.picked || !await this.enabled() || this.host.status.state !== "ready") return { ok: false, message: "" }
    // Consume before awaiting a probe; keep dismissal authority while the
    // frame says "Continuing sign-in", so Escape there still cancels.
    o.picked = true
    if (o.frame) return this.pickFramed(o, token, ref, submit)
    const own = await this.accounts(o.origin, true)
    const fresh = [...own, ...(await this.providerAccounts(o.providers, own, o.origin, true))]
    const account = fresh.find((a) => a.ref === ref && o.accounts.some((saved) => saved.ref === ref))
    // One of the person's provider accounts, not a login saved for the site (see providerAccounts).
    const unlinked = !!account && !own.some((a) => a.ref === ref)
    const facts = account && await this.probe(o, true)
    const memory = await this.memory(o.origin)
    if (o.cancelled || !account || !facts?.action || authState(facts, Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS) !== "signed-out")
      return { ok: false, message: "The page changed. Nothing was filled." }
    // Only a pick of a provider-linked sign-in, with the account and the
    // provider's sign-in hosts known, starts a chain. Every other pick, a
    // plain login on a provider's own host included, is the ordinary
    // automatic sign-in; a provider Deadbolt has no hosts for (Okta, a
    // custom one) gets the site's button pointed at, as before.
    const chain = provider && !!account.signIn?.account && providerOf(account.signIn.provider).hosts.length > 0
    let reply: PickReply
    if (chain) {
      await this.autofill.stopAutomatic(o.tabId)
      if (o.cancelled) return { ok: true }
      // Start the chain at once, but take the offer down first: a surface still
      // in the top right while it probes would sit over the provider's own
      // buttons. It stays listed until the start settles, so an Escape in
      // "Continuing sign-in" still finds it and cancels the chain (see
      // dismiss, closed).
      await sendToFrame(o, { type: "db:close-menu", token })
      if (o.cancelled) {
        this.offers.delete(token)
        return { ok: true }
      }
      try { reply = await this.providers.start(o, account, unlinked) } finally { this.offers.delete(token) }
    } else if (unlinked || (facts.providerOnly && !(provider && account.signIn))) return { ok: false, message: "The page changed. Nothing was filled." }
    else reply = await this.autofill.startAutomatic(o, account, facts.action, provider, () => !!o.cancelled, { top: o, token })
    if (o.cancelled) {
      this.providers.stop(o.tabId)
      await this.autofill.stopAutomatic(o.tabId)
    }
    return reply
  }
  /**
   * A pick on an offer for a framed sign-in: the frame still holds the one
   * sign-in form (a fresh look), the page still shows no sign-out, and the
   * login is still one it listed. It fills that frame as a menu pick would,
   * never submitting (see Autofill.fillFramed).
   */
  private async pickFramed(o: Offer, token: string, ref: string, submit?: boolean): Promise<PickReply> {
    const changed = { ok: false, message: "The page changed. Nothing was filled." }
    const framed = await this.autofill.framedLogin(o)
    const facts = await this.probe(o, true)
    const memory = await this.memory(o.origin)
    if (o.cancelled || !framed || framed.frame.documentId !== o.frame?.documentId || !facts || !framedSignedOut(facts, framed) || Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS) return changed
    if (!o.accounts.some((a) => a.ref === ref) || !framed.accounts.some((a) => a.ref === ref)) return changed
    const reply = await this.autofill.fillFramed(o, framed.frame, ref, token, () => !!o.cancelled, submit)
    if (o.cancelled) await this.autofill.stopAutomatic(o.tabId)
    return reply
  }

  async provider(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<SignInReply> {
    const name = this.offers.get(token)?.accounts.find((a) => a.ref === ref)?.signIn?.provider
    if (!name) return { ok: false, message: "That provider isn't here anymore." }
    const reply = await this.pick(token, ref, sender, true)
    return reply.ok ? { ok: true, found: true, provider: name } : reply
  }
  async resize(token: string, sender: chrome.runtime.MessageSender, height: number, width?: unknown, mode?: unknown, lift?: unknown) {
    const o = await this.token(token, sender)
    if (o) await sendToFrame(o, resizeMessage(token, height, width, mode, lift))
  }
  async dismiss(token: string, sender: chrome.runtime.MessageSender) {
    const o = await this.token(token, sender)
    if (!o) return
    o.cancelled = true
    this.providers.stop(o.tabId)
    if (o.picked) await this.autofill.stopAutomatic(o.tabId)
    await this.closeTab(o.tabId)
  }
  closed(token: string, sender: chrome.runtime.MessageSender, dismissed = false) {
    const o = this.offers.get(token)
    if (o && o.tabId === sender.tab?.id && o.documentId === sender.documentId) {
      if (dismissed) o.cancelled = true
      if (dismissed && o.picked) {
        this.providers.stop(o.tabId)
        void this.autofill.stopAutomatic(o.tabId)
      }
      if (this.unlocker.pending?.token === token) this.unlocker.pending = null
      this.autofill.clearCornerPill(o.tabId, token)
      this.offers.delete(token)
    }
  }
  /** Dismisses an unpicked corner offer on `tabId` (e.g. when the user explicitly clicks into a verified login frame). */
  async dismissOffer(tabId: number) {
    this.clearPendingRecheck(tabId)
    for (const [token, o] of this.offers) {
      if (o.tabId !== tabId || o.picked || o.cancelled) continue
      o.cancelled = true
      if (this.unlocker.pending?.token === token) this.unlocker.pending = null
      this.autofill.clearCornerPill(tabId, token)
      this.offers.delete(token)
      await sendToFrame(o, { type: "db:close-menu", token })
    }
  }
  async closeTab(tabId: number) {
    this.waitingTabs.delete(tabId)
    this.autofill.clearCornerPill(tabId)
    if (this.unlocker.pending?.tabId === tabId) this.unlocker.pending = null
    for (const [token, o] of this.offers) if (o.tabId === tabId) {
      this.offers.delete(token)
      await sendToFrame(o, { type: "db:close-menu", token })
    }
  }
  async closeAll() {
    // Taken down at once: nothing opened or closed meanwhile is missed or closed twice.
    const open = [...this.offers.entries()]
    this.offers.clear()
    this.unlocker.pending = null
    for (const [token, o] of open) {
      this.autofill.clearCornerPill(o.tabId, token)
      // Put away under the person, not by them: its page load may be offered again.
      if (!o.picked && !o.cancelled) {
        this.offered.delete(o.tabId)
        if (o.locked) this.lockedShown.delete(siteOf(new URL(o.origin).hostname)!)
      }
      o.cancelled = true
      this.providers.stop(o.tabId)
    }
    await Promise.all(open.map(([token, o]) => sendToFrame(o, { type: "db:close-menu", token })))
  }
}

/**
 * Whether a page whose sign-in is in a login frame (`framed`, see
 * Autofill.framedLogin) reads as signed out: the frame shows its sign-in
 * form, and the top page shows no sign-out, account menu or app around it,
 * and no challenge. The top page's own words can't say more: its form isn't
 * its own.
 */
function framedSignedOut(facts: AuthReport, framed: unknown): boolean {
  return !!framed && !facts.signOut && !facts.accountMenu && !facts.appShell && !facts.challenge && !facts.uncertain
}

/** A tab's page load, as offered: its document, and its URL less any #fragment. */
const offerKey = (documentId: string, page: string) => `${documentId}\n${page}`

/** A content script's provider ids, kept to known providers with sign-in hosts. */
function cleanProviders(raw: unknown): string[] {
  return Array.isArray(raw) ? [...new Set(raw.filter((p): p is string => typeof p === "string" && p.length <= 64 && providerOf(p).hosts.length > 0))].slice(0, 12) : []
}
