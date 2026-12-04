import { authState, SIGNED_IN_MS, SIGNIN_QUIET_MS, SIGNIN_SETTING, signInOn, type AuthReport } from "../auth-state"
import { provider as providerOf, providerOrigins, providerForPage, savedAtProvider, savedForSignInOrigin } from "../signin"
import { Unlocker, type PendingUnlock } from "./unlock"
import type { ProviderChain } from "./provider-chain"
import type { MenuLoadReply, PickReply, SignInReply, UnlockReply } from "../messages"
import type { Account } from "../protocol"
import { Autofill, fillError, oneRowEach, resizeMessage } from "./autofill"
import { HostError, type VaultBackend } from "./backend"
import { menuFrameOf, sendToFrame, targetFor, topTarget, type FrameTarget } from "./frames"
import { hostHash } from "./site-icons"
import { siteOf } from "./site"

interface Offer extends FrameTarget {
  at: number
  accounts: Account[]
  /** The known providers whose buttons the page showed (see providerAccounts). */
  providers: string[]
  menuDocumentId?: string
  picked?: boolean
  cancelled?: boolean
  locked?: boolean
  resuming?: Promise<void>
}
interface Memory { signedIn?: number; quietUntil?: number; probedProviders?: { ids: string[]; until: number } }
/** An offer's authority lasts this long between renewals (see UniversalSignIn.token). */
const OFFER_MS = 60_000

/** The corner offer, with "Offer to sign in" on. */
export class UniversalSignIn {
  private offers = new Map<string, Offer>()
  private checking = new Set<number>()
  private lists = new Map<string, { at: number; accounts: Account[] }>()
  /** Pages (by what of a sign-in they show, URL included, see content.ts) that got no offer: not probed again until the vault changes, or ten minutes. */
  private nothing = new Map<string, number>()
  private on?: Promise<boolean>
  private waitingTabs = new Map<number, FrameTarget>()
  private lockedShown = new Set<string>()
  readonly unlocker: Unlocker
  constructor(private host: VaultBackend, private autofill: Autofill, private occupied: (tab: number) => boolean, private providers: ProviderChain) {
    host.onChange((status) => {
      this.lists.clear()
      this.nothing.clear()
      if (status.state !== "ready") {
        for (const [token, o] of this.offers) {
          if (o.locked && (status.state === "locked" || this.unlocker.waiting(token))) continue
          o.cancelled = true
          this.providers.stop(o.tabId)
          this.offers.delete(token)
          void sendToFrame(o, { type: "db:close-menu", token })
        }
        return
      }
      this.lockedShown.clear()
      for (const target of this.waitingTabs.values()) void sendToFrame(target, { type: "db:signin-retry" })
      this.waitingTabs.clear()
      for (const [token, o] of this.offers) if (o.locked) void this.resumeUnlock({ token, tabId: o.tabId, at: Date.now() })
    })
    // Refresh the offer before Unlocker resumes the menu that requested focus.
    this.unlocker = new Unlocker(host, (p) => this.resumeUnlock(p, true))
    chrome.storage.onChanged?.addListener((changes, area) => {
      if (area !== "local" || !(SIGNIN_SETTING in changes)) return
      this.on = undefined
      if (!signInOn(changes[SIGNIN_SETTING].newValue)) void this.closeAll()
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
    const entries = Object.entries(all).filter(([k]) => k.startsWith("signin-memory:")) as Array<[string, Memory]>
    entries.sort((a, b) => Math.max(b[1].signedIn ?? 0, b[1].quietUntil ?? 0) - Math.max(a[1].signedIn ?? 0, a[1].quietUntil ?? 0))
    const old = entries.filter(([, v], i) => i >= 100 || Math.max((v.signedIn ?? 0) + SIGNED_IN_MS, v.quietUntil ?? 0, v.probedProviders?.until ?? 0) < Date.now()).map(([k]) => k)
    if (old.length) await chrome.storage.session.remove(old)
  }

  /**
   * For a pick that would sign in (Autofill.signedOut): a fresh probe of the
   * top page finds it signed out, and no sign-in is remembered there lately.
   */
  async signedOutNow(target: FrameTarget): Promise<boolean> {
    if (target.frameId !== 0) return false
    const facts = await this.probe(target, true)
    if (!facts) return false
    const memory = await this.memory(target.origin)
    return authState(facts, Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS) === "signed-out"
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
      if (p.hosts.some((h) => siteOf(h) === homeSite)) continue
      for (const origin of providerOrigins(p)) {
        // Kept apart from the site lists (see accounts), which are filtered.
        // Until the vault changes (see the constructor), not per check.
        const key = `provider:${origin}`
        const cached = this.lists.get(key)
        const listed = !fresh && cached ? cached.accounts : (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? []
        if (this.lists.size >= 100) this.lists.delete(this.lists.keys().next().value!)
        this.lists.set(key, { at: Date.now(), accounts: listed })
        for (const a of listed) {
          const username = a.username?.trim()
          // A provider login saved for the site too is already listed as the site's own.
          if (!username || !a.hasPassword || a.signIn || !a.urls.some((u) => savedAtProvider(p, u)) || linked(p.id, username) || site.some((x) => x.ref === a.ref) || found.some((f) => f.ref === a.ref)) continue
          found.push({ ...a, title: p.name, hasPassword: false, hasTotp: false, signIn: { provider: p.id, account: username } })
        }
      }
    }
    return found
  }
  /** `fresh` skips the page's short report cache, for the guarded pick. */
  private probe(target: FrameTarget, fresh = false) {
    return sendToFrame<AuthReport>(target, { type: "db:auth-probe", ...(fresh ? { fresh } : {}) })
  }
  private rememberNothing(signal: string) {
    if (this.nothing.size >= 200) this.nothing.delete(this.nothing.keys().next().value!)
    this.nothing.set(signal, Date.now() + 10 * 60_000)
  }
  private open(tabId: number) { return [...this.offers.values()].some((o) => o.tabId === tabId) }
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
  /** A fresh sign-in or a recent offer/dismissal on this origin: don't probe at all. */
  private quiet(memory: Memory) {
    return Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS || Date.now() < (memory.quietUntil ?? 0)
  }

  /**
   * A page that shows something of a sign-in asks once per change (see
   * content.ts askAboutSignIn). "retry": nothing could be decided yet
   * (Deadbolt locked or busy, a check or a sign-in under way), so it asks
   * again in a few seconds.
   */
  async check(sender: chrome.runtime.MessageSender, signal?: unknown, provider = false): Promise<"retry" | undefined> {
    const target = await targetFor(sender)
    const shown = typeof signal === "string" && signal.length <= 4096 ? signal : undefined
    if (shown && (this.nothing.get(shown) ?? 0) > Date.now()) return
    // Cheapest first. An open offer stays until navigation, pick, dismissal,
    // lock or the setting going off; it is never re-probed.
    if (!target || target.frameId !== 0 || this.open(target.tabId)) return
    if (this.checking.has(target.tabId) || this.occupied(target.tabId) || this.providers.active(target.tabId)) return "retry"
    if (this.host.status.state !== "ready") {
      if (this.waitingTabs.size >= 100) this.waitingTabs.delete(this.waitingTabs.keys().next().value!)
      this.waitingTabs.set(target.tabId, target)
      await this.offerLocked(target)
      return "retry"
    }
    this.checking.add(target.tabId)
    try {
      if (!await this.enabled() || this.quiet(await this.memory(target.origin))) return
      if (await this.autofill.signingIn(target.tabId)) return "retry"
      const own = await this.accounts(target.origin)
      // Nothing saved for the site: only a provider button could offer anything, so no probe without one.
      if (own.length > 50 || (!own.length && !provider)) return
      const facts = await this.probe(target)
      if (!facts) return
      // This page as it is got no offer: don't probe it again (see nothing).
      const none = () => { if (shown) this.rememberNothing(shown); return undefined }
      if (facts.signOut) await this.remember(target.origin, { signedIn: Date.now() })
      if (authState(facts) !== "signed-out" || !facts.action) return none()
      if (this.open(target.tabId)) return
      // The site's own logins first, then the person's provider accounts for its provider buttons; at most 50.
      const providers = await this.allowedProviders(target.origin, facts.providers)
      // A provider account the site isn't linked to never stands in for one of the site's logins: both rows show.
      const accounts = [...oneRowEach(own, target.origin), ...(await this.providerAccounts(providers, own, target.origin))].slice(0, 50)
      if (!accounts.length) return none()
      if (this.open(target.tabId)) return
      if (!await this.enabled() || this.host.status.state !== "ready" || this.quiet(await this.memory(target.origin))) return
      const token = crypto.randomUUID()
      this.offers.set(token, { ...target, at: Date.now(), accounts, providers })
      if (!await sendToFrame(target, { type: "db:signin-offer", token })) this.offers.delete(token)
    } finally { this.checking.delete(target.tabId) }
  }

  private providerTurns = new Map<string, Promise<string[]>>()
  /** A page cannot rotate provider buttons, even across concurrent tabs, to enumerate accounts within one turn. */
  private async allowedProviders(origin: string, raw: unknown): Promise<string[]> {
    const ids = cleanProviders(raw)
    if (!ids.length || providerForPage(origin)) return ids
    let turn = this.providerTurns.get(origin)
    if (!turn) {
      turn = (async () => {
        const prior = (await this.memory(origin)).probedProviders
        if (prior && prior.until > Date.now()) return prior.ids
        await this.remember(origin, { probedProviders: { ids, until: Date.now() + 10 * 60_000 } })
        return ids
      })()
      this.providerTurns.set(origin, turn)
    }
    try {
      const allowed = await turn
      return ids.filter((id) => allowed.includes(id))
    } finally {
      if (this.providerTurns.get(origin) === turn) this.providerTurns.delete(origin)
    }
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

  private async offerLocked(target: FrameTarget) {
    const site = siteOf(new URL(target.origin).hostname)
    if (!site || this.lockedShown.has(site) || this.host.status.state !== "locked" || !this.host.capabilities.includes("unlock-prompt") || !await this.enabled() || this.quiet(await this.memory(target.origin))) return
    this.checking.add(target.tabId)
    try {
      const facts = await this.probe(target)
      const provider = !!providerForPage(target.origin)
      if (!facts?.action || authState(facts) !== "signed-out" || !(facts.loginRoute || provider) || !(facts.loginForm || facts.providers?.length || provider)) return
      if (this.host.status.state !== "locked" || this.open(target.tabId) || this.lockedShown.has(site)) return
      if (this.lockedShown.size >= 100) this.lockedShown.delete(this.lockedShown.values().next().value!)
      this.lockedShown.add(site)
      const token = crypto.randomUUID()
      this.offers.set(token, { ...target, at: Date.now(), accounts: [], providers: cleanProviders(facts.providers), locked: true })
      if (!await sendToFrame(target, { type: "db:signin-offer", token })) {
        this.offers.delete(token)
        this.lockedShown.delete(site)
      }
    } finally { this.checking.delete(target.tabId) }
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
      if (!facts?.action || authState(facts, Date.now() - (memory.signedIn ?? 0) < SIGNED_IN_MS) !== "signed-out") return false
      const own = await this.accounts(o.origin, true)
      if (o.locked) o.providers = await this.allowedProviders(o.origin, facts.providers)
      const accounts = [...oneRowEach(own, o.origin), ...(await this.providerAccounts(o.providers, own, o.origin, true))].slice(0, 50)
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
      return { kind: "status", status: this.host.status, unlock: true, universal: true }
    return o && !o.locked && !o.picked && await this.enabled() && this.host.status.state === "ready"
      ? { kind: "accounts", site: new URL(o.origin).hostname, accounts: o.accounts, focused: "username", universal: true }
      : null
  }
  async pick(token: string, ref: string, sender: chrome.runtime.MessageSender, provider = false): Promise<PickReply> {
    return this.duringPick(() => this.pickOffered(token, ref, sender, provider))
  }

  private async pickOffered(token: string, ref: string, sender: chrome.runtime.MessageSender, provider = false): Promise<PickReply> {
    const o = await this.token(token, sender)
    // Gone (see token): the surface is on its way out, and says nothing.
    if (!o || o.picked || !await this.enabled() || this.host.status.state !== "ready") return { ok: false, message: "" }
    // Consume before awaiting a probe; keep dismissal authority while the
    // frame says "Continuing sign-in", so Escape there still cancels.
    o.picked = true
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
    } else if (unlinked) return { ok: false, message: "The page changed. Nothing was filled." }
    else reply = await this.autofill.startAutomatic(o, account, facts.action, provider)
    if (o.cancelled) {
      this.providers.stop(o.tabId)
      await this.autofill.stopAutomatic(o.tabId)
    }
    return reply
  }
  async provider(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<SignInReply> {
    const name = this.offers.get(token)?.accounts.find((a) => a.ref === ref)?.signIn?.provider
    if (!name) return { ok: false, message: "That provider isn't here anymore." }
    const reply = await this.pick(token, ref, sender, true)
    return reply.ok ? { ok: true, found: true, provider: name } : reply
  }
  async resize(token: string, sender: chrome.runtime.MessageSender, height: number, width?: unknown, mode?: unknown) {
    const o = await this.token(token, sender)
    if (o) await sendToFrame(o, resizeMessage(token, height, width, mode))
  }
  async dismiss(token: string, sender: chrome.runtime.MessageSender) {
    const o = await this.token(token, sender)
    if (!o) return
    o.cancelled = true
    this.providers.stop(o.tabId)
    if (o.picked) await this.autofill.stopAutomatic(o.tabId)
    await this.remember(o.origin, { quietUntil: Date.now() + SIGNIN_QUIET_MS })
    await this.closeTab(o.tabId)
  }
  closed(token: string, sender: chrome.runtime.MessageSender, dismissed = false) {
    const o = this.offers.get(token)
    if (o && o.tabId === sender.tab?.id && o.documentId === sender.documentId) {
      if (dismissed) {
        o.cancelled = true
        void this.remember(o.origin, { quietUntil: Date.now() + SIGNIN_QUIET_MS })
      }
      if (dismissed && o.picked) {
        this.providers.stop(o.tabId)
        void this.autofill.stopAutomatic(o.tabId)
      }
      if (this.unlocker.pending?.token === token) this.unlocker.pending = null
      this.offers.delete(token)
    }
  }
  async closeTab(tabId: number) {
    this.waitingTabs.delete(tabId)
    if (this.unlocker.pending?.tabId === tabId) this.unlocker.pending = null
    for (const [token, o] of this.offers) if (o.tabId === tabId) {
      this.offers.delete(token)
      await sendToFrame(o, { type: "db:close-menu", token })
    }
  }
  async closeAll() {
    for (const o of this.offers.values()) {
      o.cancelled = true
      this.providers.stop(o.tabId)
      await this.closeTab(o.tabId)
    }
  }
}

/** A content script's provider ids, kept to known providers with sign-in hosts. */
function cleanProviders(raw: unknown): string[] {
  return Array.isArray(raw) ? [...new Set(raw.filter((p): p is string => typeof p === "string" && p.length <= 64 && providerOf(p).hosts.length > 0))].slice(0, 12) : []
}
