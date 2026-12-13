// Background side of filling: lists logins for the frame that asked, hands
// the inline menu a one-time token bound to that frame, and fills only into
// that frame after the user picks a login. Token-bound frame targeting is
// ported from Foyer (github.com/R44VC0RP/foyer, src/autofill/service.ts, by
// Ryan Vogel), and so is the start of the sign-in session (its email-first
// continuation), which here follows a login through every step of a sign-in.

import { cleanRoles, FIELD_ROLES, GENERATE_KINDS, IDENTIFIER_ROLES, MENU_ROLES, type MenuRefresh, type SignInReply, type UnlockReply, type Approved, type Box, type FieldRole, type FillAck, type FillValues, type MenuLoadReply, type MenuPasskey, type PickReply, type PopupReply, type QueryReply, type Status, type SurfaceKind } from "../messages"
import type { Account, FieldRules, ListReply } from "../protocol"
import { agentSignInHost, boxesInTop, cleanApproved, cleanBox, framedSignInHost, framedSignInTop, LOGIN_FRAME_PLACE, menuFrameOf, newToken, refreshReports, loginFrameTop, sameHost, sendToFrame, shownInPage, shownWithRetry, signInHost, stillShown, targetFor, topTarget, type FrameTarget } from "./frames"
import { diag, failure } from "./diag"
import type { DiagReason, DiagSurface } from "../protocol"
import { HostError, type VaultBackend } from "./backend"
import { isAccountPage, isChooserPage, listAtProvider, pageAccountOf, provider as providerOf, providerForPage, providerOriginOf, providerOrigins, savedForSignInOrigin } from "../signin"
import type { ProviderChain } from "./provider-chain"
import type { SignInWith } from "./signinwith"
import { fillableOrigin, loginFrame, ownsProviderSite, saveTitle, saveUrl, siteOf } from "./site"
import { iconSettings } from "../ui/icon-store"
import { authState, exactSignInOrigin, SIGNIN_SETTING, signInEnabled, signInOn, type AuthReport } from "../auth-state"
import { CornerPills } from "./corner-pill"
import { Unlocker, type PendingUnlock } from "./unlock"
import { AUTOMATIC_ENTRY_MS, AUTOMATIC_STEP_MS, AuthFlows, FlowLearner, flowFor, MAX_AUTOMATIC_SUBMITS, phaseOf, sessionStep, SESSION_TTL_MS, SESSION_GRACE_MS, signsIn, stepLabel, stepRoles, transition, userNavigation, type AuthFlow, type AuthPhase, type FlowStart } from "./flow"

import { fieldRules, fillError, firstReveals, generateError, menuAccounts, menuIcons, menuRowCount, namedBy, NO_FIT, oneRowEach, resizeMessage, tooLongWarning, wantFor } from "./autofill/helpers"

// provider-chain.ts, universal.ts, forms.ts, save.ts and tests read these through here.
export { agentSignInHost, fieldRules, fillError, flowFor, menuAccounts, menuIcons, menuRowCount, namedBy, oneRowEach, resizeMessage, sameHost, signInHost, wantFor }

const TOKEN_TTL_MS = 2 * 60_000
const LIST_TTL_MS = 30_000
const NOT_SHOWN = "That login form isn't fully visible. Nothing was filled."

interface MenuToken extends FrameTarget {
  /**
   * For a field in a frame below (see loginFrameTop): the top page, where the
   * menu is. The token itself names the frame, the only one it fills.
   */
  owner?: FrameTarget
  roles: FieldRole[]
  focused: FieldRole
  /** The form snapshot the menu opened on. */
  form: number
  /** A login form, as the content script took it: only a pick on one may sign in (see signsIn). */
  kind?: "login"
  /** Its password box asks for a new password by autocomplete: no pick on it signs in. */
  asksNew?: boolean
  createdAt: number
  /** The menu document that first loaded the token; only it may use it after. */
  menuDocumentId?: string
  /** On a sign-up/change-password box (or an explicit empty top-frame password box): generator rules. */
  generate?: FieldRules
  source?: { url: string; title: string; kind: SurfaceKind }
  /** Which field role a generator token fills (defaults to "new-password"). */
  generateRole?: "new-password" | "password"
  /** Validated password-box rules held across a locked menu opened with `again`. */
  fallbackRules?: FieldRules
  fallbackCheck?: Promise<boolean>
  /** Only these logins: the one the form's username names (see query). */
  only?: string[]
  /** A pill showing that a session's step filled, not a menu: it picks nothing. */
  notice?: { label: string; title: string }
  /** Picked: the menu folds into its pill and resizes it to say how the fill went, but answers nothing more. */
  picked?: boolean
  /** On fields the user asked to fill by hand: a pick teaches Deadbolt the form (bg/recipes.ts). */
  teach?: true
}

/** The login forms each tab's frames last reported. Filling from the popup needs one. */
interface PageReport extends FrameTarget {
  kind: SurfaceKind | null
  roles: FieldRole[]
  form: number
  asksNew: boolean
}

/** Passkeys a waiting autofill sign-in offers in the inline menu (see bg/passkeys.ts). */
export interface MenuPasskeys {
  menuPasskeys(target: FrameTarget, focused: FieldRole): MenuPasskey[]
  /** Null when `ref` isn't one of them. */
  menuPick(target: FrameTarget, ref: string): Promise<PickReply | null>
}

export class Autofill {
  private tokens = new Map<string, MenuToken>()
  private lists = new Map<string, { at: number; reply: ListReply }>()
  private listGen = new Map<string, number>()
  private pages = new Map<number, Map<number, PageReport>>()
  /** Each tab's sign-in, step by step (see bg/flow.ts). */
  private flows = new AuthFlows((tabId, on) => this.onAutomatic?.(tabId, on))
  /** What each tab's top page and login frames have shown of its sign-in, to learn the site's flow from. */
  private learner = new FlowLearner()
  /** Sites whose fields already showed the locked row on focus since Deadbolt last locked or unlocked. */
  private lockedShown = new Set<string>()
  private lastState: Status["state"]
  /** A picked login was filled in `tabId` on `site` (bg/site-icons.ts reads the site's icon then). */
  filled?: (tabId: number, site: string) => void
  notedGenerated?: (target: FrameTarget, source: NonNullable<MenuToken["source"]>, generated: string) => Promise<void>
  notedFill?: (tabId: number, origin: string, account: Account) => void
  /** A pick in a teaching menu filled form `form` in `target` with login `ref`: the form taught there is kept on it (bg/recipes.ts). */
  taught?: (target: FrameTarget, ref: string, form: number) => void
  /** Whether `target` may be taught a form now: the browser just raised a fill door there (bg/recipes.ts). Unset, nothing teaches. */
  mayTeach?: (target: FrameTarget) => boolean
  /**
   * Whether the top page in `target` looks signed out now: a fresh probe,
   * and no sign-in remembered there lately (bg/universal.ts). Unset, no
   * pick signs in.
   */
  signedOut?: (target: FrameTarget, framed?: boolean, agent?: boolean) => Promise<boolean>
  /** A login frame of the tab reported a sign-in form (UniversalSignIn.recheck). */
  framedReported?: (tabId: number) => void
  /** Dismisses an active unpicked corner offer when the user explicitly clicks into a verified login frame. */
  dismissOffer?: (tabId: number) => Promise<void> | void
  /** An inline fill menu in `tabId` closed without a pick. */
  onMenuClosed?: (tabId: number) => void
  onAutomatic?: (tabId: number, on: boolean) => void

  constructor(
    private host: VaultBackend,
    private passkeys?: MenuPasskeys,
    /** The username the user submitted in this tab on `site`, if any (bg/save.ts holds it). */
    private submittedName?: (tabId: number, site: string) => string | undefined,
    /** Sign-ins with a provider the tab is following (see bg/signinwith.ts). */
    private signInWith?: SignInWith,
    /** A pick of a provider-linked login that signs in through the provider (see menuSignIn). */
    private providers?: Pick<ProviderChain, "start" | "active">,
  ) {
    this.lastState = host.status.state
    chrome.storage.onChanged?.addListener((changes, area) => {
      if (area === "local" && SIGNIN_SETTING in changes && !signInOn(changes[SIGNIN_SETTING].newValue)) void this.flows.endAutomatic()
    })
    host.onChange((status) => {
      this.lists.clear()
      const was = this.lastState
      if (status.state !== was) this.lockedShown.clear()
      this.lastState = status.state
      if (status.state === "ready") return
      // Locked or gone: no session goes on, including ones kept from before a service worker restart.
      this.corner.clearAll()
      void this.flows.endAll()
      this.closeMenus(was)
    })
    // After the listener above, so a menu that unlocked lists afresh. A menu
    // kept to be read goes once read, unless it's a locked menu again.
    this.unlocker = new Unlocker(host, (p) => this.resumeUnlock(p), () => {
      if (this.host.status.state !== "locked") this.closeMenus()
    })
  }

  /**
   * Locked or gone: the open menus go, as a form menu does (bg/forms.ts). One
   * left up over a daemon that stopped would say so to nobody and hold a
   * reload for as long as its token lasts (bg/reload.ts). Kept: a locked
   * menu through another `locked` (it offers to unlock, and `was` says it
   * already did), the one waiting on the unlock it asked for, one just told
   * why its unlock failed (bg/unlock.ts told), and a pick's pill.
   */
  private closeMenus(was?: Status["state"]) {
    const state = this.host.status.state
    if (state === "ready") return
    for (const [token, t] of this.tokens) {
      if (t.notice || t.picked) continue
      if (state === "locked" && (was === "locked" || this.unlocker.pending?.token === token)) continue
      if (this.unlocker.told(token)) continue
      this.tokens.delete(token)
      void sendToFrame(t.owner ?? t, { type: "db:close-menu", token })
      // A frame's field: its frame hears the menu went (see db:menu-gone).
      if (t.owner) void sendToFrame(t, { type: "db:menu-gone" })
    }
  }

  /** The menu waiting on an unlock it asked for (see bg/unlock.ts). */
  readonly unlocker: Unlocker

  /** The user picked "Unlock Deadbolt" in a locked menu: Touch ID, or Deadbolt's window (see bg/unlock.ts). */
  async menuUnlock(token: string, sender: chrome.runtime.MessageSender): Promise<UnlockReply> {
    const t = await this.token(token, sender)
    if (!t || t.notice) return { ok: false, message: "This menu has expired." }
    // The menu waits on the user, at Touch ID or in Deadbolt's window: its token lasts from now.
    t.createdAt = Date.now()
    const pending = { tabId: t.tabId, token }
    if (this.host.status.state !== "ready") return this.unlocker.prompt(pending)
    await this.resumeUnlock({ ...pending, at: Date.now() })
    return { ok: true, app: false }
  }

  /**
   * The vault is ready for the menu that asked to unlock, if it's still
   * open and unpicked: the site's logins, fetched now, and the menu loads
   * them in place (db:menu-refresh). With a row to pick there, keyboard
   * focus goes into it so Enter picks the first (db:menu-resumed); a site
   * with nothing saved keeps focus in its field.
   */
  private async resumeUnlock(p: PendingUnlock): Promise<void> {
    const t = this.tokens.get(p.token)
    if (!t || t.picked || t.tabId !== p.tabId || Date.now() - t.createdAt > TOKEN_TTL_MS) return
    t.createdAt = Date.now()
    const reply = await this.list(t.origin, true).catch(() => null)
    await this.promoteFallback(t, reply)
    await chrome.runtime.sendMessage({ type: "db:menu-refresh", token: p.token } satisfies MenuRefresh).catch(() => {})
    if (t.generate || this.menuRows(t, reply) > 0) await sendToFrame(t.owner ?? t, { type: "db:menu-resumed", token: p.token })
  }

  /** One-way, deduplicated unlock promotion for an explicit empty top-frame password menu. */
  private async promoteFallback(t: MenuToken, reply: ListReply | null): Promise<boolean> {
    if (t.generate) return true
    if (t.fallbackCheck) return t.fallbackCheck
    const rules = t.fallbackRules
    if (!rules || !reply || t.frameId !== 0 || t.focused !== "password" || t.kind !== "login") return false
    if (reply.accounts.length > 0 || (this.passkeys?.menuPasskeys(t, t.focused).length ?? 0) > 0) {
      t.fallbackRules = undefined
      return false
    }
    const check = this.host
      .send({ type: "generate-check", origin: t.origin, ...rules })
      .then(() => {
        if (t.picked) return false
        t.generate = rules
        t.generateRole = "password"
        t.teach = undefined
        return true
      }, () => false)
      .finally(() => { t.fallbackRules = undefined; t.fallbackCheck = undefined })
    t.fallbackCheck = check
    return check
  }

  /** How many rows menu `t` lists from `reply`, as menuLoad shows them. */
  private menuRows(t: MenuToken, reply: ListReply | null): number {
    const passkeys = this.passkeys?.menuPasskeys(t, t.focused).length ?? 0
    if (!reply) return passkeys
    const each = IDENTIFIER_ROLES.includes(t.focused) ? oneRowEach(reply.accounts, t.origin) : reply.accounts
    const accounts = menuAccounts(each, t.focused, t.roles).filter((a) => !t.only || t.only.includes(a.ref))
    return menuRowCount(accounts, t.focused) + passkeys
  }

  /** Notified when an origin's cached list should be dropped (e.g. UniversalSignIn's cache). */
  onListInvalidated?: (origin: string) => void

  /** Drops an origin's cached logins: one of them changed here (bg/recipes.ts, noteUsed, fill). */
  forgetList(origin: string) {
    this.listGen.set(origin, (this.listGen.get(origin) ?? 0) + 1)
    this.lists.delete(origin)
    this.onListInvalidated?.(origin)
  }

  /** Best-effort local frecency bump for a guarded pick that may finish without a daemon `fill`. */
  noteUsed(origin: string, ref: string, extraOrigins: readonly string[] = []) {
    const clear = () => {
      for (const o of new Set([origin, ...extraOrigins])) this.forgetList(o)
    }
    clear()
    void this.host.send({ type: "note-used", origin, ref }).then(clear, () => {})
  }

  async list(origin: string, fresh = false): Promise<ListReply> {
    const cached = this.lists.get(origin)
    if (!fresh && cached && Date.now() - cached.at < LIST_TTL_MS) return cached.reply
    const gen = this.listGen.get(origin) ?? 0
    const reply = await this.host.send({ type: "list", origin })
    if ((this.listGen.get(origin) ?? 0) === gen) this.lists.set(origin, { at: Date.now(), reply })
    return reply
  }

  /**
   * A menu token, used by the menu frame it was made for. The first load
   * (with `parent`, see menuFrameOf) binds it to that menu document; after
   * that, only that document may use it. A picked token serves only
   * `resize` (its pill's size), and nothing else.
   */
  private async token(token: string, sender: chrome.runtime.MessageSender, parent?: string, resize = false): Promise<MenuToken | undefined> {
    const t = this.tokens.get(token)
    if (!t || Date.now() - t.createdAt > TOKEN_TTL_MS || !sender.documentId || (t.picked && !resize)) return undefined
    if (t.menuDocumentId === undefined) {
      if (parent === undefined || !(await menuFrameOf(sender, t.owner ?? t, parent))) return undefined
      t.menuDocumentId = sender.documentId
    }
    return t.menuDocumentId === sender.documentId && sender.tab?.id === t.tabId ? t : undefined
  }

  /** Whether a fill menu is open (in `tabId`, or in any tab when omitted). */
  menuOpen(tabId?: number): boolean {
    const now = Date.now()
    for (const t of this.tokens.values()) if ((tabId === undefined || t.tabId === tabId) && !t.notice && !t.picked && now - t.createdAt <= TOKEN_TTL_MS) return true
    return false
  }

  /** Fills, generated passwords and popup fills on their way: a reload waits for them (bg/reload.ts). */
  private filling = 0

  /**
   * Whether a menu waits on the user, a fill is on its way, or a tab's
   * sign-in session still goes: a reload waits for it (bg/reload.ts).
   */
  busy(): boolean {
    return this.menuOpen() || this.filling > 0 || this.flows.busy()
  }

  /** Runs `work` counted as a fill in flight. */
  private async duringFill<T>(work: () => Promise<T>): Promise<T> {
    this.filling++
    try {
      return await work()
    } finally {
      this.filling--
    }
  }

  private sweep() {
    const now = Date.now()
    for (const [t, v] of this.tokens) if (now - v.createdAt > TOKEN_TTL_MS) this.tokens.delete(t)
  }

  /**
   * The menu for a focused field. `explicit`: the user clicked into it again
   * or pressed ↓. While Deadbolt is locked, a field that was only focused
   * shows the locked row once per site until Deadbolt locks or unlocks again.
   *
   * On a password or code field, the username the sign-in is for (the
   * form's own box, `identifier`, or else the one the user submitted on an
   * earlier step) narrows the menu to the logins it names. When it names
   * none, the user is signing in by hand: no menu, unless they ask with ↓
   * or a second click (`again`).
   *
   * With neither, on a provider's own sign-in page whose page-set account
   * is trusted (`https://accounts.google.com`, see isAccountPage, checked
   * here on the frame's origin, not the content script's word), the account
   * the page shows (`pageAccount`) narrows the menu to the logins it names.
   * Naming none, it's ignored: the whole list shows. It never hides the menu.
   *
   * On a sign-up or change-password form's new-password box (`kind`), the
   * menu offers a generated password within the page's `rules` instead, if
   * the daemon says they allow a strong one.
   *
   * In the top page, the token goes back to the content script, which opens
   * the menu under the field. A field in a frame below gets the menu only
   * when every ancestor passes the login-frame policy (see loginFrameTop):
   * the background opens it in the top page, under where the
   * field shows there (`box`, carried up through every frame and checked on
   * the way, see boxesInTop), lists the frame's own origin's logins and
   * fills only that frame. The frame gets no token. No generated passwords
   * in frames.
   */
  async query(
    sender: chrome.runtime.MessageSender,
    roles: unknown,
    focused: unknown,
    form: unknown,
    explicit = false,
    identifier?: unknown,
    again = false,
    kind?: unknown,
    rules?: unknown,
    pageAccount?: unknown,
    box?: unknown,
    asksNew?: unknown,
    teach = false,
  ): Promise<QueryReply> {
    const target = await targetFor(sender)
    const clean = cleanRoles<FieldRole>(roles, FIELD_ROLES)
    if (!target || !Number.isSafeInteger(form) || !MENU_ROLES.includes(focused as FieldRole) || !clean.includes(focused as FieldRole)) return { rows: 0 }
    // A new-password box offers a generated password, and only on sign-up and change-password forms.
    const generating = focused === "new-password"
    if (generating && (target.frameId !== 0 || !GENERATE_KINDS.includes(kind as SurfaceKind))) return { rows: 0 }
    // The menu opens only in the top page (see inline.ts), for a frame's field under where it shows there.
    let owner: FrameTarget | undefined
    let at: Box | undefined
    if (target.frameId !== 0) {
      const own = cleanBox(box)
      const top = own ? await loginFrameTop(target) : null
      const shown = top && own ? await boxesInTop(target, [own], LOGIN_FRAME_PLACE) : null
      if (!top || !shown) return { rows: 0 }
      owner = top
      at = shown[0]
      if (explicit) await this.dismissOffer?.(target.tabId)
    }
    // In a frame, a sign-in session fills this step itself once the user goes
    // on (see page): a field it waits for doesn't open the list on focus
    // alone (a widget focusing the password box it just opened, say), as that
    // list would keep the step's fields from being measured. A click or ↓
    // still opens it. A top page's list never blocks its step.
    if (!explicit && target.frameId !== 0 && (focused === "password" || focused === "otp")) {
      const s = await this.flows.get(target.tabId)
      if (s && !s.filled.includes(focused) && siteOf(new URL(target.origin).hostname) === s.site) return { rows: 0 }
    }
    await this.host.connect()
    let generate = generating ? fieldRules(rules) : undefined
    let generateRole: "new-password" | "password" | undefined = generate ? "new-password" : undefined
    const mayFallback = !generating && again && target.frameId === 0 && focused === "password" && kind === "login" && !!rules && typeof rules === "object" && !Array.isArray(rules)
    const fallbackRules = mayFallback ? fieldRules(rules) : undefined
    const site = siteOf(new URL(target.origin).hostname) ?? target.origin
    let rows = 0
    let only: string[] | undefined
    const state = this.host.status.state
    // Locked or not, the daemon says whether the page's rules allow a strong password: no row if they don't.
    if (generate && (state === "locked" || state === "ready")) rows = await this.host.send({ type: "generate-check", origin: target.origin, ...generate }).then(() => 1, () => 0)
    else if (state === "locked") {
      if (explicit || !this.lockedShown.has(site)) rows = 1
      this.lockedShown.add(site)
    } else if (state === "ready") {
      const reply = await this.list(target.origin).catch(() => null)
      // One row per person on a username box only: on a password box the site's own login is the one to fill.
      const each = reply ? (IDENTIFIER_ROLES.includes(focused as FieldRole) ? oneRowEach(reply.accounts, target.origin) : reply.accounts) : []
      let shown = reply ? menuAccounts(each, focused as FieldRole, clean) : []
      const later = focused === "password" || focused === "otp"
      const named = later ? (typeof identifier === "string" && identifier.length <= 500 && identifier.trim()) || this.submittedName?.(target.tabId, site) || "" : ""
      // On the provider's own pages during a sign-in with it, its linked
      // account: the menu narrows to that login. With none matching, the
      // username named on the form narrows it as anywhere else.
      const linked = this.signInWith?.accountFor(target.tabId, target.origin)
      const linkedMatches = linked ? namedBy(shown, linked) : []
      if (linkedMatches.length) {
        shown = linkedMatches
        only = linkedMatches.map((a) => a.ref)
      } else if (named) {
        const matches = namedBy(shown, named)
        if (matches.length) {
          shown = matches
          only = matches.map((a) => a.ref)
        } else if (!again) shown = []
      } else if (later && isAccountPage(target.origin)) {
        const account = pageAccountOf(pageAccount)
        const matches = account ? namedBy(shown, account) : []
        if (matches.length) {
          shown = matches
          only = matches.map((a) => a.ref)
        }
      }
      rows = menuRowCount(shown, focused as FieldRole) + (this.passkeys?.menuPasskeys(target, focused as FieldRole).length ?? 0)
      // Explicitly opened on a top-frame password box with nothing saved for the site at all:
      // offer a generated password (minting a dedicated generator token) instead of a dead end.
      if (!rows && again && fallbackRules && reply && reply.accounts.length === 0) {
        const ok = await this.host.send({ type: "generate-check", origin: target.origin, ...fallbackRules }).then(() => true, () => false)
        if (ok) {
          generate = fallbackRules
          generateRole = "password"
          rows = 1
        }
      }
    }
    if (!rows) return { rows: 0 }
    this.sweep()
    const token = newToken()
    // Teaching takes the browser's own fill door, raised in this top page just now: never a content script's word alone.
    teach = teach && !owner && !generate && !!this.mayTeach?.(target)
    const step = kind === "login" ? { kind: "login" as const, ...(asksNew === true ? { asksNew: true } : {}) } : {}
    const keepFallback = state === "locked" && again && fallbackRules ? { fallbackRules } : {}
    // Only the browser-provided top URL, stripped of query/reset tokens.
    const source: MenuToken["source"] = generate && (kind === "signup" || kind === "change-password")
      ? { url: saveUrl(new URL(sender.url!)), title: saveTitle(sender.tab?.title, site), kind } : undefined
    this.tokens.set(token, { ...target, source, ...(owner ? { owner } : {}), roles: clean, focused: focused as FieldRole, form: form as number, ...step, createdAt: Date.now(), ...(generate ? { generate, generateRole } : {}), ...keepFallback, ...(only ? { only } : {}), ...(teach ? { teach: true as const } : {}) })
    if (!owner || !at) return { token, rows }
    const opened = await sendToFrame<boolean>(owner, { type: "db:open-at", token, rows, box: at })
    if (!opened) this.tokens.delete(token)
    return { rows: opened ? rows : 0 }
  }

  async menuLoad(token: string, sender: chrome.runtime.MessageSender, parent: string): Promise<MenuLoadReply | null> {
    const t = await this.token(token, sender, parent)
    if (!t) return null
    if (this.host.status.state !== "ready") return { kind: "status", status: this.host.status, ...(this.host.status.state === "locked" && this.host.capabilities.includes("unlock-prompt") ? { unlock: true } : {}) }
    if (t.notice) return { kind: "notice", ...t.notice }
    if (t.generate) return { kind: "generate", site: new URL(t.origin).hostname }
    try {
      const reply = await this.list(t.origin)
      const passkeys = this.passkeys?.menuPasskeys(t, t.focused)
      const accounts = menuAccounts(IDENTIFIER_ROLES.includes(t.focused) ? oneRowEach(reply.accounts, t.origin) : reply.accounts, t.focused, t.roles).filter((a) => !t.only || t.only.includes(a.ref))
      if (await this.promoteFallback(t, reply)) return { kind: "generate", site: new URL(t.origin).hostname }
      // One login on a site that asks for the username first: "Continue as …".
      const flow = IDENTIFIER_ROLES.includes(t.focused) && accounts.length === 1 ? await flowFor(siteOf(new URL(t.origin).hostname) ?? "") : undefined
      const icons = (await iconSettings()).menu ? await menuIcons(accounts) : undefined
      const reveal = icons ? await firstReveals(Object.keys(icons)) : []
      // The picks that sign in, so their pill says "Signing in…" (the pick itself decides again).
      const signing = (await this.signsInHere(t)) ? await Promise.all(accounts.map((a) => (!a.signIn || a.hasPassword) && this.signInAllowed(t, a))) : []
      const signsInRefs = accounts.filter((_, i) => signing[i]).map((a) => a.ref)
      return { kind: "accounts", site: reply.site, accounts, focused: t.focused, ...(passkeys?.length ? { passkeys } : {}), ...(flow?.identifierFirst ? { continueAs: true } : {}), ...(signsInRefs.length ? { signsIn: signsInRefs } : {}), ...(icons ? { icons, reveal } : {}), ...(t.teach && this.host.capabilities.includes("site-recipe") ? { teach: true } : {}) }
    } catch (err) {
      diag("menu_failed", "inline", failure(err), t.origin)
      return { kind: "status", status: this.host.status }
    }
  }

  async menuPick(token: string, ref: string, sender: chrome.runtime.MessageSender, submit?: boolean): Promise<PickReply> {
    return this.duringFill(() => this.pickAccount(token, ref, sender, submit))
  }

  private async pickAccount(token: string, ref: string, sender: chrome.runtime.MessageSender, submit?: boolean): Promise<PickReply> {
    const t = await this.token(token, sender)
    const refuse = (reason: DiagReason, message: string): PickReply => {
      diag("pick_refused", "inline", reason, t?.origin, { roles: t?.roles })
      return { ok: false, message }
    }
    // A generated-password menu or a notice pill lists no accounts to pick.
    if (!t || t.generate || t.notice || (t.only && !t.only.includes(ref))) return refuse("expired", "This menu has expired.")
    const signedIn = await this.passkeys?.menuPick(t, ref)
    if (signedIn) {
      if (signedIn.ok) {
        this.tokens.delete(token)
        await sendToFrame(t.owner ?? t, { type: "db:close-menu", token })
      }
      // Failed, the menu stays and its chip says why at its own width. A picked
      // token still serves the pill's resize (see token), and nothing else.
      else t.picked = true
      return signedIn
    }
    const reply = await this.list(t.origin).catch((err: unknown) => { diag("menu_failed", "inline", failure(err), t.origin); return null })
    const account = reply?.accounts.find((a) => a.ref === ref)
    if (!account) return refuse("no_login", "That login isn't here anymore.")
    // A login that signs in with a provider and has no password is never a fill.
    if (account.signIn && !account.hasPassword) return refuse("provider_only", "This login signs in with another account.")
    // Picked once: its pill may still resize to say how the fill went (see token).
    t.picked = true
    // With "Offer to sign in" on, a top page's login or code step signs in:
    // the corner offer's guarded session (see startAutomatic). The token is
    // bound to the extension's own menu document (see token), which sends a
    // pick only after its dwell and fresh visibility check.
    const auto = (await this.signInAllowed(t, account)) && (await this.signsInHere(t))
    if (submit !== undefined && auto !== submit) return changedIntent()
    if (auto) return this.startAutomatic(t, account, { form: t.form, roles: t.roles })
    if (!t.owner) {
      const reply = await this.fillAndArm(t, account, t.roles, t.form)
      // A menu on fields the user asked to fill by hand teaches the form, to the login it filled (bg/recipes.ts).
      if (reply.ok && t.teach === true) this.taught?.(t, account.ref, t.form)
      return reply
    }
    const generation = this.generation(t.tabId)
    const framed = await this.measuredShown(t, t.form, generation)
    if (generation !== this.generation(t.tabId)) return refuse("cancelled", "Sign-in stopped.")
    if (!framed) return refuse("obscured", NOT_SHOWN)
    return this.fillAndArm(t, account, t.roles, t.form, framed, generation)
  }

  /**
   * The user picked the generated password: the daemon makes one within the
   * page's rules, a candidate for the page's origin, and it goes into every
   * new-password box the content script approves. Once it's in, the daemon
   * holds it as pending; one that didn't go in is dropped. Nothing is saved;
   * a successful submit offers to (see Saver). The content script asked for
   * the characters and lengths its boxes' patterns take (see generate.ts), so
   * a pattern turning the password down means the page changed, and there's
   * no second try.
   */
  async menuGenerate(token: string, sender: chrome.runtime.MessageSender): Promise<PickReply> {
    return this.duringFill(() => this.generateFromMenu(token, sender))
  }

  private async generateFromMenu(token: string, sender: chrome.runtime.MessageSender): Promise<PickReply> {
    const t = await this.token(token, sender)
    const refuse = (reason: DiagReason, message: string): PickReply => {
      diag("generate_failed", "inline", reason, t?.origin, { roles: t?.roles })
      return { ok: false, message }
    }
    if (!t?.generate) return refuse("expired", "This menu has expired.")
    t.picked = true
    const generation = this.generation(t.tabId)
    const targetRole = t.generateRole ?? "new-password"
    const approved = cleanApproved(await sendToFrame(t, { type: "db:approve", form: t.form, measure: false }))
    if (!approved?.roles.includes(targetRole)) return refuse("page_changed", "The page changed. Try again.")
    let generated: string
    let filled: FieldRole[] = []
    try {
      const reply = await this.host.send({ type: "generate", origin: t.origin, ...t.generate })
      generated = reply.generated
      try {
        if (generation !== this.generation(t.tabId)) return refuse("cancelled", "")
        const values: FillValues = { newPassword: reply.password }
        const ack = await sendToFrame<FillAck>(t, { type: "db:fill", values, form: t.form, approval: approved.approval, generated, ...(targetRole === "password" ? { intoPassword: true as const } : {}) })
        if (ack?.rejected) return refuse("pattern_mismatch", NO_FIT)
        filled = cleanRoles<FieldRole>(ack?.filled, FIELD_ROLES)
      } finally {
        if (!filled.includes(targetRole)) await this.host.send({ type: "generate-drop", origin: t.origin, generated }).catch(() => {})
        // Only once the daemon holds it may the page name it by id. If it
        // can't (locked, gone, disconnected), a submit sends it as typed.
        else if (await this.host.send({ type: "generate-keep", origin: t.origin, generated }).then(() => true, err => {
          diag("generate_keep_failed", "inline", failure(err), t.origin)
          return false
        })) {
          diag("generate_kept", "inline", "ok", t.origin)
          if (t.source && generation === this.generation(t.tabId)) await this.notedGenerated?.(t, t.source, generated)
          await sendToFrame(t, { type: "db:generated", generated })
        }
      }
    } catch (err) {
      return refuse(failure(err), generateError(err))
    }
    if (!filled.includes(targetRole)) return refuse("empty_fill", "The page changed. Try again.")
    diag("fill_ok", "inline", "generated", t.origin, { roles: filled })
    return { ok: true }
  }

  async menuSignIn(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<SignInReply> {
    return this.duringFill(() => this.signInFromMenu(token, ref, sender))
  }

  /**
   * The user picked a "Sign in with …" row: start following the sign-in in
   * this tab (see SignInWith), and have the page's content script point at
   * the site's own button for it. Nothing is filled, and nothing clicked.
   */
  private async signInFromMenu(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<SignInReply> {
    const t = await this.token(token, sender)
    if (!t || t.generate || t.notice || (t.only && !t.only.includes(ref))) return { ok: false, message: "This menu has expired." }
    const reply = await this.list(t.origin).catch(() => null)
    const account = reply?.accounts.find((a) => a.ref === ref)
    if (!account?.signIn) return { ok: false, message: "That login isn't here anymore." }
    // With "Offer to sign in" on, a top page's pick of a login linked to a
    // provider whose sign-in hosts Deadbolt knows follows it through the
    // provider (see ProviderChain), as the corner offer's pick does. The menu
    // goes first: it mustn't sit over the site's provider button.
    if (this.providers && account.signIn.account && providerOf(account.signIn.provider).hosts.length && (await this.signInAllowed(t, account, true)) && (await this.signsInHere(t))) {
      await this.cancel(t.tabId)
      this.tokens.delete(token)
      const starting = this.providers.start(t, account)
      await sendToFrame(t, { type: "db:close-menu", token })
      await starting
      // A chain that ended at once (no unique provider button) points at the site's button instead, as without the setting.
      if (this.providers.active(t.tabId)) return { ok: true, found: true, provider: account.signIn.provider }
    }
    const site = siteOf(new URL(t.origin).hostname)
    if (site) this.signInWith?.start(t.tabId, account.signIn, site)
    // A sign-in with a provider isn't the session's step-by-step fill.
    await this.cancel(t.tabId)
    const found = (await sendToFrame<boolean>(t, { type: "db:point", provider: account.signIn.provider })) === true
    if (found) { this.tokens.delete(token); this.noteUsed(t.origin, account.ref) }
    return { ok: true, found, provider: account.signIn.provider }
  }

  async menuDismiss(token: string, sender: chrome.runtime.MessageSender) {
    const t = await this.token(token, sender)
    if (!t) return
    await this.cancel(t.tabId)
    await sendToFrame(t.owner ?? t, { type: "db:close-menu", token })
  }

  async menuResize(token: string, height: number, sender: chrome.runtime.MessageSender, width?: unknown, mode?: unknown, lift?: unknown) {
    const t = await this.token(token, sender, undefined, true)
    if (t) await sendToFrame(t.owner ?? t, resizeMessage(token, height, width, mode, lift))
  }

  /**
   * A frame's field the menu opened for in the top page: the user typed in
   * it, clicked elsewhere in the frame, or pressed esc there (`dismissed`),
   * none of which the top page sees. Its open menu goes; a pick's pill stays.
   */
  async menuAway(sender: chrome.runtime.MessageSender, dismissed: boolean) {
    const target = await targetFor(sender)
    if (!target || target.frameId === 0) return
    let open = false
    for (const [token, t] of this.tokens) {
      if (!t.owner || t.picked || t.notice || t.tabId !== target.tabId || t.frameId !== target.frameId || t.documentId !== target.documentId) continue
      open = true
      this.tokens.delete(token)
      await sendToFrame(t.owner, { type: "db:close-menu", token })
    }
    // Esc said no to an open menu, as in the top page; with none open (it was picked), it says nothing of the sign-in.
    if (dismissed && open) await this.cancel(target.tabId)
    if (open && !dismissed) this.onMenuClosed?.(target.tabId)
  }

  /**
   * A frame's field the menu is open for in the top page moved inside its
   * frame, which the top page can't see: it now shows at `box` in the
   * frame's viewport. The box goes up through every frame with the checks
   * it had when the menu opened (see query), and the menu follows it there
   * (it waits its dwell again, as for any move); when it doesn't show, the
   * menu goes. True if a menu followed.
   */
  async menuMove(sender: chrome.runtime.MessageSender, box: unknown): Promise<boolean> {
    const target = await targetFor(sender)
    if (!target || target.frameId === 0) return false
    const own = cleanBox(box)
    let moved = false
    for (const [token, t] of this.tokens) {
      if (!t.owner || t.picked || t.notice || t.tabId !== target.tabId || t.frameId !== target.frameId || t.documentId !== target.documentId) continue
      const top = own ? await loginFrameTop(target) : null
      const shown = top && own && top.documentId === t.owner.documentId ? await boxesInTop(target, [own], LOGIN_FRAME_PLACE) : null
      if (shown && this.tokens.get(token) === t && (await sendToFrame<boolean>(t.owner, { type: "db:move-at", token, box: shown[0] })) === true) {
        moved = true
        continue
      }
      // Picked (it's a pill now) or closed while the box went up: not this move's to close.
      if (t.picked || this.tokens.get(token) !== t) continue
      this.tokens.delete(token)
      await sendToFrame(t.owner, { type: "db:close-menu", token })
    }
    return moved
  }

  /** The page closed its menu; with `dismissed`, the user said no (esc). */
  async menuClose(token: string, dismissed: boolean, sender: chrome.runtime.MessageSender) {
    const t = this.tokens.get(token)
    if (!t || sender.tab?.id !== t.tabId || sender.documentId !== (t.owner ?? t).documentId) return
    this.tokens.delete(token)
    // A frame's field: its frame hears the menu went (see db:menu-gone).
    if (t.owner) await sendToFrame(t, { type: "db:menu-gone" })
    if (dismissed) await this.cancel(t.tabId)
    if (!dismissed && !t.picked && !t.notice) this.onMenuClosed?.(t.tabId)
  }

  /**
   * Fills form `form` in that one document: the content script first fixes
   * which of its fields may be filled (db:approve, or for a frame the
   * `framed` approval shownInPage got), the host is asked only for the
   * values those fields and `roles` both take, and the content script writes
   * only into those fields. Nothing goes out if the tab's sign-in was
   * cancelled since `generation`, or for a frame, if its fields no longer all
   * show once the values are in hand. Returns what the content script says it
   * wrote. A session step's pill (`notice`) shows on the last field written:
   * for a frame's, in the top page, where that field shows there.
   */
  private async fill(target: FrameTarget, account: Account, roles: FieldRole[], form: number, generation: number, framed?: Approved, notice?: boolean, automatic = false, agent = false): Promise<{ wrote: FieldRole[]; warning?: string; reason?: DiagReason }> {
    const approved = framed ?? cleanApproved(await sendToFrame(target, { type: "db:approve", form, measure: false }))
    if (!approved) return { wrote: [], reason: "page_changed" }
    const want = wantFor(roles.filter((r) => approved.roles.includes(r)), account)
    if (!want.length) return { wrote: [], reason: "no_fields" }
    const reply = await this.host.send({ type: "fill", origin: target.origin, ref: account.ref, want })
    // Esc, or the user leaving, while the host answered: nothing goes out.
    if (generation !== this.generation(target.tabId)) return { wrote: [], reason: "cancelled" }
    if (automatic && !(await signInEnabled())) return { wrote: [], reason: "sign_in_off" }
    if (framed && !(await this.measured(target.tabId, () => stillShown(target, framed), false))) throw new Error(NOT_SHOWN)
    if (generation !== this.generation(target.tabId)) return { wrote: [], reason: "cancelled" }
    const values: FillValues = {}
    if (want.includes("username") && reply.username) values.username = reply.username
    if (want.includes("password") && reply.password) values.password = reply.password
    if (want.includes("totp") && reply.totp) values.totp = reply.totp
    // A step filled without a pick says so on the field, in a pill of its own (see stepLabel).
    let pill: string | undefined
    const owner = notice && target.frameId !== 0 ? await loginFrameTop(target) : undefined
    if (notice && (target.frameId === 0 || owner)) {
      pill = newToken()
      const filled = want.map((w): FieldRole => (w === "username" ? "username" : w === "totp" ? "otp" : "password"))
      this.tokens.set(pill, { ...target, ...(owner ? { owner } : {}), roles: [], focused: "password", form, createdAt: Date.now(), notice: { label: stepLabel(filled), title: account.title } })
    }
    const ack = await sendToFrame<FillAck>(target, { type: "db:fill", values, form, approval: approved.approval, ...(pill ? { notice: pill } : {}), ...(automatic ? { automatic: true } : {}), ...(agent ? { agent: true as const, ...(account.username ? { account: account.username } : {}) } : {}) })
    const wrote = cleanRoles<FieldRole>(ack?.filled, FIELD_ROLES)
    const warning = tooLongWarning(ack?.tooLong)
    // A frame's step pill opens in the top page, where the frame says the field it wrote last shows.
    const box = cleanBox(ack?.box)
    const shown = pill && !warning && owner && wrote.length && box ? await boxesInTop(target, [box], LOGIN_FRAME_PLACE) : null
    const opened = !!(pill && !warning && owner && shown && (await sendToFrame<boolean>(owner, { type: "db:open-at", token: pill, rows: 0, box: shown[0], mode: "pill" })))
    // A pill nothing opened must not linger, or pillIn would hold or fold it:
    // the fill wrote nothing, or a frame's box (its last field) isn't found in
    // the top page, or the top page wouldn't open it. The top page opens its
    // own pill, so it needs no box.
    if (pill && (!wrote.length || warning || (owner && !opened))) this.tokens.delete(pill)
    return { wrote, ...(warning ? { warning } : {}) }
  }

  /**
   * Runs `measure` (a frame's fields checked through every frame above) with
   * the login pill in the tab's top page out of sight: Chromium reads nothing
   * as fully visible while anything shows in the top layer (see db:hold).
   * Only a pill of this tab's logins is put away. A menu or sign-in offer of
   * Deadbolt's own closes (`clear`; from the toolbar popup, a save offer
   * too), or its own surface would refuse its own fill. Never another
   * surface (a passkey prompt, a card's pill): with one showing, nothing is
   * measured, and `fallback` is the answer.
   */
  private async measured<T>(tabId: number, measure: () => Promise<T>, fallback: T, clear: "menus" | "all" = "menus"): Promise<T> {
    const { target: top } = await topTarget(tabId)
    if (!top) return fallback
    const token = this.pillIn(top)
    if (clear === "menus" && token && this.corner.of(top) === token && (await sendToFrame<boolean>(top, { type: "db:hold", token, hold: true, clear, keep: true })) === true) {
      const kept = await measure()
      if (!Array.isArray(kept) && kept) return kept
    }
    if ((await sendToFrame<boolean>(top, { type: "db:hold", token, hold: true, clear })) !== true) {
      if (token) await sendToFrame(top, { type: "db:hold", token, hold: false })
      return fallback
    }
    try {
      return await measure()
    } finally {
      await sendToFrame(top, { type: "db:hold", token, hold: false })
    }
  }

  /** Strict first-pick visibility check for a login frame, retrying once on transient fade-in. */
  private measuredShown(target: FrameTarget, form: number, generation: number, cancelled?: () => boolean): Promise<Approved | null> {
    return shownWithRetry(
      () => this.measured(target.tabId, () => shownInPage(target, form, true), null),
      () => !cancelled?.() && generation === this.generation(target.tabId) && this.host.status.state === "ready",
    )
  }

  private corner = new CornerPills()

  clearCornerPill(tabId: number, token?: string) {
    this.corner.clear(tabId, token)
  }

  /** The newest login pill (a pick's or a step's, or a corner offer's) in `top`, if any ("" if none). */
  private pillIn(top: FrameTarget): string {
    let pill = this.corner.of(top) ?? ""
    for (const [token, t] of this.tokens) {
      const owner = t.owner ?? t
      if ((t.picked || t.notice) && owner.tabId === top.tabId && owner.frameId === 0 && owner.documentId === top.documentId) pill = token
    }
    return pill
  }

  /** Fill, and say what the session is now if this fill, in the top page or a frame that may have the menu, wrote something (null: over). */
  private async fillStep(
    target: FrameTarget,
    account: Account,
    roles: FieldRole[],
    form: number,
    generation: number,
    framed?: Approved,
    session?: FlowStart,
    /** A step's own pill on the field (a pick has the menu's). */
    notice = !!session,
    surface: DiagSurface = session?.agent ? "agent" : "inline",
  ): Promise<{ reply: PickReply; next?: AuthFlow | null }> {
    let filled: FieldRole[]
    let warning: string | undefined
    let reason: DiagReason | undefined
    try {
      ;({ wrote: filled, warning, reason } = await this.fill(target, account, roles, form, generation, framed, notice, session?.automatic, session?.agent))
    } catch (err) {
      diag("fill_failed", surface, err instanceof Error && err.message === NOT_SHOWN ? "obscured" : failure(err), target.origin, { roles })
      return { reply: { ok: false, message: fillError(err) } }
    }
    if (!filled.length) {
      diag("fill_refused", surface, reason ?? (warning ? "too_long" : "empty_fill"), target.origin, { roles })
      return { reply: { ok: false, message: warning ?? "The page changed. Try again." } }
    }
    diag("fill_ok", surface, warning ? "too_long" : "ok", target.origin, { roles: filled })
    this.forgetList(target.origin)
    if (target.frameId === 0) this.notedFill?.(target.tabId, target.origin, account)
    if (warning) return { reply: { ok: true, warning }, next: null }
    if (target.frameId !== 0 && !(await loginFrameTop(target))) return { reply: { ok: true } }
    const site = siteOf(new URL(target.origin).hostname)
    if (!site) return { reply: { ok: true }, next: null }
    const navigates = !!(await flowFor(site))?.navigates
    const next = transition(session, { type: "filled", account, site, target, filled, now: Date.now(), navigates })
    return { reply: { ok: true }, next: next ?? null }
  }

  /** A fill the user chose (menu or popup), then the sign-in session that follows it. */
  private async fillAndArm(target: FrameTarget, account: Account, roles: FieldRole[], form: number, framed?: Approved, generation = this.generation(target.tabId), agent = false, surface: DiagSurface = "inline"): Promise<PickReply> {
    const start: FlowStart | undefined = agent ? { ref: account.ref, origin: target.origin, filled: [], startedAt: Date.now(), agent: true } : undefined
    const { reply, next } = await this.fillStep(target, account, roles, form, generation, framed, start, false, agent ? "agent" : surface)
    if (next !== undefined) await this.serial(target.tabId, () => this.arm(target.tabId, generation, next))
    const site = siteOf(new URL(target.origin).hostname)
    if (reply.ok && site) this.filled?.(target.tabId, site)
    return reply
  }

  /**
   * Sets the tab's session, or ends it, unless it was cancelled since
   * `generation` or the top page no longer permits the session's login origin. Call it inside
   * `serial`.
   */
  private async arm(tabId: number, generation: number, next: AuthFlow | null) {
    if (generation !== this.generation(tabId)) return
    // Locked or gone meanwhile: nothing is armed (an end still goes through).
    if (next && this.host.status.state !== "ready") return
    if (next) {
      const top = await chrome.webNavigation.getFrame({ tabId, frameId: 0 }).catch(() => null)
      if (!top?.url || generation !== this.generation(tabId)) return
      try {
        const page = new URL(top.url)
        if (!fillableOrigin(page) || !loginFrame(new URL(next.origin), page)) return
      } catch { return }
    }
    await this.flows.set(tabId, next ?? undefined)
  }

  private generation(tabId: number): number {
    return this.flows.generation(tabId)
  }

  private serial<T>(tabId: number, work: () => Promise<T>): Promise<T> {
    return this.flows.serial(tabId, work)
  }

  automatic(tabId: number): boolean { return this.flows.automatic(tabId) }
  isAutomatic(tabId: number): Promise<boolean> { return this.flows.isAutomatic(tabId) }
  async flowPhase(tabId: number, account?: Pick<Account, "hasPassword" | "hasTotp">): Promise<AuthPhase> { return phaseOf(await this.flows.get(tabId), account) }
  async signingIn(tabId: number): Promise<boolean> { return !!await this.flows.get(tabId) }
  async stopAutomatic(tabId: number) { if (this.flows.automatic(tabId) || (await this.flows.get(tabId))?.automatic) await this.cancel(tabId) }

  /**
   * Whether a pick of `account` in `target` may start an automatic sign-in:
   * Deadbolt ready, "Offer to sign in" on, the top page, and a saved URL
   * on this page's own host (see signInHost). The daemon lists a login on
   * every host of its site, so on any other host (a forgotten subdomain
   * someone else now serves) a pick only fills, and each later step waits
   * for the person's own submit. A `provider` sign-in, which presses a
   * provider's button on the site, still needs a saved URL naming the exact
   * origin.
   */
  async signInAllowed(target: FrameTarget, account: Account, provider = false, siblingSite = false): Promise<boolean> {
    if (this.host.status.state !== "ready") return false
    const hostMatch = siblingSite ? agentSignInHost : signInHost
    const matched = target.frameId === 0
      ? account.urls.some((u) => (provider ? (account.signIn ? exactSignInOrigin(u, target.origin) : savedForSignInOrigin(u, target.origin)) : hostMatch(u, target.origin)))
      : !provider && (await framedSignInHost(target, account.urls, siblingSite))
    return matched && (await signInEnabled())
  }

  signInAllowedForAgent(target: FrameTarget, account: Account): Promise<boolean> {
    return this.signInAllowed(target, account, false, true)
  }

  /** Whether a pick on this form (top page or verified login frame) may sign in. */
  private async signsInHere(t: { frameId: number; owner?: FrameTarget; kind?: SurfaceKind | null; roles: FieldRole[]; asksNew?: boolean } & FrameTarget, agent = false): Promise<boolean> {
    if (!signsIn(t.kind, t.roles, t.asksNew) || !this.signedOut) return false
    if (t.frameId === 0) return !t.owner && (await this.signedOut(t, false, agent).catch(() => false))
    const top = t.owner ? await framedSignInTop(t) : null
    return !!top && top.documentId === t.owner!.documentId && (await this.signedOut(top, true, agent).catch(() => false))
  }

  /**
   * The one way into an automatic sign-in session: a guarded pick in an
   * extension-owned surface (the corner offer's opaque `entry` action, or
   * the inline menu's pick on the form it opened on, `entry.form`) or the
   * toolbar popup's Fill. A pick on a form fills it as any pick does, then
   * submits it and follows the next steps (see submitStep). Nothing a page
   * does can call it.
   */
  async startAutomatic(target: FrameTarget, account: Account, entry: string | { form: number; roles: FieldRole[] }, provider = false, cancelled?: () => boolean, pill?: { top: FrameTarget; token: string }, agent = false, expectedTopDoc?: string): Promise<PickReply> {
    const clear = () => { if (pill) this.corner.clear(pill.top.tabId, pill.token) }
    const finish = (r: PickReply): PickReply => { if (!r.ok || cancelled?.()) clear(); return r }
    const providerFlow = provider && !!account.signIn
    if (!(await this.signInAllowed(target, account, providerFlow || (typeof entry === "string" && !agent), agent && !providerFlow))) return finish({ ok: false, message: "This sign-in isn't available here." })
    await this.cancel(target.tabId, pill?.token)
    if (cancelled?.()) return finish({ ok: false, message: "Sign-in stopped." })
    const generation = this.generation(target.tabId)
    const site = siteOf(new URL(target.origin).hostname)
    if (!site) return finish({ ok: false, message: "This sign-in isn't available here." })
    if (provider && account.signIn) {
      this.signInWith?.start(target.tabId, account.signIn, site)
      const found = await sendToFrame(target, { type: "db:point", provider: account.signIn.provider })
      if (found) this.noteUsed(target.origin, account.ref)
      return finish(found ? { ok: true } : { ok: false, message: "Open the site's provider sign-in to continue." })
    }
    if (pill) this.corner.set(pill.top.tabId, pill.top.documentId, pill.token)
    if (typeof entry !== "string") return finish(await this.serial(target.tabId, () => this.pickSignIn(target, account, entry.form, entry.roles, site, generation, cancelled, !!pill, agent, expectedTopDoc)))
    const action = entry
    return finish(await this.serial(target.tabId, async () => {
      if (cancelled?.() || this.host.status.state !== "ready" || generation !== this.generation(target.tabId)) return { ok: false, message: "Sign-in stopped." }
      const now = Date.now()
      await this.flows.set(target.tabId, { ref: account.ref, site, origin: target.origin, documentId: target.documentId,
        filled: [], filledAt: now, startedAt: now, until: now + AUTOMATIC_ENTRY_MS, automatic: true, ...(agent ? { agent: true } : {}), automaticSubmits: 0 })
      const p = providerForPage(target.origin)
      const chooser = p && isChooserPage(p, target.origin)
      const started = await sendToFrame(target, { type: "db:signin-go", action, ...(chooser ? { account: account.username } : {}) })
      if (generation !== this.generation(target.tabId) || this.host.status.state !== "ready") {
        if (generation === this.generation(target.tabId)) await this.flows.end(target.tabId)
        else await this.flows.set(target.tabId, undefined)
        return { ok: false, message: "Sign-in stopped." }
      }
      if (started === "tile") {
        const tileAt = Date.now()
        this.noteUsed(target.origin, account.ref, p ? providerOrigins(p) : [])
        this.notedFill?.(target.tabId, target.origin, account)
        this.flows.noteSubmit(target.tabId, target.documentId, tileAt)
        await this.flows.set(target.tabId, { ref: account.ref, site, origin: target.origin, documentId: target.documentId,
          filled: ["username"], filledAt: tileAt, startedAt: tileAt, until: tileAt + SESSION_TTL_MS + SESSION_GRACE_MS, automatic: true, automaticSubmits: 0 })
      } else if (!started) await this.flows.end(target.tabId)
      if (!started) diag("fill_refused", agent ? "agent" : pill ? "corner" : "popup", "page_changed", target.origin)
      return started ? { ok: true, ...(pill ? { continues: true as const } : {}) } : { ok: false, message: "The page changed. Try again." }
    }))
  }

  /**
   * A pick's first step: its form fills as a pick's would (the menu's pill
   * stays on the field), the session it starts is automatic, and the form
   * is submitted through the content script's guarded db:signin-submit.
   * Call inside `serial`.
   */
  private async pickSignIn(target: FrameTarget, account: Account, form: number, roles: FieldRole[], site: string, generation: number, cancelled?: () => boolean, hasCorner = false, agent = false, expectedTopDoc?: string): Promise<PickReply> {
    if (cancelled?.() || this.host.status.state !== "ready" || generation !== this.generation(target.tabId)) return { ok: false, message: "Sign-in stopped." }
    const topOk = async () => {
      const top = await framedSignInTop(target)
      return !!top && (!expectedTopDoc || top.documentId === expectedTopDoc)
    }
    if (target.frameId !== 0 && !(await topOk())) return { ok: false, message: "The page changed. Nothing was filled." }
    if (cancelled?.() || generation !== this.generation(target.tabId)) return { ok: false, message: "Sign-in stopped." }
    const now = Date.now()
    const s: FlowStart = { ref: account.ref, origin: target.origin, ...(target.frameId !== 0 ? { frameId: target.frameId } : {}), filled: [], startedAt: now, automatic: true, ...(agent ? { agent: true } : {}), automaticSubmits: 0 }
    await this.flows.set(target.tabId, { ...s, site, documentId: target.documentId, filledAt: now, until: now + AUTOMATIC_ENTRY_MS })
    if (cancelled?.() || generation !== this.generation(target.tabId)) { await this.flows.end(target.tabId); return { ok: false, message: "Sign-in stopped." } }
    const framed = target.frameId !== 0 ? await this.measuredShown(target, form, generation, cancelled) : undefined
    if (cancelled?.() || generation !== this.generation(target.tabId)) { await this.flows.end(target.tabId); return { ok: false, message: "Sign-in stopped." } }
    if (target.frameId !== 0 && (!framed || (expectedTopDoc && !(await topOk())))) {
      await this.flows.end(target.tabId)
      return { ok: false, message: framed ? "The page changed. Nothing was filled." : NOT_SHOWN }
    }
    const { reply, next } = await this.fillStep(target, account, roles, form, generation, framed ?? undefined, s, false, agent ? "agent" : hasCorner ? "corner" : "inline")
    if (!reply.ok) {
      if (generation === this.generation(target.tabId)) await this.flows.end(target.tabId)
      return reply
    }
    this.filled?.(target.tabId, site)
    if (generation !== this.generation(target.tabId)) return reply
    if (reply.warning) {
      await this.flows.end(target.tabId)
      return { ok: true, submitted: false, warning: reply.warning }
    }
    const submitted = await this.submitStep(target, s, roles, form, generation, next, true, account.username)
    return { ok: true, submitted, ...(hasCorner && submitted && next ? { continues: true as const } : {}) }
  }

  /**
   * After an automatic session's step filled: arm its next step, then submit
   * this one through the content script's checks (see
   * content/signin-submit.ts: a sign-in's own button, every value in, no
   * CAPTCHA or error, a form that posts to its own origin and tab or a
   * form-less step's sole Next, a code it doesn't say came by SMS or email).
   * A code step is submitted only right after this session's password step
   * went. `account`, the login's username, lets content read past the page's
   * account chip. At most four submits a session. True if the content script
   * submitted. Call inside `serial`.
   */
  private async submitStep(target: FrameTarget, s: Pick<AuthFlow, "automaticSubmits" | "passwordSubmittedAt">, roles: FieldRole[], form: number, generation: number, next: AuthFlow | null | undefined, first = false, account?: string): Promise<boolean> {
    // A code box shown later, by anyone, isn't the step after this session's password.
    const now = Date.now()
    const submit = !roles.includes("otp") || now - (s.passwordSubmittedAt ?? -Infinity) <= AUTOMATIC_STEP_MS
    if (generation !== this.generation(target.tabId)) return false
    if (this.host.status.state !== "ready") {
      await this.flows.end(target.tabId)
      return false
    }
    if (!(await signInEnabled()) || (target.frameId !== 0 && !(await framedSignInTop(target)))) {
      await this.flows.end(target.tabId)
      return false
    }
    if (generation !== this.generation(target.tabId)) return false
    const automaticSubmits = (s.automaticSubmits ?? 0) + (submit ? 1 : 0)
    // Submitted, the next step has to show promptly; a password step submitted lets a code step follow it.
    const stepped = (n: AuthFlow) => transition({ ...n, automaticSubmits: s.automaticSubmits ?? 0 }, { type: "step-submitted", roles, now }) ?? null
    // Keep the flow armed while a final step submits so Esc in any frame can still abort readyPlan/settledPlan.
    if (next !== undefined && (next !== null || !submit)) await this.arm(target.tabId, generation, next && submit ? stepped(next) : next)
    if (!submit || generation !== this.generation(target.tabId)) return false
    this.flows.noteSubmit(target.tabId, target.documentId, now)
    const submitted = await sendToFrame(target, { type: "db:signin-submit", form, ...(first ? { first: true as const } : {}), ...(account ? { account } : {}) })
    if (generation !== this.generation(target.tabId)) return false
    if (next === null || !submitted || automaticSubmits >= MAX_AUTOMATIC_SUBMITS) await this.flows.end(target.tabId)
    return submitted === true
  }

  /** The tab's flow ends, including fills still on their way. */
  private cancel(tabId: number, exceptToken?: string) {
    void this.corner.say(tabId, "stop", undefined, exceptToken)
    return this.flows.cancel(tabId)
  }

  /**
   * The user themselves submitted a login form (content.ts: a trusted click
   * on its submit control or Enter in a field, never a page's own submit).
   * A session's next step in another document needs one in the document the
   * last step filled.
   */
  async submitted(sender: chrome.runtime.MessageSender) {
    const target = await targetFor(sender)
    if (!target) return
    const at = Date.now()
    this.flows.noteSubmit(target.tabId, target.documentId, at)
    await this.serial(target.tabId, async () => {
      const s = await this.flows.get(target.tabId)
      const next = transition(s, { type: "user-submitted", documentId: target.documentId, at })
      if (s && next !== s) await this.flows.set(target.tabId, next)
    })
  }

  /**
   * A provider chain's email-first step (see ProviderChain): the chain's
   * account goes into the site's username box alone, with the checks of an
   * automatic session's first step (db:approve, db:fill `automatic`, and
   * db:signin-submit `first`: a POST in this tab to this origin, a sign-in
   * or continue button, no words of something else). Only the username,
   * never a value from the vault. True if the content script submitted.
   */
  async submitIdentifier(target: FrameTarget, username: string, form: number, signal?: AbortSignal): Promise<boolean> {
    const alive = () => !signal?.aborted && this.host.status.state === "ready"
    if (!alive() || target.frameId !== 0 || !username.trim() || username.length > 500 || !(await signInEnabled())) return false
    const approved = cleanApproved(await sendToFrame(target, { type: "db:approve", form, measure: false }))
    if (!alive() || !approved?.roles.length || approved.roles.some((r) => !IDENTIFIER_ROLES.includes(r))) return false
    const ack = await sendToFrame<FillAck>(target, { type: "db:fill", values: { username }, form, approval: approved.approval, automatic: true })
    if (!alive() || !cleanRoles<FieldRole>(ack?.filled, FIELD_ROLES).length || !(await signInEnabled())) return false
    return (await sendToFrame(target, { type: "db:signin-submit", form, first: true })) === true
  }

  /**
   * An automatic session submitted the site's email, and the step after it
   * offers no password box but one provider's button (email-first single
   * sign-on, Ramp's). The sign-in goes on through that provider (see
   * ProviderChain): with the login the site links to it, or the person's own
   * account there of the same username. Never the site's password, which
   * this step doesn't ask for. Call inside `serial`.
   */
  private async ssoStep(target: FrameTarget, generation: number) {
    const s = await this.flows.get(target.tabId)
    if (!s?.automatic || s.frameId || !this.providers || target.frameId !== 0 || target.origin !== s.origin || generation !== this.generation(target.tabId)) return
    if (s.filled.some((r) => r === "password" || r === "otp") || !s.filled.some((r) => IDENTIFIER_ROLES.includes(r))) return
    // After this session's own submit of its email, from the document it filled.
    const sub = this.flows.lastSubmit(target.tabId)
    if (!sub || sub.documentId !== s.documentId || sub.at < s.filledAt) return
    const facts = await sendToFrame<AuthReport>(target, { type: "db:auth-probe", fresh: true })
    const ids = [...new Set(Array.isArray(facts?.providers) ? facts.providers : [])].filter((id) => typeof id === "string" && providerOf(id).hosts.length > 0)
    if (ids.length !== 1 || facts?.signOut || generation !== this.generation(target.tabId)) return
    const p = providerOf(ids[0])
    // Never a site of the provider's own (see ProviderChain.start).
    if (ownsProviderSite(p, s.site)) return
    const reply = await this.list(target.origin, true).catch(() => null)
    const picked = reply?.accounts.find((a) => a.ref === s.ref)
    const username = picked?.username?.trim().toLowerCase()
    // A login that signs in with another provider isn't this button's to take.
    if (!picked || !username || (picked.signIn && picked.signIn.provider !== p.id) || generation !== this.generation(target.tabId)) return
    const same = (v: string | undefined) => v?.trim().toLowerCase() === username
    let account: Account | undefined
    let unlinked = false
    if (picked.signIn?.provider === p.id && picked.signIn.account) account = picked
    else {
      const linked = (reply?.accounts ?? []).filter((a) => a.signIn?.provider === p.id && same(a.signIn.account) && a.urls.some((u) => exactSignInOrigin(u, target.origin)))
      if (linked.length === 1) account = linked[0]
      else {
        const own = (await listAtProvider(p, async (origin) => (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? [])).filter((a) => same(a.username))
        if (own.length === 1) {
          account = { ...own[0], title: p.name, hasPassword: false, hasTotp: false, signIn: { provider: p.id, account: own[0].username! } }
          unlinked = true
        }
      }
    }
    if (!account || generation !== this.generation(target.tabId) || !(await signInEnabled())) return
    void this.corner.say(target.tabId, "stop")
    await this.flows.end(target.tabId)
    await this.providers.start(target, account, unlinked)
  }

  /** The outcome judge confirmed a sign-in in `tabId` (bg/save.ts): an automatic session there is over, whatever step it waited for. */
  async signedIn(tabId: number) {
    await this.stopAutomatic(tabId)
  }

  /** A sign-in in `tabId` on `site` worked (bg/save.ts judged it): remember its shape (see SiteFlow). */
  async learnFlow(tabId: number, site: string) {
    await this.learner.learn(tabId, site)
  }

  /**
   * A content script found a login form: remember it, and fill the tab's
   * sign-in flow's next step into it (see AuthFlow, bg/flow.ts).
   */
  async page(sender: chrome.runtime.MessageSender, kind: SurfaceKind | null, roles: unknown, form: unknown, stepped = false, idEmpty = false, asksNew = false): Promise<boolean> {
    // Taken before any await: a cancel from here on wins, even one queued behind this.
    const generation = sender.tab?.id === undefined ? 0 : this.generation(sender.tab.id)
    const target = await targetFor(sender)
    if (!target || !Number.isSafeInteger(form)) return false
    const clean = cleanRoles<FieldRole>(roles, FIELD_ROLES)
    const frames = this.pages.get(target.tabId) ?? new Map<number, PageReport>()
    // No form (any more): forget the frame's, so the popup looks elsewhere.
    if (!kind) frames.delete(target.frameId)
    else frames.set(target.frameId, { ...target, kind, roles: clean, form: form as number, asksNew })
    this.pages.set(target.tabId, frames)
    if (!kind) {
      // An automatic session's email went and the next step has no login form at all: maybe only a provider's button.
      if (target.frameId === 0) await this.serial(target.tabId, () => this.ssoStep(target, generation))
      return true
    }
    const framed = target.frameId !== 0
    this.learner.track(target, clean)
    // A sign-in framed in the page: the top page's corner offer may list it now (see framedLogin).
    if (framed && kind === "login") this.framedReported?.(target.tabId)

    await this.serial(target.tabId, async () => {
      const s = await this.flows.get(target.tabId)
      if (!s || generation !== this.generation(target.tabId) || siteOf(new URL(target.origin).hostname) !== s.site) return
      if (s.automatic && (target.frameId !== (s.frameId ?? 0) || target.origin !== s.origin ||
          (kind !== "login" && kind !== "mfa") || (s.automaticSubmits ?? 0) >= MAX_AUTOMATIC_SUBMITS ||
          (framed && !(await framedSignInTop(target))))) {
        void this.corner.say(target.tabId, "stop")
        return this.flows.end(target.tabId)
      }
      // A form showing up isn't a step by itself: the user has to have
      // submitted the last one themselves. In the same document, content.ts
      // says so (`stepped`: their own click or Enter, never a page's own
      // submit or its taking the fields away). In another document, the
      // user's own submit has to have come from the document the last step
      // filled, after it filled.
      const sub = this.flows.lastSubmit(target.tabId)
      const first = s.automatic && s.filled.length === 0
      if (first && !signsIn(kind, clean, asksNew)) { void this.corner.say(target.tabId, "stop"); return this.flows.end(target.tabId) }
      if (!first && (target.documentId === s.documentId ? !stepped : !sub || sub.documentId !== s.documentId || sub.at < s.filledAt)) return
      // A session fills sign-in steps only (see sessionStep). An address the
      // site doesn't know often gets "Create your account" instead of a
      // password box: a sign-up or change-password form ends the session,
      // and anything else it can't be sure of is left to a pick.
      const allowed = sessionStep(kind, clean, asksNew)
      if (allowed === "end") { void this.corner.say(target.tabId, "stop"); return this.flows.end(target.tabId) }
      const identifierOnly = clean.some((r) => IDENTIFIER_ROLES.includes(r)) && !clean.includes("password") && !clean.includes("otp")
      // "Not you? Use a different account": the username box came back
      // empty. The session ends; whoever signs in now picks again.
      if (identifierOnly && !first) {
        if (idEmpty) { void this.corner.say(target.tabId, "stop"); return this.flows.end(target.tabId) }
        // The email shown back, locked, beside a provider's button (email-first single sign-on).
        return this.ssoStep(target, generation)
      }
      if (s.automatic && !(await signInEnabled())) { void this.corner.say(target.tabId, "stop"); return this.flows.end(target.tabId) }
      if (this.host.status.state !== "ready" || generation !== this.generation(target.tabId)) return
      const reply = await this.list(target.origin).catch(() => null)
      const account = reply?.accounts.find((a) => a.ref === s.ref)
      if (!account || generation !== this.generation(target.tabId)) return
      // The daemon lists a login for every origin of its saved hosts' sites
      // and their subdomains; a step here fills only on the pick's own origin,
      // or one whose host a saved URL of the login names exactly.
      // An automatic session's steps stay on the pick's own origin (above), so
      // they submit where its first step did, whatever URL the login was saved with.
      if (target.origin !== s.origin && !account.urls.some((u) => sameHost(u, target.origin))) return
      const step = (first ? clean : stepRoles(clean, account, idEmpty)).filter((r) => allowed.includes(r)).filter((r) => !s.filled.includes(r) || (IDENTIFIER_ROLES.includes(r) && (!s.automatic || !s.filled.includes("password"))))
      if (!step.length) return
      // A step still coming into view (Google's password box fades in) isn't
      // the step yet: the page reports it again once it shows (content.ts
      // scans when a transition ends), and only then is it used.
      if (!framed) {
        const ready = cleanApproved(await sendToFrame(target, { type: "db:approve", form: form as number, measure: false }))
        if (!ready || !step.every((r) => ready.roles.includes(r)) || generation !== this.generation(target.tabId)) return
      }
      const shown = framed ? await this.measured(target.tabId, () => shownInPage(target, form as number, true), null) : undefined
      // A frame's step fills only fields that show through every frame above. One
      // that shows none of them yet (a password box still collapsed) isn't the
      // step yet: the frame reports again once more of its fields show.
      if (framed && (!shown || !(s.automatic ? step.every((r) => shown.roles.includes(r)) : step.some((r) => shown.roles.includes(r))) || generation !== this.generation(target.tabId))) return
      await this.flows.set(target.tabId, { ...s, documentId: target.documentId })
      const notice = !(s.automatic && (await this.corner.activeIn(target.tabId)))
      const { reply: filled, next } = await this.fillStep(target, account, step, form as number, generation, shown ?? undefined, s, notice)
      if (generation !== this.generation(target.tabId)) return
      if (!s.automatic) return void (next !== undefined && (await this.arm(target.tabId, generation, next)))
      if (!filled.ok) { void this.corner.say(target.tabId, "failed", filled.message); return this.flows.end(target.tabId) }
      const finalStep = next === null || step.includes("password") || step.includes("otp") || (s.automaticSubmits ?? 0) + 1 >= MAX_AUTOMATIC_SUBMITS
      if (finalStep) void this.corner.say(target.tabId, "done")
      const sent = await this.submitStep(target, s, clean, form as number, generation, next, first, account.username)
      if (!finalStep) void this.corner.say(target.tabId, sent ? "step" : "done")
    })
    return true
  }

  /**
   * A frame committed a new document: its menus and form report go. In the
   * top page, the session goes on to another page of the same site; a page
   * of another site, or a navigation the user started (a typed address, a
   * bookmark, a reload, back or forward), ends it.
   */
  async navigated(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }) {
    if (d.frameId === 0) {
      this.pages.delete(d.tabId)
      this.corner.clear(d.tabId)
    } else this.pages.get(d.tabId)?.delete(d.frameId)
    for (const [token, t] of this.tokens) if (t.tabId === d.tabId && (d.frameId === 0 || t.frameId === d.frameId)) { this.tokens.delete(token); if (d.frameId !== 0 && t.owner) void sendToFrame(t.owner, { type: "db:close-menu", token }) }
    if (d.frameId !== 0) {
      const s = await this.serial(d.tabId, () => this.flows.get(d.tabId))
      if (s?.automatic && s.frameId === d.frameId) {
        let sameOrigin = false
        try { sameOrigin = new URL(d.url).origin === s.origin } catch {}
        if (userNavigation(d) || !sameOrigin) await this.cancel(d.tabId)
      }
      return
    }
    this.learner.navigated(d.tabId, d.url)
    const event = { type: "navigate" as const, url: d.url, transitionType: d.transitionType, transitionQualifiers: d.transitionQualifiers }
    // The user's own navigation ends the flow whether or not one is stored yet (a pick's fill may still be on its way).
    if (userNavigation(event)) return this.cancel(d.tabId)
    const s = await this.serial(d.tabId, () => this.flows.get(d.tabId))
    if (s && !transition(s, event)) await this.cancel(d.tabId)
  }

  forgetTab(tabId: number) {
    this.pages.delete(tabId)
    this.corner.clear(tabId)
    this.learner.forget(tabId)
    for (const [token, t] of this.tokens) if (t.tabId === tabId) this.tokens.delete(token)
    void this.flows.forget(tabId)
  }

  /**
   * The one sign-in form a login frame of top document `top` reported (a
   * login frame: every frame above it passes the login-frame policy, see
   * loginFrameTop), locked or not: Apple's in App Store Connect and iCloud.
   * Null with none, or more than one.
   */
  async loginFrameOf(top: FrameTarget): Promise<PageReport | null> {
    const found: PageReport[] = []
    for (const p of this.pages.get(top.tabId)?.values() ?? []) {
      if (p.frameId === 0 || p.kind !== "login" || !signsIn(p.kind, p.roles, p.asksNew)) continue
      if ((await loginFrameTop(p))?.documentId === top.documentId) found.push(p)
    }
    return found.length === 1 ? found[0] : null
  }
  /** That frame (loginFrameOf) with the logins its menu would offer on its first field: what a corner offer lists there. */
  async framedLogin(top: FrameTarget): Promise<{ frame: FrameTarget; accounts: Account[] } | null> {
    const p = await this.loginFrameOf(top)
    if (!p || this.host.status.state !== "ready") return null
    const listed = await this.list(p.origin).catch(() => null)
    const focused = p.roles.find((r) => IDENTIFIER_ROLES.includes(r)) ?? "password"
    const fillableAccount = (a: Account) => a.hasPassword || (!a.signIn && (!!a.username?.trim() || a.hasTotp))
    const accounts = listed ? menuAccounts(oneRowEach(listed.accounts, p.origin), focused, p.roles).filter(fillableAccount) : []
    return { frame: { tabId: p.tabId, frameId: p.frameId, documentId: p.documentId, origin: p.origin }, accounts }
  }

  /**
   * A corner offer's pick of `ref` for the sign-in framed in its page (see
   * framedLogin): fills that frame's form as a pick in the menu does, after
   * the same checks through every frame above (shownInPage, wrapped in
   * measured so Deadbolt's own corner pill is held out of the top layer),
   * and arms the session for its later steps. Never submits.
   */
  async fillFramed(top: FrameTarget, frame: FrameTarget, ref: string, pill: string, cancelled?: () => boolean, submit?: boolean): Promise<PickReply> {
    this.corner.set(top.tabId, top.documentId, pill)
    return this.fillFramedNow(top, frame, ref, pill, cancelled, submit)
  }

  private async fillFramedNow(top: FrameTarget, frame: FrameTarget, ref: string, pill: string, cancelled?: () => boolean, submit?: boolean): Promise<PickReply> {
    return this.duringFill(async () => {
      const generation = this.generation(top.tabId)
      const stopped: PickReply = { ok: false, message: "Sign-in stopped." }
      const page = this.pages.get(top.tabId)?.get(frame.frameId)
      const changed: PickReply = { ok: false, message: "The page changed. Nothing was filled." }
      if (!page || page.documentId !== frame.documentId || page.kind !== "login" || (await loginFrameTop(page))?.documentId !== top.documentId) return changed
      const reply = await this.list(page.origin, true).catch((err: HostError) => err)
      if (reply instanceof Error) return { ok: false, message: fillError(reply) }
      if (cancelled?.() || generation !== this.generation(top.tabId)) return stopped
      const account = reply.accounts.find((a) => a.ref === ref)
      if (!account || (!account.hasPassword && (account.signIn || (!account.username?.trim() && !account.hasTotp)))) return { ok: false, message: "That login isn't here anymore." }
      const auto = signsIn(page.kind, page.roles, page.asksNew) && (await this.signInAllowed(page, account))
      if (submit !== undefined && auto !== submit) return changedIntent()
      if (cancelled?.() || generation !== this.generation(top.tabId)) return stopped
      if (auto) return this.startAutomatic(page, account, { form: page.form, roles: page.roles }, false, cancelled, { top, token: pill })
      const approved = await this.measuredShown(page, page.form, generation, cancelled)
      if (cancelled?.() || generation !== this.generation(top.tabId)) return stopped
      if (!approved) return { ok: false, message: NOT_SHOWN }
      return this.fillAndArm(page, account, page.roles, page.form, approved, generation, false, "corner")
    })
  }

  /** Whether a frame of the tab last reported a login form: the popup lists its logins first then. */
  showsLogin(tabId: number): boolean {
    return [...(this.pages.get(tabId)?.values() ?? [])].some((p) => p.kind && p.kind !== "reset" && p.roles.length > 0)
  }

  /** Frame ids in `tabId` that currently hold a verified form report. */
  reportedFrameIds(tabId: number): ReadonlySet<number> {
    return new Set(this.pages.get(tabId)?.keys())
  }

  async popupLoad(tabId: number): Promise<PopupReply> {
    await this.host.reconnectNow()
    const status = this.host.status
    const { target, url } = await topTarget(tabId)
    const base: PopupReply = { status, accounts: [], host: url?.hostname }
    if (!target) return { ...base, unfillable: url && /^https?:$/.test(url.protocol) ? "insecure" : "scheme" }
    if (status.state !== "ready") return base
    try {
      const reply = await this.list(target.origin, true)
      const forms = [...(this.pages.get(tabId)?.values() ?? [])].filter((p) => p.kind && p.kind !== "reset" && p.roles.length)
      const page = forms.find((p) => p.frameId === 0) ?? (forms.length === 1 ? forms[0] : undefined)
      // Avoid probing pages for rows which can only fill.
      const eligible = await Promise.all(reply.accounts.map((account) =>
        (!account.signIn || account.hasPassword) && this.signInAllowed(page ?? target, account, !page)))
      let signsIn: string[] = []
      if (eligible.some(Boolean)) {
        const facts = forms.length ? null : await sendToFrame<AuthReport>(target, { type: "db:auth-probe", fresh: true })
        const canSubmit = page
          ? await this.signsInHere(page.frameId ? { ...page, owner: target } : page)
          : !!facts?.action && authState(facts) === "signed-out"
        if (canSubmit) signsIn = reply.accounts.filter((_, index) => eligible[index]).map(({ ref }) => ref)
      }
      return { ...base, site: reply.site, accounts: reply.accounts, signsIn, documentId: target.documentId, origin: target.origin }
    } catch (err) {
      return { ...base, status: this.host.status, error: (err as Error).message }
    }
  }

  /**
   * Fill from the popup: into the login form the top page's content script
   * reported or, if it has none, the one form in a trusted login frame that the
   * user can see through every frame above it, checked once to choose it and
   * again once the values are in hand (see shownInPage). The popup is no
   * evidence that the user sees a frame. Without a report from the current
   * document (sandboxed and opaque-origin pages never make one), nothing.
   */
  async popupFill(tabId: number, ref: string, expected?: { origin: string; documentId: string; submit?: boolean; agent?: boolean; onTarget?: (target: FrameTarget) => void }): Promise<PickReply> {
    return this.duringFill(() => this.fillFromPopup(tabId, ref, expected))
  }

  /** Popup provider rows use a dedicated action, never the password Fill path. */
  async popupSignIn(tabId: number, account: Account, unlinked = false): Promise<PickReply> {
    return this.duringFill(async () => {
      const top = (await topTarget(tabId)).target
      if (!top || this.host.status.state !== "ready" || !account.signIn || account.hasPassword) return { ok: false, message: "This sign-in isn't available here." }
      const p = providerOf(account.signIn.provider)
      const facts = await sendToFrame<AuthReport>(top, { type: "db:auth-probe", fresh: true })
      if (this.providers && (unlinked || account.urls.some((u) => exactSignInOrigin(u, top.origin))) && await signInEnabled() && facts?.action && authState(facts) === "signed-out" && p.hosts.length && account.signIn.account) {
        await this.cancel(tabId)
        await this.providers.start(top, account, unlinked)
        if (this.providers.active(tabId)) return { ok: true }
      }
      const site = siteOf(new URL(top.origin).hostname)
      if (site) this.signInWith?.start(tabId, account.signIn, site)
      await this.cancel(tabId)
      const found = await sendToFrame(top, { type: "db:point", provider: p.id })
      if (found) this.noteUsed(unlinked ? providerOriginOf(p, account.urls) : top.origin, account.ref, unlinked ? providerOrigins(p) : [])
      return found ? { ok: true } : { ok: false, message: "Open the site's provider sign-in to continue." }
    })
  }

  private async fillFromPopup(tabId: number, ref: string, expected?: { origin: string; documentId: string; submit?: boolean; agent?: boolean; onTarget?: (target: FrameTarget) => void }): Promise<PickReply> {
    // The worker may have just woken with no reports, or the page changed
    // steps without navigating. Ask the top page and its trusted login frames.
    const top = await refreshReports(tabId, this.pages.get(tabId))
    const refuse = (reason: DiagReason, message: string): PickReply => {
      diag("fill_refused", expected?.agent ? "agent" : "popup", reason, (top && top.origin) || expected?.origin)
      return { ok: false, message }
    }
    if (top === false) return refuse("extension_asleep_reload_tab", "Reload this page to fill with Deadbolt.")
    if (expected && (!top || top.origin !== expected.origin || top.documentId !== expected.documentId))
      return refuse("page_changed", "The page changed. Nothing was filled.")
    const isAgent = expected?.agent === true
    const forms = [...(this.pages.get(tabId)?.values() ?? [])].filter((p) => p.kind && p.kind !== "reset" && p.roles.length)
    let page = forms.find((p) => p.frameId === 0)
    if (page?.roles.every(r => r === "new-password"))
      return refuse("new_password_required", "This page needs a new password. Click the new password field to generate one.")
    let framed: Approved | undefined
    if (!page) {
      if (!forms.length) {
        const reply = top && await this.list(top.origin, true).catch((err: HostError) => err)
        if (reply instanceof Error) return refuse(failure(reply), fillError(reply))
        const account = reply?.accounts.find((a) => a.ref === ref)
        if (account?.signIn && !account.hasPassword) return refuse("provider_only", "This login signs in with another account.")
        if (top && account && await this.signInAllowed(top, account, !isAgent, isAgent)) {
          const facts = await sendToFrame<AuthReport>(top, { type: "db:auth-probe", fresh: true, ...(isAgent ? { agent: true as const } : {}) })
          if (facts?.action && authState(facts) === "signed-out") {
            if (expected && (await topTarget(tabId)).target?.documentId !== expected.documentId)
              return refuse("page_changed", "The page changed. Nothing was filled.")
            if (expected?.submit === false) return changedIntent()
            expected?.onTarget?.(top)
            return this.startAutomatic(top, account, facts.action, false, undefined, undefined, isAgent)
          }
        }
        return refuse("no_form", "No login form to fill on this page.")
      }
      const seen = await this.measured(tabId, () => Promise.all(forms.map(async (p) => {
        if (!top || (await loginFrameTop(p))?.documentId !== top.documentId) return null
        // Floating labels need the frame's visibility reading. If another
        // field is covered, the original per-field check may still approve
        // the visible subset; it must pass its own IO reading, labels too.
        return (await shownInPage(p, p.form, true)) ?? shownInPage(p, p.form)
      })), [], "all")
      const visible = forms.flatMap((p, i) => (seen[i] ? [{ page: p, approved: seen[i] }] : []))
      if (visible.length > 1) return refuse("ambiguous_form", "There's more than one login form here. Nothing was filled.")
      if (!visible[0]) return refuse("obscured", NOT_SHOWN)
      ;({ page, approved: framed } = visible[0])
    }
    const reply = await this.list(page.origin, true).catch((err: HostError) => err)
    if (reply instanceof Error) return refuse(failure(reply), fillError(reply))
    const account = reply.accounts.find((a) => a.ref === ref)
    if (!account) return refuse("no_login", "That login isn't here anymore.")
    // A login that signs in with a provider and has no password is never a fill.
    if (account.signIn && !account.hasPassword) return refuse("provider_only", "This login signs in with another account.")
    // The toolbar popup is the browser's own surface, out of the page's reach: its Fill signs in as a menu pick does.
    const currentTop = page.frameId === 0 ? page : await loginFrameTop(page)
    if (!currentTop || (expected && (currentTop.origin !== expected.origin || currentTop.documentId !== expected.documentId)))
      return refuse("page_changed", "The page changed. Nothing was filled.")
    expected?.onTarget?.(page)
    const canAuto = !framed || (framed.sameSite === true && page.roles.every((r) => framed.roles.includes(r)))
    const auto = canAuto && (await this.signInAllowed(page, account, false, isAgent)) && (await this.signsInHere(page.frameId === 0 ? page : { ...page, owner: currentTop }, isAgent))
    if (expected?.submit !== undefined && auto !== expected.submit) return changedIntent()
    const res = auto
        ? await this.startAutomatic(page, account, { form: page.form, roles: page.roles }, false, undefined, undefined, isAgent, expected?.documentId)
        : await this.fillAndArm(page, account, page.roles, page.form, framed, undefined, isAgent, "popup")
    return !isAgent && res.ok && res.warning ? { ok: false, message: res.warning } : res
  }
}

function changedIntent(): PickReply {
  return { ok: false, message: "Sign-in changed. Reopen the menu and choose again." }
}
