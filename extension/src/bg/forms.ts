// Background side of filling addresses, contact details and cards: the menu
// for an identity or card field, and the fill after a pick. The rules are the
// logins' (bg/autofill.ts): a one-time token bound to the menu document,
// fills delivered to the exact document that was checked, only the fields
// the content script approved, and a frame's fields only if the user can see
// them through every frame above.
//
// Which frames get what (docs/autofill.md, "Frames and payment providers"):
// identities go to the top page and frames of its own site; cards go there
// too, and into a payment provider's cross-origin frame (src/payments.ts) on
// an https page. Every other frame gets nothing.

import { cleanRoles, FORM_ROLES, fieldsFor, fillsWords, shortExpiry, VERIFIED_FIELDS, type Box, type CopyReply, type FormRole, type FormsAck, type FormsApproved, type FormsChanged, type MenuLoadReply, type MenuRefresh, type PickReply, type PopupForms, type QueryReply, type UnlockReply } from "../messages"
import type { CardCopyField, FormCard, FormIdentity, FormKind, FormsReply } from "../protocol"
import { paymentProvider, securePage } from "../payments"
import { boxesInTop, cleanBox, FORM_FRAME, frameChain, isBoxes, LOGIN_FRAME_PLACE, menuFrameOf, newToken, sendToFrame, topTarget, type FrameTarget } from "./frames"
import { fillError, resizeMessage } from "./autofill"
import { HostError, type VaultBackend } from "./backend"
import { fillableOrigin, sameSite, senderOrigin, siteOf } from "./site"
import { Unlocker, type PendingUnlock } from "./unlock"

const TOKEN_TTL_MS = 2 * 60_000
/** How long a fill's item is remembered for a save after it. */
const FILLED_TTL_MS = 10 * 60_000
const LIST_TTL_MS = 30_000
/** A card's number waits on Touch ID, which the user may take a while over. */
const VERIFY_TIMEOUT_MS = 90_000
const NOT_SHOWN = "That form isn't fully visible. Nothing was filled."
/** What a card's copy can take, and the card's field each needs. */
const COPY_FIELDS: CardCopyField[] = ["number", "expiry", "cvv"]

/** A fill's destination: a frame, its form, and for a menu's own field, its section. */
type Destination = { target: Placed; form: number; section?: string }
type Approval = { target: Placed; form: number; approved: FormsApproved }

interface FormsToken {
  /** The top page, where the menu is. */
  owner: FrameTarget
  /** The frame the field is in (the owner, or a frame below it). */
  source: FrameTarget
  kind: FormKind
  form: number
  section: string
  /** The host fields the section's fields need: an item with none of them isn't listed. */
  needs: string[]
  /** The section's roles, to say what each identity fills. */
  roles: FormRole[]
  createdAt: number
  menuDocumentId?: string
  picked?: boolean
  /** A pick's values went to the field's own frame, which let go of the menu then (see applyFormsFill). */
  filled?: boolean
}

export interface FormsReport extends Placed {
  kinds: FormKind[]
  form: number
}

/** A frame's place in the page, for what it may get. */
export interface Placed extends FrameTarget {
  /** A payment provider's frame: its name. */
  provider?: string
}

/**
 * The frame a content-script message came from, if it may get `kind`: the
 * top page; a frame of the top page's site; or, for a card, a payment
 * provider's frame on an https page. Origins come from the browser's record
 * of the sender; sandboxed and opaque frames get nothing, as do incognito tabs.
 */
/**
 * The top frame's origin URL for subframe `target`, when the full
 * browser-recorded ancestor chain is intact, acyclic, fillable, and every
 * intermediate frame strictly between leaf and top is same-site with top.
 */
async function formsAncestorsTop(target: FrameTarget): Promise<URL | null> {
  const chain = await frameChain(target)
  if (!chain || chain[0].origin !== target.origin) return null
  try {
    const topUrl = new URL(chain[chain.length - 1].origin)
    for (const ancestor of chain.slice(1, -1)) {
      if (!sameSite(new URL(ancestor.origin), topUrl)) return null
    }
    return topUrl
  } catch {
    return null
  }
}

/** Whether a previously placed subframe still passes ancestor-chain and site/provider rules. */
async function placedAllowed(target: Placed, kind: FormKind): Promise<boolean> {
  const topUrl = await formsAncestorsTop(target)
  if (!topUrl) return false
  if (target.provider) return kind === "card" && securePage(topUrl)
  try {
    return sameSite(new URL(target.origin), topUrl)
  } catch {
    return false
  }
}

export async function formsTargetFor(sender: chrome.runtime.MessageSender, kind: FormKind): Promise<Placed | null> {
  const tabId = sender.tab?.id
  if (tabId === undefined || sender.tab?.incognito || sender.id !== chrome.runtime.id || !sender.documentId) return null
  const url = senderOrigin(sender)
  if (!url || !fillableOrigin(url)) return null
  const frameId = sender.frameId ?? 0
  const target = { tabId, frameId, documentId: sender.documentId, origin: url.origin }
  if (frameId === 0) return target
  const topUrl = await formsAncestorsTop(target)
  if (!topUrl) return null
  if (sameSite(url, topUrl)) return target
  const provider = kind === "card" && securePage(topUrl) ? paymentProvider(url) : null
  return provider ? { ...target, provider: provider.name } : null
}

function cleanApproved(reply: unknown): FormsApproved | null {
  const a = reply as Partial<FormsApproved> | null
  if (!a || typeof a.approval !== "string" || !a.approval) return null
  const roles = cleanRoles<FormRole>(a.roles, FORM_ROLES)
  if (!roles.length || (a.boxes !== undefined && !isBoxes(a.boxes))) return null
  return { approval: a.approval, roles, boxes: a.boxes }
}

export class Forms {
  private tokens = new Map<string, FormsToken>()
  private lists = new Map<string, { at: number; reply: FormsReply }>()
  /** The identity and card forms each tab's frames last reported. */
  private pages = new Map<number, Map<number, FormsReport>>()
  /** Sites whose fields already showed the locked row on focus since Deadbolt last locked or unlocked. */
  private lockedShown = new Set<string>()
  private lastState: string
  /** The card and identity each tab last had filled, and when: a save may write their unchanged values back to them (bg/save.ts). */
  private filled = new Map<number, { card?: string; identity?: string; at: number }>()
  /** The locked form menu waiting on an unlock it asked for (see bg/unlock.ts). */
  readonly unlocker: Unlocker

  constructor(private host: VaultBackend) {
    this.lastState = host.status.state
    host.onChange((status) => {
      this.lists.clear()
      if (status.state !== this.lastState) this.lockedShown.clear()
      this.lastState = status.state
      // Locked or gone: no unlocked menu may still pick, and no fill is remembered for a save.
      if (status.state !== "ready") {
        this.closeMenus()
        this.filled.clear()
      }
    })
    // After the listener above, so a menu that unlocked lists afresh. A menu
    // kept to be read goes once read, unless it's a locked menu again.
    this.unlocker = new Unlocker(host, (p) => this.resumeUnlock(p), () => {
      if (this.host.status.state !== "locked") this.closeMenus()
    })
  }

  /** Closes the open menus of a vault that isn't ready. Kept: a locked menu waiting on the unlock it asked for, until ready. */
  private closeMenus() {
    const state = this.host.status.state
    if (state === "ready") return
    for (const [token, t] of this.tokens) {
      if (state === "locked" && this.unlocker.pending?.token === token) continue
      // One just told why its unlock failed stays to be read (it has no rows to pick).
      if (this.unlocker.told(token)) continue
      this.tokens.delete(token)
      void sendToFrame(t.owner, { type: "db:close-menu", token })
      void this.menuGone(t)
    }
  }

  /** The user picked "Unlock Deadbolt" in a locked form menu: quick unlock, or Deadbolt's window (see bg/unlock.ts). */
  async menuUnlock(token: string, sender: chrome.runtime.MessageSender): Promise<UnlockReply> {
    const t = await this.token(token, sender)
    if (!t || t.picked) return { ok: false, message: "This menu has expired." }
    t.createdAt = Date.now()
    const pending = { tabId: t.owner.tabId, token }
    if (this.host.status.state !== "ready") return this.unlocker.prompt(pending)
    await this.resumeUnlock({ ...pending, at: Date.now() })
    return { ok: true, app: false }
  }

  /** The vault unlocked while this form menu waited on it: refresh in place and focus if items fit. */
  private async resumeUnlock(p: PendingUnlock) {
    const t = this.tokens.get(p.token)
    if (!t || t.picked || t.owner.tabId !== p.tabId || Date.now() - t.createdAt > TOKEN_TTL_MS) return
    t.createdAt = Date.now()
    const reply = await this.list(t.source.origin).catch(() => null)
    await chrome.runtime.sendMessage({ type: "db:menu-refresh", token: p.token } satisfies MenuRefresh).catch(() => {})
    if (reply && usable(reply, t.kind, t.needs).length > 0) {
      await sendToFrame(t.owner, { type: "db:menu-resumed", token: p.token })
    }
  }

  owns(token: unknown): boolean {
    return typeof token === "string" && this.tokens.has(token)
  }

  /** Picks on their way: a reload waits for them (bg/reload.ts). */
  private picking = 0

  /**
   * Whether a menu waits on the user, or a pick's fill is in flight: a
   * reload waits for it (bg/reload.ts).
   */
  busy(): boolean {
    if (this.picking > 0) return true
    const now = Date.now()
    for (const t of this.tokens.values()) if (!t.picked && now - t.createdAt <= TOKEN_TTL_MS) return true
    return false
  }

  /** Runs `work` counted as a pick on its way. */
  private async duringPick<T>(work: () => Promise<T>): Promise<T> {
    this.picking++
    try {
      return await work()
    } finally {
      this.picking--
    }
  }

  private async list(origin: string): Promise<FormsReply> {
    const cached = this.lists.get(origin)
    if (cached && Date.now() - cached.at < LIST_TTL_MS) return cached.reply
    const reply = await this.host.send({ type: "forms", origin, kinds: ["identity", "card"] })
    this.lists.set(origin, { at: Date.now(), reply })
    return reply
  }

  private async token(token: string, sender: chrome.runtime.MessageSender, parent?: string): Promise<FormsToken | undefined> {
    const t = this.tokens.get(token)
    if (!t || Date.now() - t.createdAt > TOKEN_TTL_MS || !sender.documentId) return undefined
    if (t.menuDocumentId === undefined) {
      if (parent === undefined || !(await menuFrameOf(sender, t.owner, parent))) return undefined
      t.menuDocumentId = sender.documentId
    }
    return t.menuDocumentId === sender.documentId && sender.tab?.id === t.owner.tabId ? t : undefined
  }

  /** A content script reported which kinds of form its frame has now. */
  async page(sender: chrome.runtime.MessageSender, kinds: unknown, form: unknown) {
    const clean = Array.isArray(kinds) ? (["identity", "card"] as const).filter((k) => kinds.includes(k)) : []
    // An empty report clears a frame's prior entry; pass "card" so payment-provider frames can clear theirs too.
    const target = await formsTargetFor(sender, !clean.length || clean.includes("card") ? "card" : "identity")
    if (!target || !Number.isSafeInteger(form)) return
    const frames = this.pages.get(target.tabId) ?? new Map<number, FormsReport>()
    if (!clean.length) frames.delete(target.frameId)
    else frames.set(target.frameId, { ...target, kinds: [...clean], form: form as number })
    this.pages.set(target.tabId, frames)
    // An open popup lists what the page has now.
    void chrome.runtime.sendMessage({ type: "db:forms-changed", tabId: target.tabId } satisfies FormsChanged).catch(() => {})
    // The top page hears whether a provider's card frame is below it: its own
    // submit may then carry a card typed there (see bg/save.ts formCapture).
    if (target.frameId !== 0) {
      const on = [...frames.values()].some((f) => f.provider && f.kinds.includes("card"))
      const { target: top } = await topTarget(target.tabId)
      if (top) void sendToFrame(top, { type: "db:forms-frames", on })
    }
  }

  /** The frames of a tab that last reported identity or card fields, each with what it may get. */
  reported(tabId: number): FormsReport[] {
    return [...(this.pages.get(tabId)?.values() ?? [])]
  }

  /**
   * The menu for an identity or card field the user clicked into. In the
   * top page, its token goes back to the content script, which opens the
   * menu under the field. In a frame below, the background opens it in the
   * top page, under where the field shows there (`box`, carried up through
   * every frame and checked on the way: see boxesInTop), and the frame gets
   * no token.
   */
  async query(sender: chrome.runtime.MessageSender, kind: unknown, form: unknown, section: unknown, explicit: boolean, box: unknown, roles?: unknown): Promise<QueryReply> {
    if (kind !== "identity" && kind !== "card") return { rows: 0 }
    if (!Number.isSafeInteger(form) || typeof section !== "string" || section.length > 200) return { rows: 0 }
    const source = await formsTargetFor(sender, kind)
    if (!source) return { rows: 0 }
    let owner: FrameTarget = source
    let at: Box | undefined
    if (source.frameId !== 0) {
      const own = cleanBox(box)
      const top = own ? await chrome.webNavigation.getFrame({ tabId: source.tabId, frameId: 0 }).catch(() => null) : null
      const shown = own ? await boxesInTop(source, [own], LOGIN_FRAME_PLACE) : null
      if (!top?.documentId || !shown) return { rows: 0 }
      owner = { tabId: source.tabId, frameId: 0, documentId: top.documentId, origin: new URL(top.url).origin }
      at = shown[0]
    }
    await this.host.connect()
    if (!this.host.capabilities.includes("forms")) return { rows: 0 }
    const state = this.host.status.state
    const site = siteOf(new URL(owner.origin).hostname) ?? owner.origin
    const sectionRoles = cleanRoles<FormRole>(roles, FORM_ROLES)
    const needs: string[] = fieldsFor(sectionRoles)
    let rows = 0
    if (state === "locked") {
      if (explicit || !this.lockedShown.has(site)) rows = 1
      this.lockedShown.add(site)
    } else if (state === "ready") {
      const reply = await this.list(source.origin).catch(() => null)
      rows = reply ? usable(reply, kind, needs).length : 0
    }
    if (!rows) return { rows: 0 }
    for (const [t, v] of this.tokens) if (Date.now() - v.createdAt > TOKEN_TTL_MS) this.tokens.delete(t)
    const token = newToken()
    this.tokens.set(token, { owner, source, kind, form: form as number, section, needs, roles: sectionRoles, createdAt: Date.now() })
    if (!at) return { token, rows }
    const opened = await sendToFrame<boolean>(owner, { type: "db:open-at", token, rows, box: at })
    if (!opened) this.tokens.delete(token)
    return { rows: opened ? rows : 0 }
  }

  /**
   * The frames a pick of `t` fills: its own section, and for a card, the
   * other frames of the same party that reported card fields. From a payment
   * provider's frame, only that provider's other frames (a Braintree page has
   * one per field), never the page or another provider; from the top page or
   * a frame of its site, only the top page and frames of its site, never a
   * provider's frame. One pick never hands a card to two parties.
   */
  private targets(t: FormsToken): Destination[] {
    const source = t.source as Placed
    const own = { target: source, form: t.form, section: t.section }
    if (t.kind !== "card") return [own]
    const others = [...(this.pages.get(t.owner.tabId)?.values() ?? [])]
      .filter((p) => p.kinds.includes("card") && p.frameId !== source.frameId && p.provider === source.provider)
      .map((p) => ({ target: p as Placed, form: p.form }))
    return [own, ...others]
  }

  async menuLoad(token: string, sender: chrome.runtime.MessageSender, parent: string): Promise<MenuLoadReply | null> {
    const t = await this.token(token, sender, parent)
    if (!t || t.picked) return null
    if (this.host.status.state !== "ready")
      return {
        kind: "status",
        status: this.host.status,
        ...(this.host.status.state === "locked" && this.host.capabilities.includes("unlock-prompt") ? { unlock: true } : {}),
      }
    try {
      const reply = await this.list(t.source.origin)
      const site = siteOf(new URL(t.owner.origin).hostname) ?? new URL(t.owner.origin).hostname
      // Every destination of a pick is the source's party (see targets): a provider's frames, or the site's own.
      const into = (t.source as Placed).provider
      const items = usable(reply, t.kind, t.needs)
      return {
        kind: "forms",
        form: t.kind,
        site,
        identities: t.kind === "identity" ? (items as FormIdentity[]) : [],
        cards: t.kind === "card" ? (items as FormCard[]) : [],
        verify: t.kind === "card" && reply.canVerify,
        ...(t.kind === "identity" ? { fills: Object.fromEntries(items.map((i) => [i.ref, fillsWords(t.roles, i.fields)])) } : {}),
        ...(into ? { into } : {}),
      }
    } catch {
      return { kind: "status", status: this.host.status }
    }
  }

  /**
   * The user picked an identity or card: every frame it goes to fixes which
   * of its fields may be filled (a frame below the top page only if they all
   * show through every frame above), the host is asked once for just the
   * values those fields need (a card's number or code make the daemon ask
   * for Touch ID), frames below are checked again once the values are in
   * hand, and each frame gets the values for its own fields.
   */
  async menuPick(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<PickReply> {
    return this.duringPick(() => this.pickIdentity(token, ref, sender))
  }

  private async pickIdentity(token: string, ref: string, sender: chrome.runtime.MessageSender): Promise<PickReply> {
    const t = await this.token(token, sender)
    if (!t || t.picked) return { ok: false, message: "This menu has expired." }
    t.picked = true
    const reply = await this.list(t.source.origin).catch(() => null)
    const item = reply ? usable(reply, t.kind, t.needs).find((i) => i.ref === ref) : undefined
    if (!item) return { ok: false, message: "That isn't here anymore." }
    const targets = this.targets(t)
    // Frames below (and, after a passphrase prompt, the top page) are measured with the pill put away (see db:hold).
    const framed = targets.some((x) => x.target.frameId !== 0)
    const hold = async (on: boolean, top = false) => {
      if (framed || top) await sendToFrame(t.owner, { type: "db:hold", token, hold: on })
    }
    await hold(true)
    let approved: Approval[]
    try {
      approved = await this.approveAll(t.kind, targets)
    } finally {
      await hold(false)
    }
    // The field the user picked from has to be among them.
    if (!approved.some((a) => a.target.frameId === t.source.frameId)) return { ok: false, message: t.source.frameId === 0 ? "The page changed. Try again." : NOT_SHOWN }
    const fields = fieldsFor(approved.flatMap((a) => a.approved.roles))
    if (!fields.length) return { ok: false, message: "The page changed. Try again." }
    const verify = fields.some((f) => VERIFIED_FIELDS.includes(f))
    const body = { type: "fill-form" as const, origin: t.source.origin, ref, fields }
    let values: Record<string, string>
    try {
      ;({ values } = await this.host.send(body, verify ? { timeout: VERIFY_TIMEOUT_MS } : {}))
    } catch (err) {
      return { ok: false, message: formsError(err, verify) }
    }
    // Frames below are checked again once the values are in hand.
    await hold(true)
    let shown: typeof approved
    try {
      shown = []
      for (const a of approved) if (a.target.frameId === 0 || (await stillShown(a.target, a.approved, t.kind))) shown.push(a)
    } finally {
      await hold(false)
    }
    if (!shown.some((a) => a.target.frameId === t.source.frameId)) return { ok: false, message: NOT_SHOWN }
    let filled = 0
    for (const a of shown) {
      const mine = fieldsFor(a.approved.roles)
      const own = Object.fromEntries(Object.entries(values).filter(([k]) => (mine as string[]).includes(k)))
      if (a.target.frameId === t.source.frameId) t.filled = true
      const ack = await sendToFrame<FormsAck>(a.target, { type: "db:forms-fill", values: own, form: a.form, approval: a.approved.approval })
      filled += cleanRoles<FormRole>(ack?.filled, FORM_ROLES).length
    }
    if (!filled) return { ok: false, message: "The page changed. Try again." }
    this.filled.set(t.owner.tabId, { ...this.filled.get(t.owner.tabId), [t.kind]: ref, at: Date.now() })
    return { ok: true }
  }

  /** The card and identity last filled in the tab, in the last ten minutes. */
  filledFrom(tabId: number): { card?: string; identity?: string } {
    const f = this.filled.get(tabId)
    return f && Date.now() - f.at < FILLED_TTL_MS ? { card: f.card, identity: f.identity } : {}
  }

  /** Which fields each target may fill now; a frame below only if every one shows through every frame above. */
  private async approveAll(kind: FormKind, targets: Destination[]): Promise<Approval[]> {
    const approved: Approval[] = []
    for (const x of targets) {
      const framed = x.target.frameId !== 0
      if (framed && !(await placedAllowed(x.target, kind))) continue
      const a = cleanApproved(await sendToFrame(x.target, { type: "db:forms-approve", form: x.form, kind, ...(x.section !== undefined ? { section: x.section } : {}), measure: framed }))
      if (!a) continue
      if (framed && !(a.boxes && (await boxesInTop(x.target, a.boxes, FORM_FRAME)))) continue
      approved.push({ target: x.target, form: x.form, approved: a })
    }
    return approved
  }

  /**
   * The cards and identities the toolbar popup lists for the tab, and what of
   * them its page shows fields for. Listed for the top page's origin, as its
   * logins are. Cards and addresses list on any page that can be filled,
   * fields or not (a card's copy is for the pages whose fields Deadbolt
   * can't write). Nothing when the vault has none and the page has no
   * address form, or it can't fill forms.
   */
  async popupState(tabId: number, origin: string, loginForm: boolean): Promise<PopupForms | undefined> {
    if (!this.host.capabilities.includes("forms")) return undefined
    const reply = await this.list(origin).catch(() => null)
    const reports = this.reported(tabId)
    // An address form with no address saved is said too (the popup's way to add one).
    const identityFill = reports.some((r) => !r.provider && r.kinds.includes("identity"))
    if (!reply || (!reply.cards.length && !reply.identities.length && !identityFill)) return undefined
    const cards = reports.filter((r) => r.kinds.includes("card"))
    // A provider's frame is where a fill goes first (see fillFromPopup): say so.
    const into = cards.find((r) => r.provider)?.provider
    return {
      cards: reply.cards,
      identities: reply.identities,
      canVerify: reply.canVerify,
      ...(cards.length ? { cardFill: into ? { into } : {} } : {}),
      ...(identityFill ? { identityFill: true } : {}),
      ...(loginForm ? { loginForm: true } : {}),
    }
  }

  /**
   * Fill from the popup: a card or an identity into the fields the tab's
   * frames reported. The popup is no evidence that the user sees a frame, so
   * the rules are a menu pick's: only fields each frame approves, a frame
   * below the top page only if all of them show through every frame above,
   * checked once to choose and again with the values in hand, and one party
   * for one fill.
   */
  async popupFill(tabId: number, kind: FormKind, ref: string): Promise<PickReply> {
    return this.duringPick(() => this.fillFromPopup(tabId, kind, ref))
  }

  private async fillFromPopup(tabId: number, kind: FormKind, ref: string): Promise<PickReply> {
    const { target: top, url } = await topTarget(tabId)
    if (!top || !url) return { ok: false, message: "Deadbolt can't fill this page." }
    const reply = await this.list(top.origin).catch((err: unknown) => err)
    if (reply instanceof Error) return { ok: false, message: formsError(reply) }
    if (!usable(reply as FormsReply, kind, []).some((i) => i.ref === ref)) return { ok: false, message: "That isn't here anymore." }
    const what = kind === "card" ? "card" : "address"
    const reports = this.reported(tabId).filter((r) => r.kinds.includes(kind))
    if (!reports.length) return { ok: false, message: `No ${what} fields to fill on this page.` }
    // A menu or offer of Deadbolt's own in the top page would read as covering every frame's fields (see db:hold).
    if (reports.some((r) => r.frameId !== 0)) await sendToFrame(top, { type: "db:hold", token: "", hold: true, clear: "all" })
    const approved = await this.approveParty(kind, reports, securePage(url))
    if (!approved.length) return { ok: false, message: NOT_SHOWN }
    const fields = fieldsFor(approved.flatMap((a) => a.approved.roles))
    if (!fields.length) return { ok: false, message: "The page changed. Try again." }
    // As a menu lists it: an item with none of what the fields take fills nothing, so nothing is asked for.
    if (!usable(reply as FormsReply, kind, fields).some((i) => i.ref === ref)) return { ok: false, message: `That ${what} has none of those fields.` }
    const verify = fields.some((f) => VERIFIED_FIELDS.includes(f))
    let values: Record<string, string>
    try {
      // The background asks, so Touch ID's sheet closing the popup loses nothing.
      ;({ values } = await this.host.send({ type: "fill-form", origin: top.origin, ref, fields }, verify ? { timeout: VERIFY_TIMEOUT_MS } : {}))
    } catch (err) {
      return { ok: false, message: formsError(err, verify) }
    }
    let filled = 0
    for (const a of approved) {
      if (a.target.frameId !== 0 && !(await stillShown(a.target, a.approved, kind))) continue
      const mine = fieldsFor(a.approved.roles)
      const own = Object.fromEntries(Object.entries(values).filter(([k]) => (mine as string[]).includes(k)))
      const ack = await sendToFrame<FormsAck>(a.target, { type: "db:forms-fill", values: own, form: a.form, approval: a.approved.approval })
      filled += cleanRoles<FormRole>(ack?.filled, FORM_ROLES).length
    }
    if (!filled) return { ok: false, message: approved.every((a) => a.target.frameId !== 0) ? NOT_SHOWN : "The page changed. Try again." }
    this.filled.set(tabId, { ...this.filled.get(tabId), [kind]: ref, at: Date.now() })
    return { ok: true }
  }

  /**
   * The one party a popup fill goes to, as the fields it may fill there. An
   * identity: the top page and frames of its site. A card: the first payment
   * provider whose frames show card fields (a Braintree page has one frame a
   * field), on a page that may hand it one; with none showing, the page and
   * its own frames. Never two providers, never a provider and the page.
   */
  private async approveParty(kind: FormKind, reports: FormsReport[], secure: boolean): Promise<Approval[]> {
    const of = (provider: string | undefined) => reports.filter((r) => r.provider === provider).map((r) => ({ target: r as Placed, form: r.form }))
    if (kind === "card" && secure) {
      for (const provider of new Set(reports.flatMap((r) => (r.provider ? [r.provider] : [])))) {
        const approved = await this.approveAll(kind, of(provider))
        if (approved.length) return approved
      }
    }
    return this.approveAll(kind, of(undefined))
  }

  /**
   * Copy from the popup: one field of a card, for a page whose fields can't
   * be filled. The host puts it on the clipboard itself, as a secret it clears
   * (`copy-card`): the value never comes here, and the copy lands even when
   * Touch ID's sheet has closed the popup. A host without `card-copy` hands
   * the value back as a fill of the one field, for the popup to copy.
   */
  async popupCopyCard(tabId: number, ref: string, field: CardCopyField): Promise<CopyReply> {
    return this.duringPick(() => this.copyFromPopup(tabId, ref, field))
  }

  private async copyFromPopup(tabId: number, ref: string, field: CardCopyField): Promise<CopyReply> {
    const said = { number: "card number", expiry: "expiry", cvv: "security code" }[field]
    const { target: top } = await topTarget(tabId)
    if (!top || !COPY_FIELDS.includes(field)) return { ok: false, message: "Deadbolt can't copy that here." }
    const reply = await this.list(top.origin).catch((err: unknown) => err)
    if (reply instanceof Error) return { ok: false, message: copyError(reply, false) }
    const card = (reply as FormsReply).cards.find((c) => c.ref === ref)
    if (!card) return { ok: false, message: "That card isn't here anymore." }
    if (!card.fields.includes(field)) return { ok: false, message: `That card has no ${said}.` }
    const verify = (VERIFIED_FIELDS as string[]).includes(field)
    const options = verify ? { timeout: VERIFY_TIMEOUT_MS } : {}
    try {
      if (this.host.capabilities.includes("card-copy")) {
        const { clearSecs } = await this.host.send({ type: "copy-card", origin: top.origin, ref, field }, options)
        return { ok: true, clearSecs }
      }
      const { values } = await this.host.send({ type: "fill-form", origin: top.origin, ref, fields: [field] }, options)
      const value = values[field]
      if (!value) return { ok: false, message: `That card has no ${said}.` }
      return { ok: true, text: field === "expiry" ? shortExpiry(value) : value }
    } catch (err) {
      return { ok: false, message: copyError(err, verify) }
    }
  }

  async menuResize(token: string, height: number, sender: chrome.runtime.MessageSender, width?: unknown, mode?: unknown, lift?: unknown) {
    const t = await this.token(token, sender)
    if (!t) return
    await sendToFrame(t.owner, resizeMessage(token, height, width, mode, lift))
  }

  async menuDismiss(token: string, sender: chrome.runtime.MessageSender) {
    const t = await this.token(token, sender)
    if (t) await sendToFrame(t.owner, { type: "db:close-menu", token })
  }

  async menuClose(token: string, sender: chrome.runtime.MessageSender) {
    const t = this.tokens.get(token)
    if (!t || sender.tab?.id !== t.owner.tabId || sender.documentId !== t.owner.documentId) return
    this.tokens.delete(token)
    await this.menuGone(t)
  }

  /**
   * A menu went, its token put away: the frame its field is in hears (see
   * db:menu-gone), or it would watch the field for a menu that isn't there.
   * Not once the pick's values went to it, when it let go of the menu (a
   * pick that filled nothing there, Touch ID turned down, say, it still
   * hears of), nor while another menu is open for a field there: that one
   * is the frame's menu now.
   */
  private async menuGone(t: FormsToken) {
    if (t.source.frameId !== 0 && !t.filled && !this.openFor(t.source).length) await sendToFrame(t.source, { type: "db:menu-gone" })
  }

  /**
   * A frame's card field the menu opened for in the top page: the user typed
   * in it, clicked elsewhere in the frame, or pressed esc there, none of
   * which the top page sees. Its open menu goes; a pick's pill stays.
   */
  async menuAway(sender: chrome.runtime.MessageSender) {
    for (const [token, t] of this.framed(sender)) {
      this.tokens.delete(token)
      await sendToFrame(t.owner, { type: "db:close-menu", token })
    }
  }

  /**
   * A frame's field the menu is open for in the top page moved inside its
   * frame: it now shows at `box` in the frame's viewport. The box goes up
   * through every frame with the checks it had when the menu opened (see
   * query), and the menu follows it there; when it doesn't show, the menu
   * goes. True if a menu followed.
   */
  async menuMove(sender: chrome.runtime.MessageSender, box: unknown): Promise<boolean> {
    const own = cleanBox(box)
    let moved = false
    for (const [token, t] of this.framed(sender)) {
      const shown = own ? await boxesInTop(t.source, [own], LOGIN_FRAME_PLACE) : null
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

  /** The open menus for a field in the frame `sender` is, a frame below the top page. */
  private framed(sender: chrome.runtime.MessageSender): Array<[string, FormsToken]> {
    if (sender.id !== chrome.runtime.id || !sender.frameId || !sender.documentId || sender.tab?.id === undefined) return []
    return this.openFor({ tabId: sender.tab.id, frameId: sender.frameId, documentId: sender.documentId })
  }

  /** The menus open (not picked: a pill) for a field in `frame`. */
  private openFor(frame: Pick<FrameTarget, "tabId" | "frameId" | "documentId">): Array<[string, FormsToken]> {
    return [...this.tokens].filter(([, t]) => !t.picked && t.source.tabId === frame.tabId && t.source.frameId === frame.frameId && t.source.documentId === frame.documentId)
  }

  navigated(d: { tabId: number; frameId: number }) {
    if (d.frameId === 0) this.pages.delete(d.tabId)
    else this.pages.get(d.tabId)?.delete(d.frameId)
    for (const [token, t] of this.tokens) {
      if (t.owner.tabId !== d.tabId || (d.frameId !== 0 && t.source.frameId !== d.frameId)) continue
      this.tokens.delete(token)
      if (d.frameId !== 0) void sendToFrame(t.owner, { type: "db:close-menu", token })
    }
  }

  forgetTab(tabId: number) {
    this.filled.delete(tabId)
    this.pages.delete(tabId)
    for (const [token, t] of this.tokens) if (t.owner.tabId === tabId) this.tokens.delete(token)
  }
}

async function stillShown(target: Placed, approved: FormsApproved, kind: FormKind): Promise<boolean> {
  if (!(await placedAllowed(target, kind))) return false
  const boxes = (await sendToFrame<{ boxes: Box[] }>(target, { type: "db:forms-approved", approval: approved.approval }))?.boxes
  return isBoxes(boxes) && !!(await boxesInTop(target, boxes, FORM_FRAME))
}

/**
 * The identities or cards of `kind` that have at least one of the fields
 * the section needs (all of them when it's not known).
 */
export function usable(reply: FormsReply, kind: FormKind, needs: string[]): Array<FormIdentity | FormCard> {
  const items: Array<FormIdentity | FormCard> = kind === "card" ? reply.cards : reply.identities
  return needs.length ? items.filter((i) => (i.fields as string[]).some((f) => needs.includes(f))) : items
}

/** Why a card's copy didn't happen, said as a copy's. */
function copyError(err: unknown, verify: boolean): string {
  if (err instanceof HostError && (err.code === "cancelled" || (verify && err.code === "failed"))) return "Touch ID didn't confirm it's you. Nothing was copied."
  if (err instanceof HostError && err.code === "not_found") return "That isn't in Deadbolt anymore."
  if (err instanceof HostError && err.code === "failed" && err.message) return err.message
  return fillError(err)
}

/**
 * Touch ID turned down (the daemon answers a card fill whose prompt didn't
 * go through with `failed`), or the item isn't there: say so plainly.
 */
export function formsError(err: unknown, verify = false): string {
  if (err instanceof HostError && (err.code === "cancelled" || (verify && err.code === "failed"))) return "Touch ID didn't confirm it's you. Nothing was filled."
  if (err instanceof HostError && err.code === "not_found") return "That isn't in Deadbolt anymore."
  return fillError(err)
}
