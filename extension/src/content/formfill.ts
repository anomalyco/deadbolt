// Writes an identity or a card into the fields of one section, and answers
// the background's checks before it (which fields may be filled; for a
// frame, where they show). The rules are the logins' (fill.ts, embed.ts):
// only fields fixed when the fill was approved, still where they were
// scanned, each one checked right before it's written.

import type { FormRole, FormsAck, FormsApproved, FormValues } from "../messages"
import type { CardField, FormKind, IdentityField } from "../protocol"
import { Approvals } from "./approvals"
import type { FormControl } from "./detect"
import { ownBoxes } from "./embed"
import { clippedBox, fillable, filledByDeadbolt, hiddenByStyle, noteFilled, onTop, ownValue, typedByUser } from "./fill"
import { formFieldInPlace, sectionFields, type FormField } from "./forms"
import { composedClosest, composedParent, formOf } from "./graph"
import { withAddressParts } from "./address"
import { cardBrand } from "../payments"
import { chooseOption, isCombobox } from "./combobox"
import { holds, typeChars } from "./typing"
import { CHOICE_ROLES, choiceFor, countryOf, monthOf, readBirthday, readBirthdayParts, readCardNumber, readExpiry, readExpiryParts, readPhone, shownText, shows, splitName, splitNumber, valueFor } from "./transform"

export interface FormsState {
  fields(): FormField[]
  /** Which snapshot `fields` is; it changes whenever they do. */
  form(): number
  rescan(): void
}

export const formApprovals = new Approvals<FormField>()

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/**
 * Sets a field's value through its own native setter, as fill.ts does for
 * inputs, so frameworks see the change. A select takes an option's value.
 * Checks the field once more right after focusing it.
 */
export function setFormValue(el: FormControl, value: string, guard: (el: FormControl) => boolean = () => true): boolean {
  const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, "value")!.set!
  el.focus({ preventScroll: true })
  if (!guard(el)) return false
  noteFilled(el, value)
  setter.call(el, value)
  if (el instanceof HTMLSelectElement && el.value !== value) return false
  el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: el instanceof HTMLSelectElement ? null : value }))
  el.dispatchEvent(new Event("change", { bubbles: true }))
  return true
}

/** The smallest an identity field may be, in CSS pixels: anything smaller is there to be missed. */
const MIN_IDENTITY = { width: 40, height: 16 }

/**
 * Whether an identity field may be filled as it stands, without scrolling
 * to it: enabled, at least 40×16, not hidden by style, all of it on screen,
 * and what's under its middle is the field (`ours`, Deadbolt's own surface,
 * doesn't count). An address goes only into fields the user can see now;
 * a page that tucks a field away gets nothing in it.
 */
export function onScreen(el: FormControl, ours?: Element | null, disabledSelect = false): boolean {
  if (!el.isConnected || (el.disabled && !(disabledSelect && el instanceof HTMLSelectElement)) || ("readOnly" in el && el.readOnly)) return false
  const r = el.getBoundingClientRect()
  if (r.width < MIN_IDENTITY.width || r.height < MIN_IDENTITY.height || hiddenByStyle(el)) return false
  const box = clippedBox(el)
  if (!box || (box.right - box.left) * (box.bottom - box.top) < 0.95 * r.width * r.height) return false
  return onTop(el, box, ours)
}

/**
 * Whether an identity field off screen may be scrolled to and filled on an
 * explicit pick: it passes every check onScreen makes but the viewport's.
 * Enabled, at least 40×16, not hidden by style, not inert, aria-hidden or
 * taken out of the tab order, within the page's width (never pushed off to
 * one side), and not cut by any scrolling or clipping box of the page (an
 * overflow box that hides a trap): only the window's scroll keeps it from
 * view, and the window can be scrolled (no `overflow: hidden` or `clip` on
 * the page's root, which would keep a field below the fold out of the
 * user's reach). And in a form, the same one as the field the user picked
 * from (`anchor`), if given. It's written only once it's scrolled into view
 * and passes onScreen there (see fillForm).
 */
export function offScreen(el: FormControl, anchor?: FormControl): boolean {
  if (!el.isConnected || el.disabled || ("readOnly" in el && el.readOnly) || el.tabIndex < 0) return false
  // Through shadow roots, as the scan finds a field's form (see formOf).
  const form = formOf(el)
  if (!form || (anchor && form !== formOf(anchor))) return false
  if (composedClosest(el, "[inert], [aria-hidden=true]")) return false
  const r = el.getBoundingClientRect()
  if (r.width < MIN_IDENTITY.width || r.height < MIN_IDENTITY.height || hiddenByStyle(el)) return false
  if (r.left < 0 || r.right > innerWidth || r.top + scrollY < 0) return false
  const rootOverflow = getComputedStyle(document.documentElement).overflowY
  const bodyOverflow = document.body ? getComputedStyle(document.body).overflowY : "visible"
  // With the root's overflow visible, the body's is the viewport's.
  const viewport = rootOverflow === "visible" ? bodyOverflow : rootOverflow
  if (viewport === "hidden" || viewport === "clip") return false
  let box = clippedBox(el, false)
  // A root that scrolls itself and a body that scrolls (or clips) on its own: the body's box clips too.
  if (box && rootOverflow !== "visible" && bodyOverflow && bodyOverflow !== "visible") {
    const b = document.body.getBoundingClientRect()
    box = { left: Math.max(box.left, b.left), top: Math.max(box.top, b.top), right: Math.min(box.right, b.right), bottom: Math.min(box.bottom, b.bottom) }
  }
  return !!box && box.right > box.left && box.bottom > box.top && (box.right - box.left) * (box.bottom - box.top) >= 0.95 * r.width * r.height
}

/**
 * Scroll positions a fill moved to bring fields into view, kept the first
 * time each moved, and put back once the fill is done: the window's, and
 * those of any scrolling box above the field.
 */
class ScrollKeeper {
  private kept = new Map<Element | Window, [number, number]>()

  /** Scrolls `el` into view, keeping where everything was first. */
  bring(el: Element) {
    if (!this.kept.has(window)) this.kept.set(window, [scrollX, scrollY])
    for (let node = composedParent(el); node; node = composedParent(node)) if (!this.kept.has(node) && (node.scrollTop || node.scrollLeft || node.scrollHeight > node.clientHeight)) this.kept.set(node, [node.scrollLeft, node.scrollTop])
    // Instant, whatever the page's scroll-behavior: the field is checked right after.
    el.scrollIntoView?.({ block: "center", inline: "nearest", behavior: "instant" })
  }

  restore() {
    for (const [node, [left, top]] of this.kept) {
      ;(node as Window | Element).scrollTo?.({ left, top, behavior: "instant" })
    }
    this.kept.clear()
  }
}

/** The check a field of `kind` gets before it's approved and again before it's written. */
export const fillCheck = (kind: FormKind, ours?: Element | null) => (el: FormControl) => (kind === "identity" ? onScreen(el, ours) : fillable(el, ours))

/**
 * The check at approval: as fillCheck, except that a field the page has
 * disabled until an earlier one is chosen is approved to wait for it: an
 * address select (a state list waiting for its country), and with
 * `cardGate` (the card's form has a card type to choose, enabled), a card
 * field (a number and code a checkout opens once the type is picked). It's
 * written only once the page enables it, after the full check again (see
 * fillForm).
 */
const approveCheck = (kind: FormKind, ours?: Element | null, cardGate = false) => (el: FormControl) => (kind === "identity" ? onScreen(el, ours, true) : fillable(el, ours, true, cardGate))

/** A field the page hasn't opened yet: disabled, or a select with only placeholder options (no value). */
const unloaded = (el: FormControl) => el.disabled || (el instanceof HTMLSelectElement && !Array.from(el.options).some((o) => o.value))

/**
 * A state select beside a country that doesn't list the identity's region
 * yet: a placeholder with a value of its own (`<option value="0">Select</option>`),
 * or another country's regions, until the country chosen loads its own.
 */
const awaitsCountry = (f: FormField, roles: FormRole[], values: FormValues) =>
  f.el instanceof HTMLSelectElement && f.role === "address-level1" && !!values.region && roles.includes("country") && valueFor(f.role, f.el, values) === undefined

/** Roles a mask often formats as they're typed, turning a whole value written at once down (see typeChars). */
const MASKED = new Set<FormRole>(["cc-number", "cc-exp", "tel", "tel-national"])

/**
 * Writes `value` (see setFormValue); a masked field that didn't keep it is
 * typed into a character at a time instead, through the same check, and
 * counts as written only if it then holds the value. What a masked field
 * holds, formatted, is what Deadbolt filled there.
 */
function writeValue(f: FormField, value: string, guard: (el: FormControl) => boolean): boolean {
  if (!setFormValue(f.el, value, guard)) return false
  const el = f.el
  if (!MASKED.has(f.role) || !(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return true
  if (!holds(el, value) && !typeChars(el, value, () => guard(el))) return false
  // As the mask formatted it ("4242 4242 4242 4242"): that's what Deadbolt filled.
  noteFilled(el, el.value)
  return true
}

/** How long a select waits for its options after the rest of the fill (a country's states loading). */
const DEPENDENT_WAIT_MS = 2500

/**
 * Fills one section's fields from `values`: each field gets what its role
 * and its element want (see transform.ts); a card number split over boxes
 * goes in only as a whole, one slice per box; a whole address in the first
 * line is split for a form that asks for its parts (see address.ts); a
 * country or state combobox gets its option chosen (see combobox.ts), the
 * country first. Fields with nothing to write are left alone, and so are
 * fields holding what the user typed themselves (a value Deadbolt filled
 * before may be replaced). A field `reach` takes (see offScreen, for an
 * identity the user picked) that fails `check` only for being off screen is
 * scrolled into view and checked again there; once the fill is done, the
 * page scrolls back to where the user had it. Returns the roles written.
 */
export async function fillForm(fields: FormField[], given: FormValues, check: (el: FormControl) => boolean = fillable, reach?: (el: FormControl) => boolean): Promise<{ filled: FormRole[]; last?: FormControl }> {
  const scroll = new ScrollKeeper()
  try {
    return await fillAll(fields, given, (el) => check(el) || (!!reach?.(el) && (scroll.bring(el), check(el))))
  } finally {
    scroll.restore()
  }
}

async function fillAll(fields: FormField[], given: FormValues, check: (el: FormControl) => boolean): Promise<{ filled: FormRole[]; last?: FormControl }> {
  const filled: FormRole[] = []
  let last: FormControl | undefined
  const roles = fields.map((f) => f.role)
  const values = withAddressParts(given, roles)
  let ordered = [...fields].sort((a, b) => (a.el.compareDocumentPosition(b.el) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1))
  // The country before the region, wherever it is: a state list can depend on it.
  const region = ordered.findIndex((f) => f.role === "address-level1")
  const late = ordered.filter((f, i) => region >= 0 && i > region && f.role === "country")
  if (late.length) {
    ordered = ordered.filter((f) => !late.includes(f))
    ordered.splice(region, 0, ...late)
  }
  // A card's type first, wherever it is: a checkout can keep the number and code disabled until it's chosen.
  if (ordered.some((f) => f.role === "cc-type")) ordered = [...ordered.filter((f) => f.role === "cc-type"), ...ordered.filter((f) => f.role !== "cc-type")]
  // With a calling code box of its own, the number box takes the national number.
  const national = roles.includes("tel-country-code")
  const roleOf = (f: FormField): FormRole => (f.role === "tel" && national ? "tel-national" : f.role)
  const ok = (group: FormField[]) => (el: FormControl) => group.every(formFieldInPlace) && check(el)
  const done = new Set<FormField>()
  const later: FormField[] = []
  /** Of `later`, the state selects that wait only on a country this fill chose. */
  const onCountry = new Set<FormField>()
  for (const f of ordered) {
    if (done.has(f)) continue
    if (f.role === "cc-number" && f.split) {
      const boxes = ordered.filter((b) => b.role === "cc-number" && b.split && b.form === f.form)
      boxes.forEach((b) => done.add(b))
      if (!values.number || !boxes.every((b) => ok(boxes)(b.el))) continue
      if ((await Promise.all(boxes.map((b) => typedByUser(b.el, b.el.value)))).some(Boolean)) continue
      const parts = splitNumber(values.number, boxes.map((b) => b.el))
      let i = 0
      if (filled.length) await sleep(30)
      while (i < boxes.length && setFormValue(boxes[i].el, parts[i], ok(boxes))) i++
      if (i === boxes.length) {
        filled.push("cc-number")
        last = boxes[i - 1].el
      }
      continue
    }
    done.add(f)
    // A field the page has disabled, or a select with nothing to choose yet, waits for the fields before it (its country, its card type) to open it.
    if (unloaded(f.el)) {
      later.push(f)
      continue
    }
    // So does a state select with no option for the region: the country's change may load it.
    if (awaitsCountry(f, roles, values)) {
      later.push(f)
      onCountry.add(f)
      continue
    }
    // A combobox for a country or state is chosen in, not typed in (see combobox.ts).
    if (isCombobox(f.el) && CHOICE_ROLES.has(f.role)) {
      const choice = choiceFor(f.role, values)
      if (!choice || shows(f.el.value, choice) || !ok([f])(f.el) || (await typedByUser(f.el, f.el.value))) continue
      if (filled.length) await sleep(30)
      if (await chooseOption(f.el, choice, ok([f]), () => formFieldInPlace(f))) {
        filled.push(f.role)
        last = f.el
      }
      continue
    }
    const value = valueFor(roleOf(f), f.el, values)
    if (value === undefined || value === "" || !ok([f])(f.el)) continue
    if (!(f.el instanceof HTMLSelectElement) && (await typedByUser(f.el, f.el.value))) continue
    // A beat between fields for pages that react to each one (a country that redraws the region list).
    if (filled.length) await sleep(30)
    if (writeValue(f, value, ok([f]))) {
      filled.push(f.role)
      last = f.el
    }
  }
  // Fields the page fills in or enables once an earlier choice is made (a
  // country's states, a card type's number and code): only after this fill
  // wrote something, for a moment, each one once it's enabled and has its
  // value, through the full check.
  const until = Date.now() + DEPENDENT_WAIT_MS
  for (const f of filled.length ? later : []) {
    // No country chosen, no list to wait for: a state the select doesn't have is left alone at once.
    if (onCountry.has(f) && !filled.includes("country")) continue
    while ((unloaded(f.el) || valueFor(roleOf(f), f.el, values) === undefined) && Date.now() < until) await sleep(100)
    if (unloaded(f.el)) continue
    const value = valueFor(roleOf(f), f.el, values)
    if (!value || !ok([f])(f.el)) continue
    if (!(f.el instanceof HTMLSelectElement) && (await typedByUser(f.el, f.el.value))) continue
    if (writeValue(f, value, ok([f]))) {
      filled.push(f.role)
      last = f.el
    }
  }
  return { filled: [...new Set(filled)], last }
}

/** The section's fields that may be filled now; with `measure`, only if they all show (for a frame). */
export async function approveForms(state: FormsState, form: number, kind: FormKind, section: string | undefined, measure: boolean, ours?: Element | null): Promise<FormsApproved | null> {
  state.rescan()
  if (state.form() !== form) return null
  const all = sectionFields(state.fields(), section, kind)
  // A card type to choose, enabled: the card's fields the page keeps disabled until then are approved to wait for it.
  const cardGate = kind === "card" && all.some((f) => f.role === "cc-type" && !f.el.disabled)
  const shown = all.filter((f) => approveCheck(kind, ours, cardGate)(f.el))
  // An identity's fields off screen in the form of one that shows go too, scrolled to as they're written (see offScreen). Not for a frame, whose fields must all show.
  const anchors = shown.map((f) => f.el)
  const fields = kind === "identity" && !measure && anchors.length ? all.filter((f) => shown.includes(f) || anchors.some((a) => offScreen(f.el, a))) : shown
  if (!fields.length) return null
  const boxes = measure ? await ownBoxes(fields) : undefined
  if (boxes === null || state.form() !== form) return null
  return { approval: formApprovals.grant(form, fields), roles: [...new Set(fields.map((f) => f.role))], ...(boxes ? { boxes } : {}) }
}

/** Where a forms approval's fields show now: all of them, still found. */
export function approvedForms(state: FormsState, id: string) {
  state.rescan()
  const fields = formApprovals.get(id, state.form())
  const current = state.fields()
  if (!fields || !fields.every((f) => current.some((c) => c.el === f.el && c.role === f.role))) return Promise.resolve(null)
  return ownBoxes(fields)
}

/** A fill's fields: only those approved, still among the current ones. */
export function takeApproved(state: FormsState, id: string, form: number): FormField[] | null {
  state.rescan()
  return formApprovals.take(id, form, state.fields())
}

// ---- Reading what was submitted, for a save ------------------------------------

/**
 * What a submitted form held in identity and card fields, by the host's
 * field names. Never a security code. `typed`: the fields the user typed
 * into or chose in themselves; `filled`: those still holding what Deadbolt
 * filled. Only those may change a saved item (bg/save.ts); any other value
 * is the page's, kept only for a new item, and only if it showed.
 */
export interface Submitted {
  card?: Partial<Record<CardField, string>>
  identity?: Partial<Record<IdentityField, string>>
  typed?: string[]
  filled?: string[]
}

const inOrder = (a: FormField, b: FormField) => (a.el.compareDocumentPosition(b.el) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1)

/** How many of `fields` hold what the user typed or chose themselves. */
async function typedIn(fields: FormField[], val: (el: FormControl) => string): Promise<number> {
  return (await Promise.all(fields.map((f) => typedByUser(f.el, val(f.el))))).filter(Boolean).length
}

/** Each value read, with the fields it came from (a full name gives a given and a family name). */
type Read<K extends string> = { values: Partial<Record<K, string>>; from: Map<K, FormControl[]> }

/**
 * What the user submitted in `fields`, for an offer to save it once the
 * submit has gone through (bg/save.ts). A kind counts only when the user
 * typed into (or chose in) at least one of its fields themselves: a form
 * Deadbolt filled and nobody changed offers nothing. Each value says
 * whether the user typed it or Deadbolt filled it; one that's neither (the
 * page's own) is kept only if its field showed as a fill needs it to
 * (fillCheck: on screen, its size, on top), checked as the submit came in,
 * before the page could react to it. A card number counts only as typed or
 * filled, and a security code is never read. Of several identity sections
 * (shipping and billing), the one most typed into. `ours`: Deadbolt's own
 * surface, which covers nothing. Read in memory, for the background only.
 */
export async function readSubmitted(fields: FormField[], ours?: Element | null): Promise<Submitted> {
  // Snapshot visibility, values, and parsed drafts synchronously before any await lets the page mutate them.
  const shown = new Set(fields.filter((f) => fillCheck(f.kind, ours)(f.el)).map((f) => f.el))
  const snap = new Map(fields.map((f) => [f.el, f.el.value]))
  const val = (el: FormControl) => snap.get(el) ?? ""
  const cards = fields.filter((f) => f.kind === "card" && f.role !== "cc-csc")
  const cardDraft = cards.length ? snapshotCard(cards, val) : null
  const sections = new Map<string, FormField[]>()
  for (const f of fields) if (f.kind === "identity") sections.set(f.section, [...(sections.get(f.section) ?? []), f])
  const identityDrafts = [...sections.values()].map((list) => ({ list, read: readIdentity(list) }))
  const out: Submitted = {}
  const typed: string[] = []
  const filled: string[] = []
  const keep = async <K extends string>(read: Read<K>) => {
    for (const [key, els] of read.from) {
      if (read.values[key] === undefined) continue
      const wasTyped = await Promise.all(els.map((el) => typedByUser(el, val(el))))
      const wasFilled = await Promise.all(els.map((el) => filledByDeadbolt(el, val(el))))
      if (wasTyped.some(Boolean) && els.every((_, i) => wasTyped[i] || wasFilled[i])) typed.push(key)
      else if (wasFilled.every(Boolean)) filled.push(key)
      else if (!els.every((el) => shown.has(el))) delete read.values[key]
    }
    return Object.keys(read.values).length ? read.values : undefined
  }
  if (cardDraft && (await typedIn(cards, val))) out.card = await keep(await finishCard(cardDraft, val))
  let best: Read<IdentityField> | undefined
  let most = 0
  for (const { list, read } of identityDrafts) {
    const n = await typedIn(list, val)
    if (n > most) [best, most] = [read, n]
  }
  if (best) out.identity = await keep(best)
  if (!out.card) delete out.card
  if (!out.identity) delete out.identity
  if (out.card || out.identity) Object.assign(out, { typed, filled })
  return out
}

type CardDraft = { read: Read<Exclude<CardField, "cvv">>; boxes: FormControl[] }

/** Synchronous snapshot of a card's fields before awaiting provenance checks on its number boxes. */
function snapshotCard(cards: FormField[], val: (el: FormControl) => string): CardDraft {
  const read: Read<Exclude<CardField, "cvv">> = { values: {}, from: new Map() }
  const set = (key: Exclude<CardField, "cvv">, value: string | undefined, from: Array<FormControl | undefined>) => {
    const els = from.filter((el): el is FormControl => !!el)
    if (!value || !els.length) return
    read.values[key] = value
    read.from.set(key, els)
  }
  const numbers = cards.filter((f) => f.role === "cc-number").sort(inOrder)
  const split = numbers.filter((f) => f.split)
  const boxes = (split.length ? split : numbers.filter((f) => val(f.el)).slice(0, 1)).map((f) => f.el)
  const first = (role: FormRole) => cards.find((f) => f.role === role && val(f.el).trim())?.el
  const exp = first("cc-exp")
  const month = first("cc-exp-month")
  const year = first("cc-exp-year")
  if (exp) set("expiry", readExpiry(val(exp)), [exp])
  else if (month && year) set("expiry", readExpiryParts(monthOf(month), year instanceof HTMLSelectElement ? val(year) || shownText(year) : val(year)), [month, year])
  const name = first("cc-name")
  if (name) set("cardholder", val(name).trim(), [name])
  else {
    const parts = [first("cc-given-name"), first("cc-family-name")]
    set("cardholder", parts.map((el) => (el ? val(el).trim() : "")).filter(Boolean).join(" "), parts)
  }
  return { read, boxes }
}

/**
 * A card's number and brand: every box of one split over several, else the
 * first box with one, only as typed or filled by Deadbolt. Its brand only from
 * the number's digits, never from the page's own card type select.
 */
async function finishCard(draft: CardDraft, val: (el: FormControl) => string): Promise<Read<Exclude<CardField, "cvv">>> {
  const own = await Promise.all(draft.boxes.map((b) => ownValue(b, val(b))))
  const number = draft.boxes.length && own.every((v) => v !== undefined) ? readCardNumber(own.join("")) : undefined
  if (!number) return draft.read
  const read: Read<Exclude<CardField, "cvv">> = { values: { number }, from: new Map([["number", draft.boxes]]) }
  const brand = cardBrand(number)
  if (brand) {
    read.values.brand = brand
    read.from.set("brand", draft.boxes)
  }
  for (const [k, els] of draft.read.from) {
    read.values[k] = draft.read.values[k]
    read.from.set(k, els)
  }
  return read
}

function readIdentity(list: FormField[]): Read<IdentityField> {
  const read: Read<IdentityField> = { values: {}, from: new Map() }
  const el = (role: FormRole) => list.find((f) => f.role === role && f.el.value.trim())?.el
  const text = (role: FormRole) => el(role)?.value.trim() || undefined
  const set = (key: IdentityField, value: string | undefined, from: Array<FormControl | undefined>) => {
    const els = from.filter((e): e is FormControl => !!e)
    if (!value || !els.length) return
    read.values[key] = value
    read.from.set(key, els)
  }
  const full = el("name")
  if (full) {
    const [given, family] = splitName(full.value)
    set("given-name", given, [full])
    set("family-name", family, [full])
  }
  for (const [key, role] of [["given-name", "given-name"], ["additional-name", "additional-name"], ["family-name", "family-name"], ["email", "email"], ["organization", "organization"], ["job-title", "organization-title"]] as const) set(key, text(role), [el(role)])
  const honorific = el("honorific-prefix")
  set("honorific", honorific && shownText(honorific), [honorific])
  const street = el("street-address")
  if (street) {
    const lines = street.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
    set("address-line1", lines[0], [street])
    set("address-line2", lines[1], [street])
    set("address-line3", lines.slice(2).join(", "), [street])
  }
  for (const [key, role] of [["address-line1", "address-line1"], ["address-line2", "address-line2"], ["address-line3", "address-line3"], ["city", "address-level2"], ["postal-code", "postal-code"]] as const) set(key, text(role), [el(role)])
  const region = el("address-level1")
  if (region instanceof HTMLSelectElement) set("region", /^[a-z]{2,3}$/i.test(region.value.trim()) ? region.value.trim().toUpperCase() : shownText(region), [region])
  else set("region", region?.value.trim(), [region])
  const country = el("country")
  set("country", country && countryOf(country), [country])
  const phone = el("tel") ?? el("tel-national")
  if (phone) {
    const code = el("tel-country-code")
    const calling = code ? /\+\s?(\d{1,4})/.exec(`${shownText(code)} ${code.value}`)?.[1] : undefined
    set("phone", readPhone(phone.value.trim(), calling), [phone, ...(calling ? [code] : [])])
  }
  const bday = el("bday")
  const day = el("bday-day")
  const month = el("bday-month")
  const year = el("bday-year")
  if (bday) set("birthday", readBirthday(bday), [bday])
  else if (day && month && year) set("birthday", readBirthdayParts(day.value, monthOf(month), year.value), [day, month, year])
  return read
}

export type { FormsAck }
