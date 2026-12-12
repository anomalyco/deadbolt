// Applying approved login, identity, and card fills and tracking step progression.

import { signInEnabled } from "../../auth-state"
import type { FieldRole, FillAck, FormsAck, SurfaceMode, ToContent } from "../../messages"
import { approvals } from "../approvals"
import { deliveredCode } from "../chooser"
import type { Field, FormControl } from "../detect"
import { accountChip, formNotSignIn } from "../signin-submit"
import { adoptValueTag, fillable, fillFields, valueTag, visibleBox } from "../fill"
import { fillCheck, fillForm, offScreen, takeApproved, type FormsState } from "../formfill"
import { fitsPattern, rememberGenerated } from "../generate"
import { learning } from "../learn"
import type { PageState } from "../inline"
import { GONE_COUNTS_MS } from "./dom"
import { framedGone } from "./framed"
import { sweep } from "../sweep"

export interface FillHost {
  state(): PageState
  mode(): SurfaceMode
  isTop: boolean
  host(): HTMLElement | null
  closeMenu(): void
  clearGesture(): void
  pillSettled(ms: number): Promise<void>
  /** A pick's values are here (Touch ID and the host are done): its chip has nothing more to wait for. */
  filling(): void
  ownPill(): Element | null
  openPill(el: FormControl, token: string): void
}

interface FilledSlot {
  el: HTMLInputElement
  role: FieldRole
  id: string
  name: string
  type: string
  parent: Node | null
  valueTag: string
  rect: DOMRect
  written: boolean
}

interface LastFill {
  requestedForm: number
  origin: string
  pathname: string
  form: HTMLFormElement | null
  region: Element | null
  slots: FilledSlot[]
}

/** The fields the last fill in this document wrote, and whether the user submitted since. */
let lastFilled: HTMLInputElement[] = []
let lastFill: LastFill | null = null
let submittedSinceFill = false
let chooserSubmitted = false
/** When the user last clicked a submit control or pressed Enter in a field themselves (content.ts). */
let submitGestureAt = -Infinity

export function resetFillState() {
  lastFilled = []
  lastFill = null
  submittedSinceFill = false
  chooserSubmitted = false
}

function overlapsHalf(was: DOMRect, now: DOMRect): boolean {
  const area = was.width * was.height
  if (area <= 0) return true
  const w = Math.max(0, Math.min(now.right, was.right) - Math.max(now.left, was.left))
  const h = Math.max(0, Math.min(now.bottom, was.bottom) - Math.max(now.top, was.top))
  return w * h >= 0.5 * area
}

/**
 * Whether `current` is an in-place framework re-render of the form Deadbolt just
 * filled as `requestedForm` (same route, same `<form>` element or form-less
 * region, same field count and roles, and every input holding the exact keyed
 * value Deadbolt left at the same position). Never matches a swapped form.
 */
export function matchesFilledForm(requestedForm: number, current: Field[], resolvedForm?: HTMLFormElement | null): boolean {
  const f = lastFill
  if (!f || f.requestedForm !== requestedForm || f.origin !== location.origin || f.pathname !== location.pathname) return false
  if (!current.length || current.length !== f.slots.length) return false
  if (f.form) {
    if (!f.form.isConnected || (resolvedForm !== undefined && resolvedForm !== f.form)) return false
    if (!current.every((c) => (c.el.form ?? c.el.closest("form")) === f.form && f.form!.contains(c.el))) return false
  } else {
    if ((resolvedForm !== undefined && resolvedForm !== null) || !f.region?.isConnected) return false
    if (!current.every((c) => !(c.el.form ?? c.el.closest("form")) && f.region!.contains(c.el))) return false
  }
  const used = new Set<number>()
  const remounted: Array<[HTMLInputElement, string]> = []
  for (const s of f.slots) {
    const idx = current.findIndex((c, i) => {
      if (used.has(i) || c.role !== s.role || !c.el.value || valueTag(c.el.value) !== s.valueTag) return false
      if (c.el === s.el) return c.el.isConnected
      if (s.el.isConnected || c.el.type !== s.type || (s.id && c.el.id !== s.id) || (s.name && c.el.name !== s.name)) return false
      if (!s.id && !s.name && !f.form && !(s.parent?.isConnected && s.parent.contains(c.el))) return false
      return overlapsHalf(s.rect, c.el.getBoundingClientRect())
    })
    if (idx < 0) return false
    used.add(idx)
    if (s.written && current[idx].el !== s.el) remounted.push([current[idx].el, s.valueTag])
  }
  for (const [el, expected] of remounted) adoptValueTag(el, expected)
  return true
}

export function formsStateOf(state: PageState): FormsState {
  return { fields: () => state.formFields(), form: () => state.formsForm(), rescan: () => state.rescan() }
}

/**
 * Fills only the form the login was chosen for (if the fields were replaced,
 * added or removed since, nothing is written), and in it only the fields the
 * background's db:approve fixed for this fill. Answers with what was written.
 */
export async function applyFill(h: FillHost, message: Extract<ToContent, { type: "db:fill" }>): Promise<FillAck> {
  if (message.automatic && (document.hidden || !(await signInEnabled()))) return { filled: [] }
  // A sign-in session's step (no pick) fills nothing while the tab learns: the user signs in by hand.
  if (message.notice && learning()) return { filled: [] }
  // A pick from the menu folded it into a pill on the field, which stays to
  // say how the fill went and goes by itself. Any other fill (the popup's,
  // an email-first step) closes what's open.
  if (h.mode() !== "pill") h.closeMenu()
  else if (!message.automatic && typeof message.notice !== "string") h.filling()
  // Filling focuses each field. Without this, the keypress that chose the
  // login would reopen the menu on the first field, covering the next one.
  h.clearGesture()
  // In a frame, the menu this fill was picked from is a pill now: Esc or a click here is about nothing of it.
  framedGone(false)
  const state = h.state()
  state.rescan()
  if (state.form() !== message.form) return { filled: [] }
  // A generated password the boxes' pattern won't take (the page changed it since the menu opened).
  const genRole = message.intoPassword === true ? "password" : "new-password"
  const approved = approvals.get(String(message.approval), message.form)
  if (message.values.newPassword && approved && !fitsPattern(approved, message.values.newPassword, genRole)) return { filled: [], rejected: true }
  // Only the fields approved for this fill, never one that became fillable since.
  const targets = approvals.take(String(message.approval), message.form, state.targets())
  if (!targets?.length) return { filled: [] }
  if (message.automatic && message.agent) {
    if (formNotSignIn(targets)) return { filled: [] }
    const scope = targets[0].el.form ?? targets[0].el.closest("dialog, [role=dialog], main, [role=main]") ?? document.body
    if (targets.some((t) => t.role === "otp") && deliveredCode(targets, scope, accountChip(message.account ?? message.values.username))) {
      const safe = targets.filter((t) => t.role !== "otp")
      if (!safe.length) return { filled: [] }
      targets.splice(0, targets.length, ...safe)
    }
  }
  // Nothing is written while the surface is still folding over the form:
  // only the settled pill, where this script put it, isn't taken for a cover
  // (see ownPill). Each write checks again.
  if (h.mode() === "pill") await h.pillSettled(700)
  if (state.form() !== message.form) return { filled: [] }
  lastFill = null
  const allFields = state.targets()
  // An approval for just one half of a pair can't complete a generation.
  if (message.values.newPassword && allFields.some(f => f.role === genRole &&
      !targets.some(t => t.role === genRole && t.el === f.el))) return { filled: [] }
  const initialRects = new Map(allFields.map((f) => [f, f.el.getBoundingClientRect()]))
  const { filled, last, written, byField, tooLong } = await fillFields(targets, message.values, (el) =>
    (!message.values.newPassword || !el.value) && (!message.automatic || !document.hidden) && fillable(el, h.ownPill()), message.intoPassword === true)
  if (filled.includes(genRole) && message.values.newPassword && typeof message.generated === "string")
    rememberGenerated(message.generated, message.values.newPassword, written)
  if (filled.length) {
    chooserSubmitted = false
    lastFilled = written
    submittedSinceFill = false
    if (!tooLong && allFields.length) {
      const liveEls = allFields.map((t) => byField.get(t) ?? t.el)
      const forms = new Set(liveEls.map((el) => el.form ?? el.closest("form")))
      if (forms.size === 1 && liveEls.every((el) => el.isConnected && !!el.value)) {
        const form = [...forms][0] ?? null
        const fallbackParent = allFields[0].owner.parent instanceof Element ? allFields[0].owner.parent : document.body
        const region = form ? null : (liveEls[0].closest("dialog, [role=dialog], main, [role=main]") ?? fallbackParent)
        const slots = allFields.map((t, i) => {
          const el = liveEls[i]
          const nowRect = el.getBoundingClientRect()
          return {
            el,
            role: t.role,
            id: el.id,
            name: el.name,
            type: el.type,
            parent: el.parentNode ?? t.owner.parent,
            valueTag: valueTag(el.value),
            rect: nowRect.width > 0 ? nowRect : (initialRects.get(t) ?? nowRect),
            written: byField.has(t),
          }
        })
        if (slots.some((s) => s.written) && slots.every((s) => !!s.valueTag) && (form || (!!region && liveEls.every((el) => region.contains(el)))))
          lastFill = { requestedForm: message.form, origin: location.origin, pathname: location.pathname, form, region, slots }
      }
    }
    // Every login fill lights the fields it wrote, once (staggered on multi-field steps).
    sweep(written)
  }
  last?.focus({ preventScroll: true })
  // A sign-in session's step, filled without a pick: a pill on the field
  // says so ("Password filled"), then goes (see menu.ts showNotice).
  // On the last field written: for a code in one box per digit, beside the last box.
  // In a frame, the background opens it in the top page, where the field shows (see Autofill.fill).
  const on = [...lastFilled].reverse().find((el) => el.isConnected)
  if (filled.length && !tooLong && typeof message.notice === "string" && on) {
    if (h.isTop && !h.host()) h.openPill(on, message.notice)
    const box = h.isTop ? null : visibleBox(on)
    if (box) return { filled, box }
  }
  return { filled, ...(tooLong ? { tooLong } : {}) }
}

/**
 * Writes an identity or card into the fields db:forms-approve fixed for
 * this fill, in the snapshot it was chosen for, as applyFill does for a login.
 */
export async function applyFormsFill(h: FillHost, message: Extract<ToContent, { type: "db:forms-fill" }>): Promise<FormsAck> {
  if (h.mode() !== "pill") h.closeMenu()
  else h.filling()
  h.clearGesture()
  // In a frame, the menu this fill was picked from is a pill now: Esc or a click here is about nothing of it.
  framedGone(false)
  const values = message.values && typeof message.values === "object" ? message.values : {}
  const state = h.state()
  const targets = takeApproved(formsStateOf(state), String(message.approval), message.form)
  if (!targets?.length) return { filled: [] }
  if (h.mode() === "pill") await h.pillSettled(700)
  if (state.formsForm() !== message.form) return { filled: [] }
  // An identity's fields below the fold were approved for this pick: each is scrolled to as it's written (see offScreen).
  const reach = targets[0].kind === "identity" && h.isTop ? (el: FormControl) => offScreen(el) : undefined
  const { filled } = await fillForm(targets, values, (el) => fillCheck(targets[0].kind, h.ownPill())(el), reach)
  sweep(targets.filter((t) => filled.includes(t.role)).map((t) => t.el))
  return { filled }
}

export function markSubmitted(chooser = false) {
  lastFill = null
  if (chooser) chooserSubmitted = true
  if (lastFilled.length) submittedSinceFill = true
}

export function noteSubmitGesture() {
  submitGestureAt = performance.now()
}

/**
 * Whether the page has moved on since the last fill here: the user submitted
 * (content.ts counts only their own click or Enter), or, right after their
 * own click or Enter, none of the filled fields is still in the login form.
 * Only then does the background fill a sign-in session's next step into this
 * document.
 */
export function stepped(state: PageState): boolean {
  if (chooserSubmitted) return true
  if (!lastFilled.length) return false
  if (submittedSinceFill) return true
  // The filled fields going away counts only right after the user's own
  // click or Enter: a page's script can take them away itself.
  if (performance.now() - submitGestureAt > GONE_COUNTS_MS) return false
  const now = state.targets()
  return lastFilled.every((el) => !el.isConnected || !now.some((t) => t.el === el))
}
