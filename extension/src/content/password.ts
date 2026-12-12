// The preflight pins actual elements, not selectors. Prepare is a second
// measurement after the person approved, before the daemon commits. Only
// the final, single-use message carries a value, and its answer is boolean.
import { IDENTIFIER_ROLES, type ToContent } from "../messages"
import { visibleNow } from "../ui/dom"
import { currentPassword, inPlace, scanPage, type Field, type ScanResult } from "./detect"
import { fillable, fillFields, fits, pseudoDraws, transformed, valueTag } from "./fill"
import { fieldRules, fitsPattern } from "./generate"
import { holdKeyhole } from "./inline/keyhole"
import { holdSweeps } from "./sweep"
import { shadowRootOf } from "./shadow"
import { reachOf, untouched } from "./toplayer"
import { learning } from "./learn"

type Step = Extract<ToContent, { type: "db:password" }>
type Form = { fields: Field[]; signup: boolean; action: string; url: string }
type Pending = { request: string; form: Form; until: number; account?: { username: string; create: boolean } }

/** Identifiers in page chrome (e.g. a footer newsletter box inside a page-wide ASP.NET <form>). */
const chromeId = (el: HTMLInputElement) =>
  !!el.closest("footer, [role=contentinfo], aside, [role=complementary], header, nav") ||
  /newsletter|subscribe/i.test(`${el.name} ${el.id} ${el.getAttribute("aria-labelledby") ?? ""} ${el.getAttribute("aria-label") ?? ""} ${Array.from(el.labels ?? [], l => l.textContent).join(" ")}`)

function destination(form: HTMLFormElement | null): string | null {
  if (!form) return location.origin
  const action = new URL(form.getAttribute("action") ?? location.href, document.baseURI)
  if (action.origin !== location.origin || action.protocol !== "https:") return null
  for (const button of form.querySelectorAll("[formaction]")) {
    if (new URL(button.getAttribute("formaction")!, document.baseURI).origin !== location.origin) return null
  }
  return action.href
}

export function passwordForm({ kind, fields }: ScanResult): Form | null {
  const boxes = fields.filter(f => f.role === "new-password" || f.role === "password")
  if (!boxes.length || boxes.length > 3 || boxes.some(f => f.el.type !== "password")) return null
  const form = boxes[0].owner.form
  const action = destination(form)
  if (!action || boxes.some(f => f.owner.form !== form)) return null
  // On a change/reset form the detector may treat the first box as current, or
  // return kind=null when page chrome inside a page-wide <form> dilutes scores.
  // A reset pair with no old-password cue is instead new + confirmation.
  const pair = boxes.length === 2 && !boxes.some(b => currentPassword(b.el)) &&
    (kind === "reset" || /reset|recover/i.test(location.pathname) ||
      /new.?password/i.test(`${boxes[0].el.name} ${boxes[0].el.id}`) ||
      /confirm|repeat|retype/i.test(`${boxes[1].el.name} ${boxes[1].el.id}`))
  if (kind !== "signup" && kind !== "change-password" && kind !== "reset" && !(kind === null && pair)) return null
  const ids = fields.filter(f => IDENTIFIER_ROLES.includes(f.role) && f.owner.form === form && !chromeId(f.el))
  const signup = kind === "signup" && !(pair && /reset|recover/i.test(location.pathname) && ids.length === 0)
  if (signup && ids.length > 1) return null
  if (!signup && fields.some(f => f.owner.form !== form && !chromeId(f.el))) return null
  const fresh = boxes.filter(b => !currentPassword(b.el) && (pair || b.role === "new-password"))
  if (!fresh.length || fresh.length > 2 || boxes.length - fresh.length > 1 || fresh.some(b => b.el.value)) return null
  if (boxes.length > fresh.length && fresh.includes(boxes[0])) return null
  const targets: Field[] = [...(signup ? ids : []), ...fresh.map(b => ({ ...b, role: "new-password" as const }))]
  if (!fieldRules(targets)) return null
  return { fields: targets, signup, action, url: location.href }
}

const same = (a: Form, b: Form) => a.url === b.url && a.action === b.action && a.signup === b.signup &&
  a.fields.length === b.fields.length && a.fields.every((f, i) => inPlace(f) && f.el === b.fields[i].el && f.role === b.fields[i].role)

const shown = (el: HTMLInputElement) => fillable(el, null, true, false, false)
const here = () => window === window.top && !document.hidden && location.protocol === "https:" && self.origin === location.origin && !learning()

/**
 * Chromium counts even a visibility toggle in the padding as occluding
 * the input. Measure the compound control only when it is exactly the same
 * rectangle, with no other content except one small trailing icon. IOv2
 * still has to clear that entire rectangle. The input itself still passes
 * fillable (including the paint walk) and cannot be faded or transformed.
 */
function visibilityTarget(el: HTMLInputElement): Element {
  const box = el.parentElement
  const icon = el.nextElementSibling
  if (el.type !== "password" || !box || !icon || !icon.matches("i, span") ||
      box.childElementCount !== 2 || icon.childNodes.length || box.textContent?.trim() ||
      shadowRootOf(box) || shadowRootOf(icon) || !untouched(el) || !untouched(icon)) return el
  const r = el.getBoundingClientRect()
  const p = box.getBoundingClientRect()
  const i = icon.getBoundingClientRect()
  const pad = parseFloat(getComputedStyle(el).paddingRight)
  if (p.x !== r.x || p.y !== r.y || p.width !== r.width || p.height !== r.height ||
      r.width < 220 || !(pad > 0 && pad <= r.width / 5) ||
      i.width <= 0 || i.height <= 0 || i.width > 32 || i.height > 32 ||
      i.left < r.right - pad || i.right > r.right || i.top < r.top || i.bottom > r.bottom) return el
  const style = getComputedStyle(icon)
  if (style.position !== "absolute" || style.textIndent !== "0px" || style.writingMode !== "horizontal-tb" || reachOf(style) !== 0) return el
  for (const pseudo of ["::before", "::after"]) {
    if (pseudoDraws(getComputedStyle(box, pseudo))) return el
    const glyph = getComputedStyle(icon, pseudo)
    if (pseudoDraws(glyph) && (!/^"."$/u.test(glyph.content) || glyph.position !== "static" ||
        glyph.display !== "inline" || transformed(glyph) || reachOf(glyph) !== 0 ||
        glyph.margin !== "0px" || glyph.padding !== "0px" || glyph.borderWidth !== "0px" ||
        glyph.zoom !== "1" || parseFloat(glyph.fontSize) > Math.min(i.width, i.height))) return el
  }
  return box
}

async function visibleFields(fields: Field[]) {
  const sweeps = holdSweeps()
  const keyhole = holdKeyhole()
  try {
    const targets = fields.map(f => visibilityTarget(f.el))
    const seen = await Promise.all(targets.map(t => visibleNow(1000, t)))
    return seen.every(Boolean) && fields.every((f, i) => visibilityTarget(f.el) === targets[i])
  } finally {
    keyhole()
    sweeps()
  }
}

let pending: Pending | undefined
let savedTag = ""

export function alreadySaved(password?: string): boolean {
  return !!password && !!savedTag && savedTag === valueTag(password)
}

export async function passwordStep(message: Step) {
  if (!here()) return null
  const form = passwordForm(scanPage())
  if (!form || !form.fields.every(f => shown(f.el))) return null
  if (!await visibleFields(form.fields)) return null
  const now = passwordForm(scanPage())
  if (!here() || !now || !same(form, now) || !form.fields.every(f => shown(f.el))) return null
  if (message.step === "probe") {
    pending = { request: message.request, form, until: performance.now() + 150_000 }
    return true
  }
  const pin = pending
  if (!pin || pin.request !== message.request || performance.now() > pin.until || !same(pin.form, form)) return null
  const id = form.fields.find(f => IDENTIFIER_ROLES.includes(f.role))
  if (message.step === "prepare") {
    if (pin.account || (id?.el.value && id.el.value !== message.username)) return null
    if (id && message.create && form.signup && !fits(id.el, id.role, message.username)) return null
    pin.account = { username: message.username, create: message.create }
    // A paused/suspended worker must not deliver a password minutes later.
    pin.until = performance.now() + 10_000
    return fieldRules(form.fields)
  }
  pending = undefined
  if (!pin.account || !fitsPattern(form.fields, message.password)) return false
  const { username, create } = pin.account
  if (id?.el.value && id.el.value !== username) return false
  const writeId = !!id && create && form.signup && !id.el.value
  const targets = form.fields.filter(f => f !== id || writeId)
  const safe = (el: HTMLInputElement) => here() && form.url === location.href && targets.some(f => f.el === el) &&
    destination(form.fields[0].owner.form) === form.action && !el.value && shown(el) &&
    (!id || !id.el.value || id.el.value === username) && (el === id?.el || el.type === "password")
  // Set before input events: even a page that submits synchronously should
  // not offer to save this already committed password.
  savedTag = valueTag(message.password)
  const result = await fillFields(targets, { newPassword: message.password, ...(writeId ? { username } : {}) }, safe)
  return result.filled.includes("new-password") && targets.every(f => inPlace(f) && f.el.value === (f === id ? username : message.password))
}