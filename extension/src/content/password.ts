// The preflight pins actual elements, not selectors. Prepare is a second
// measurement after the person approved, before the daemon commits. Only
// the final, single-use message carries a value, and its answer is boolean.
import type { DiagReason } from "../protocol"
import { IDENTIFIER_ROLES, type ToContent } from "../messages"
import { visibleNow } from "../ui/dom"
import { currentPassword, inPlace, scanPage, type Field, type ScanResult } from "./detect"
import { credentialField, fillFields, fits, valueTag } from "./fill"
import { fieldRules, fitsPattern } from "./generate"
import { holdKeyhole } from "./inline/keyhole"
import { holdSweeps } from "./sweep"
import { destination, inputShape } from "./destination"
import { clearExceptAdornments, untouched } from "./toplayer"
import { learning } from "./learn"

type Step = Extract<ToContent, { type: "db:password" }>
type Form = { fields: Field[]; scanned: Field[]; signup: boolean; action: string; url: string; shape: string }
type Pending = { request: string; form: Form; until: number; account?: { username: string; create: boolean } }

/** Identifiers in page chrome (e.g. a footer newsletter box inside a page-wide ASP.NET <form>). */
const chromeId = (el: HTMLInputElement) =>
  !!el.closest("footer, [role=contentinfo], aside, [role=complementary], header, nav") ||
  /newsletter|subscribe/i.test(`${el.name} ${el.id} ${el.getAttribute("aria-labelledby") ?? ""} ${el.getAttribute("aria-label") ?? ""} ${Array.from(el.labels ?? [], l => l.textContent).join(" ")}`)

const shapeOf = (fields: Field[]) => JSON.stringify(fields.map(({ el, role }) => [role, inputShape(el)]))

export function passwordForm({ kind, fields }: ScanResult): Form | null {
  const boxes = fields.filter(f => f.role === "new-password" || f.role === "password")
  if (!boxes.length || boxes.length > 3 || boxes.some(f => f.el.type !== "password")) return null
  const form = boxes[0].owner.form
  const action = destination(form)
  if (!action || boxes.some(f => f.owner.form !== form)) return null
  if (kind !== "signup" && kind !== "change-password") return null
  const ids = fields.filter(f => IDENTIFIER_ROLES.includes(f.role) && f.owner.form === form && !chromeId(f.el))
  const signup = kind === "signup"
  if (signup && ids.length > 1) return null
  if (!signup && fields.some(f => f.owner.form !== form && !chromeId(f.el))) return null
  const fresh = boxes.filter(b => !currentPassword(b.el) && b.role === "new-password")
  if (!fresh.length || fresh.length > 2 || boxes.length - fresh.length > 1 || fresh.some(b => b.el.value)) return null
  if (boxes.length > fresh.length && fresh.includes(boxes[0])) return null
  const targets: Field[] = [...(signup ? ids : []), ...fresh.map(b => ({ ...b, role: "new-password" as const }))]
  if (!fieldRules(targets)) return null
  return { fields: targets, scanned: fields, signup, action, url: location.href, shape: shapeOf(fields) }
}

const same = (a: Form, b: Form) => a.shape === b.shape && a.url === b.url && a.action === b.action && a.signup === b.signup &&
  a.scanned.length === b.scanned.length && a.scanned.every((f, i) => inPlace(f) && f.el === b.scanned[i].el)

const shown = (el: HTMLInputElement) => untouched(el) && credentialField(el)
const here = () => window === window.top && !document.hidden && location.protocol === "https:" && self.origin === location.origin && !learning()

async function visibleFields(fields: Field[]) {
  const sweeps = holdSweeps()
  const keyhole = holdKeyhole()
  try {
    const seen = await Promise.all(fields.map(({ el }) => visibleNow(1000, el, false, () => clearExceptAdornments(el))))
    return seen.every(Boolean)
  } finally {
    keyhole()
    sweeps()
  }
}

let probeEpoch = 0
let pending: Pending | undefined
let savedTag = ""

export function alreadySaved(password?: string): boolean {
  return !!password && !!savedTag && savedTag === valueTag(password)
}

export async function passwordStep(message: Step, refusal?: (reason: DiagReason) => void) {
  const refuse = (reason: DiagReason) => {
    refusal?.(reason)
    return null
  }
  // Consume on receipt, including a failed or racing delivery. Never
  // resurrect a stale pin after an asynchronous visibility measurement.
  const epoch = message.step === "probe" ? ++probeEpoch : probeEpoch
  const pin = pending
  if (message.step === "probe" || (message.step === "fill" && pin?.request === message.request)) pending = undefined
  if (!here()) return refuse(document.hidden ? "tab_not_visible" : "forbidden")
  const form = passwordForm(scanPage())
  if (!form) return refuse("no_form")
  if (!form.fields.every(f => shown(f.el)) || !await visibleFields(form.fields)) return refuse("obscured")
  const now = passwordForm(scanPage())
  if (epoch !== probeEpoch || !here() || !now || !same(form, now) || !form.fields.every(f => shown(f.el))) return refuse("page_changed")
  if (message.step === "probe") {
    pending = { request: message.request, form, until: performance.now() + 150_000 }
    return true
  }
  if (!pin || (message.step === "prepare" && pin !== pending) || pin.request !== message.request || performance.now() > pin.until || !same(pin.form, form)) return refuse(pin && performance.now() > pin.until ? "expired" : "page_changed")
  const id = form.fields.find(f => IDENTIFIER_ROLES.includes(f.role))
  if (message.step === "prepare") {
    if (pin.account || (id?.el.value && id.el.value !== message.username)) return refuse("page_changed")
    if (id && message.create && form.signup && !fits(id.el, id.role, message.username)) return refuse("pattern_mismatch")
    pin.account = { username: message.username, create: message.create }
    // A paused/suspended worker must not deliver a password minutes later.
    pin.until = performance.now() + 10_000
    return fieldRules(form.fields)
  }
  if (!pin.account) return refuse("expired")
  if (!fitsPattern(form.fields, message.password)) return refuse("pattern_mismatch")
  const { username, create } = pin.account
  if (id?.el.value && id.el.value !== username) return false
  const writeId = !!id && create && form.signup && !id.el.value
  const targets = form.fields.filter(f => f !== id || writeId)
  const unchanged = () => {
    const current = scanPage().fields
    return current.length === form.scanned.length && current.every(({ el, role }, i) =>
      el === form.scanned[i].el && role === form.scanned[i].role && inPlace(form.scanned[i])) &&
      shapeOf(current) === form.shape
  }
  const safe = (el: HTMLInputElement) => epoch === probeEpoch && unchanged() && here() && form.url === location.href && targets.some(f => f.el === el) &&
    destination(form.fields[0].owner.form) === form.action && !el.value && shown(el) &&
    fitsPattern(targets, message.password) &&
    (!id || !id.el.value || id.el.value === username) && (el === id?.el || el.type === "password")
  // Set before input events: even a page that submits synchronously should
  // not offer to save this already committed password.
  savedTag = valueTag(message.password)
  const result = await fillFields(targets, { newPassword: message.password, ...(writeId ? { username } : {}) }, safe)
  return result.filled.includes("new-password") && targets.every(f => inPlace(f) && f.el.value === (f === id ? username : message.password))
}
