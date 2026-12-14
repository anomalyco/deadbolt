// The filled fields' and submitted buttons' visual answer to a sign-in step:
// - `sweep(fields)`: a 1 px green hairline comet glides once across each
//   filled field (or its immediate styled wrapper shell) over a whisper-subtle
//   ground tint that warms and cools. Staggered gently across multi-field fills.
// - `tapEcho(button)`: when Deadbolt clicks Continue / Sign In, a concentric
//   1 px hairline outline grows softly outward from the button's exact box and
//   corner radius (never transform: scale, so stroke width stays razor-crisp).
// - `clearSweeps()`: removes every active overlay immediately before an
//   IntersectionObserver v2 visibility reading so our own visual feedback can
//   never interfere with occlusion checks.
//
// Drawn on ephemeral random-tag custom elements with closed shadow roots,
// `pointer-events: none !important`, and CSS zoom correction (`unzoom`): zero
// page attributes or styles are touched.

import { MENU_MOTION, reducedMotion } from "../ui/motion"
import { colorOf, toneOf, type Tone } from "./inline/ground"
import { hostTag, important, modalAround, unzoom } from "./inline/dom"
import { isOwnHost, markOwnHost } from "./shadow"

/** How long the hairline comet takes across the field (ms). */
export const SWEEP_MS = MENU_MOTION.sweep
/** How long the soft ground tint runs: 160 ms in, 100 ms hold, 500 ms out. */
export const TINT_MS = MENU_MOTION.tint
/** How long a reduced-motion edge glow runs (ms). */
const REDUCED_SWEEP_MS = MENU_MOTION.fadeIn + MENU_MOTION.fadeOut
/** How long a submit-button tap echo runs (ms). */
export const ECHO_MS = MENU_MOTION.echo
const REDUCED_ECHO_MS = MENU_MOTION.fadeOut
/** Maximum number of fields swept (and inspected) in a single fill. */
const MAX_SWEEP_FIELDS = 8
const MAX_SWEEP_SCAN = 24
const MAX_SIBLINGS = 32
const MAX_BUTTONS = 32
const MAX_WALK_NODES = 256
const MAX_LABEL_CHARS = 40
/** Outward spring reach (CSS px) and ω = 2π / 0.42 s for `tapEcho`. */
const ECHO_REACH = 6
const ECHO_OMEGA = (2 * Math.PI) / 0.42

const TEXT_CONTROLS =
  "input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button]):not([type=image]), textarea, select"
const SUBMIT_LIKE = "button, input[type=submit], input[type=button], input[type=image], [role=button]"
const STOP_ANCESTOR = "form, dialog, [role=dialog], body, html"

const easeOut = (t: number) => 1 - Math.pow(1 - t, 3)
const easeInOut = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2)
const rgbOf = (tone: Tone) => (tone === "dark" ? "107, 213, 134" : "22, 122, 59")
const tintPeak = (tone: Tone) => (tone === "dark" ? 0.07 : 0.045)

/** Stagger offset (ms) for field `index` out of `total` swept fields. */
export const sweepStagger = (index: number, total: number): number =>
  total <= 1 ? 0 : index * Math.min(90, Math.round(240 / (total - 1)))

const active = new Set<() => void>()
let holds = 0

/** Cancels and removes every live field sweep and submit tap echo immediately. */
export function clearSweeps() {
  for (const stop of [...active]) stop()
  active.clear()
}

/**
 * Refcounted hold for async IOv2 visibility readings (mirrors `holdKeyhole`):
 * clears active overlays immediately and suppresses new ones until released.
 */
export function holdSweeps(): () => void {
  holds++
  clearSweeps()
  let released = false
  return () => {
    if (released) return
    released = true
    holds = Math.max(0, holds - 1)
  }
}

function borderSides(el: Element): number[] {
  const s = getComputedStyle(el)
  return ["top", "right", "bottom", "left"].map((side) =>
    s.getPropertyValue(`border-${side}-style`) === "none" ? 0 : parseFloat(s.getPropertyValue(`border-${side}-width`)) || 0,
  )
}

/** Whether the field draws a box of its own: a border all round, or a ground that shows. */
export function boxed(el: Element): boolean {
  const s = getComputedStyle(el)
  const sides = borderSides(el)
  if (sides.every((w) => w > 0)) return true
  const alpha = colorOf(s.backgroundColor)?.alpha ?? 0
  return alpha >= 0.1 && sides.filter((w) => w > 0).length !== 1
}

function fitsShell(candidate: Element, er: DOMRect): boolean {
  const cr = candidate.getBoundingClientRect()
  if (cr.width < 2 || cr.height < 2) return false
  if (cr.left > er.left + 1 || cr.top > er.top + 1 || cr.right < er.right - 1 || cr.bottom < er.bottom - 1) return false
  if (cr.height > Math.min(72, er.height + 28)) return false
  if (er.top - cr.top > 14 || cr.bottom - er.bottom > 14) return false
  if (er.left - cr.left > 64 || cr.right - er.right > 96) return false
  const vw = typeof innerWidth === "number" && innerWidth > 0 ? innerWidth : 1280
  return cr.width <= Math.min(640, 0.9 * vw)
}

function controlsIn(root: Element): Element[] {
  const found: Element[] = Array.from(root.querySelectorAll(TEXT_CONTROLS))
  if (root instanceof HTMLElement && root.shadowRoot) {
    found.push(...Array.from(root.shadowRoot.querySelectorAll(TEXT_CONTROLS)))
  }
  return found
}

function hasWideButton(root: Element, self: Element): boolean {
  const lists = [root.querySelectorAll(SUBMIT_LIKE)]
  if (root instanceof HTMLElement && root.shadowRoot) lists.push(root.shadowRoot.querySelectorAll(SUBMIT_LIKE))
  let seen = 0
  for (const list of lists) {
    for (let i = 0; i < list.length; i++) {
      if (++seen > MAX_BUTTONS) return true
      const b = list[i]
      if (b === self) continue
      const r = b.getBoundingClientRect()
      if (r.width > 44 && r.height > 0) return true
    }
  }
  return false
}

/** Iterative, node-budgeted check that non-value visible label text stays within `MAX_LABEL_CHARS`. */
function labelTooLong(root: Element): boolean {
  const stack: Node[] = [root]
  let visited = 0
  let count = 0
  let space = false
  while (stack.length) {
    if (++visited > MAX_WALK_NODES) return true
    const node = stack.pop()!
    if (node.nodeType === 3) {
      const s = node.nodeValue ?? ""
      for (let i = 0; i < s.length; i++) {
        const ch = s.charCodeAt(i)
        const ws = ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12 || ch === 160
        if (ws) {
          if (count > 0) space = true
        } else {
          if (space) { count++; space = false }
          if (++count > MAX_LABEL_CHARS) return true
        }
      }
      continue
    }
    if (node.nodeType !== 1) continue
    const el = node as Element
    const tag = el.tagName
    if (tag === "SCRIPT" || tag === "STYLE" || tag === "OPTION" || tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") continue
    const kids = el.childNodes
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i])
  }
  return false
}

function parentAcrossShadow(el: Element): Element | null {
  if (el.parentElement) return el.parentElement
  const root = el.getRootNode()
  return root instanceof ShadowRoot ? root.host : null
}

/**
 * Finds the tight styled wrapper box around a borderless `<input>` (Apple,
 * Linear, Chase, Material outlined inputs) without ever boxing an underline
 * field, a multi-input card, a `<form>`, or a wrapper carrying a wide button.
 */
export function shellOf(el: Element): Element | null {
  if (!el.isConnected) return null
  // Underline input: intentionally drawn as a single line, never box it.
  if (borderSides(el).filter((w) => w > 0).length === 1) return null
  const er = el.getBoundingClientRect()
  if (er.width < 2 || er.height < 2) return null

  // Material-style absolutely positioned sibling outline (<fieldset> or [aria-hidden="true"]).
  const parent = el.parentElement
  if (parent) {
    const kids = parent.children
    const limit = Math.min(kids.length, MAX_SIBLINGS)
    for (let i = 0; i < limit; i++) {
      const sib = kids[i]
      if (sib === el || isOwnHost(sib)) continue
      if (sib.tagName !== "FIELDSET" && sib.getAttribute("aria-hidden") !== "true") continue
      if (!fitsShell(sib, er)) continue
      const s = getComputedStyle(sib)
      if (s.position !== "absolute" || s.display === "contents") continue
      if (boxed(sib)) return sib
    }
  }

  // A fieldset can outline one field. Stop the search there either way.
  let cur = parentAcrossShadow(el)
  for (let depth = 0; cur && depth < 3; depth++, cur = cur.tagName === "FIELDSET" ? null : parentAcrossShadow(cur)) {
    if (cur.matches(STOP_ANCESTOR)) return null
    if (isOwnHost(cur) || !fitsShell(cur, er)) continue
    if (getComputedStyle(cur).display === "contents" || !boxed(cur)) continue
    const controls = controlsIn(cur)
    if (controls.length !== 1 || controls[0] !== el) continue
    if (hasWideButton(cur, el) || labelTooLong(cur)) continue
    return cur
  }
  return null
}

/** The visible outline, shared by the sweep and the controls inset from its right end. */
function outlineOf(el: Element): Element | null {
  return boxed(el) ? el : shellOf(el)
}

type Size = Pick<DOMRect, "width" | "height">

/**
 * Computed radii are still percentages or unbounded lengths (often 9999px).
 * Resolve both axes against the border box and shrink *all* corners by CSS's
 * overlap factor before taking their circular radii, clockwise from top left.
 */
function corners(el: Element, { width, height }: Size): number[] {
  const s = getComputedStyle(el)
  const zoom = el.currentCSSZoom || 1
  const px = (v: string, side: number) => (parseFloat(v) || 0) * (v.endsWith("%") ? side / 100 : zoom)
  const radii = [s.borderTopLeftRadius, s.borderTopRightRadius, s.borderBottomRightRadius, s.borderBottomLeftRadius].map((pair) => {
    const [x, y = x] = pair.split(" ")
    return { x: px(x, width), y: px(y, height) }
  })
  const [tl, tr, br, bl] = radii
  const k = Math.min(
    1,
    width / Math.max(tl.x + tr.x, bl.x + br.x),
    height / Math.max(tl.y + bl.y, tr.y + br.y),
  )
  const cap = Math.min(width, height) / 2
  return radii.map(({ x, y }) => Math.min(cap, Math.min(x, y) * k))
}

/** A chip or keyhole has to fit both corners at the end of the field. */
export function fieldRadius(el: Element, r: Size): number {
  const box = outlineOf(el) ?? el
  const [, top, bottom] = corners(box, box === el ? r : box.getBoundingClientRect())
  return Math.min(top, bottom, r.height / 2)
}

/** Inset the tint or expand the echo without rounding a square seam. */
function cornerCSS(radii: number[], offset = 0): string {
  return radii.map((r) => `${r > 0 ? Math.max(0, r + offset) : 0}px`).join(" ")
}

function mountOverlayHost(anchor: Element): { host: HTMLElement; root: ShadowRoot } {
  const host = document.createElement(hostTag())
  markOwnHost(host)
  const root = host.attachShadow({ mode: "closed" })
  ;(modalAround(anchor) ?? document.documentElement).append(host)
  // Undo page CSS zoom so viewport-pixel coordinates match `getBoundingClientRect()`.
  host.style.cssText = important({
    all: "initial",
    position: "fixed",
    left: "0",
    top: "0",
    width: "0",
    height: "0",
    display: "block",
    background: "transparent",
    "pointer-events": "none",
    "z-index": "2147483647",
    zoom: String(unzoom(host)),
  })
  return { host, root }
}

const RING_MASK =
  "-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);"

function tintAlpha(elapsed: number, peak: number): number {
  if (elapsed <= 0 || elapsed >= TINT_MS) return 0
  if (elapsed < 160) return peak * easeOut(elapsed / 160)
  if (elapsed < 260) return peak
  return peak * (1 - easeInOut((elapsed - 260) / (TINT_MS - 260)))
}

/** A hairline sweep along each of `fields` that shows and has a box or tight wrapper shell. */
export function sweep(fields: Element[]) {
  if (document.hidden || holds > 0) return
  try {
    const targets: Element[] = []
    const seen = new Set<Element>()
    const scanLimit = Math.min(fields.length, MAX_SWEEP_SCAN)
    for (let i = 0; i < scanLimit; i++) {
      const el = fields[i]
      if (!el.isConnected) continue
      const target = outlineOf(el)
      if (!target || seen.has(target)) continue
      seen.add(target)
      targets.push(target)
      if (targets.length >= MAX_SWEEP_FIELDS) break
    }
    const reduced = reducedMotion()
    const total = targets.length
    targets.forEach((target, i) => {
      const delay = reduced ? 0 : sweepStagger(i, total)
      if (delay <= 0) return startSweep(target, reduced)
      let cancelRun: (() => void) | null = null
      const stop = () => {
        clearTimeout(timer)
        cancelRun?.()
        active.delete(stop)
      }
      const timer = setTimeout(() => {
        active.delete(stop)
        if (!document.hidden && holds === 0 && target.isConnected) cancelRun = startSweep(target, reduced)
      }, delay)
      active.add(stop)
    })
  } catch {
    // Visual feedback must never abort post-fill acknowledgement.
  }
}

/** A finite overlay owns one clock, from first paint until removal. */
function feedback(el: Element, host: HTMLElement, duration: number, paint: (r: DOMRect, elapsed: number) => boolean) {
  const start = performance.now()
  let raf = 0
  let done = false
  const stop = () => {
    if (done) return
    done = true
    cancelAnimationFrame(raf)
    host.remove()
    active.delete(stop)
  }
  active.add(stop)

  const step = (now: number) => {
    const elapsed = Math.max(0, now - start)
    if (done || document.hidden || !host.isConnected || !el.isConnected || elapsed >= duration) return stop()
    if (!paint(el.getBoundingClientRect(), elapsed)) return stop()
    raf = requestAnimationFrame(step)
  }
  step(start)
  return stop
}

function startSweep(el: Element, reduced: boolean): () => void {
  const first = el.getBoundingClientRect()
  const vh = typeof innerHeight === "number" && innerHeight > 0 ? innerHeight : 900
  if (first.width < 2 || first.height < 2 || first.bottom < 0 || first.top > vh) return () => {}
  const tone = toneOf(el)
  const rgb = rgbOf(tone)
  const radii = corners(el, first)
  const { host, root } = mountOverlayHost(el)
  const tint = reduced ? null : document.createElement("div")
  if (tint) {
    tint.style.cssText = `position:fixed;box-sizing:border-box;border-radius:${cornerCSS(radii, -1)};background:rgb(${rgb});opacity:0;pointer-events:none;`
    root.append(tint)
  }
  const line = document.createElement("div")
  line.style.cssText = `position:fixed;box-sizing:border-box;padding:1px;border-radius:${cornerCSS(radii)};pointer-events:none;${RING_MASK}`
  root.append(line)

  const duration = reduced ? REDUCED_SWEEP_MS : Math.max(SWEEP_MS, TINT_MS)
  const peak = tintPeak(tone)
  return feedback(el, host, duration, (r, elapsed) => {
    if (r.width < 2 || r.height < 2) return false
    Object.assign(line.style, { left: `${r.left}px`, top: `${r.top}px`, width: `${r.width}px`, height: `${r.height}px` })
    if (reduced) {
      const t = Math.min(elapsed / MENU_MOTION.fadeIn, (duration - elapsed) / MENU_MOTION.fadeOut)
      line.style.background = `rgba(${rgb}, 0.9)`
      line.style.opacity = String(0.6 * easeOut(t))
    } else {
      if (tint) {
        Object.assign(tint.style, {
          left: `${r.left + 1}px`,
          top: `${r.top + 1}px`,
          width: `${Math.max(0, r.width - 2)}px`,
          height: `${Math.max(0, r.height - 2)}px`,
          opacity: tintAlpha(elapsed, peak).toFixed(4),
        })
      }
      if (elapsed < SWEEP_MS) {
        const lt = elapsed / SWEEP_MS
        const tail = Math.min(160, Math.max(56, 0.38 * r.width))
        const lead = 10
        const head = -lead + (r.width + tail + lead) * easeOut(lt)
        line.style.background = `linear-gradient(90deg, transparent ${(head - tail).toFixed(1)}px, rgba(${rgb}, 0.315) ${(head - 0.45 * tail).toFixed(1)}px, rgba(${rgb}, 0.9) ${head.toFixed(1)}px, transparent ${(head + lead).toFixed(1)}px)`
        line.style.opacity = (lt < 0.85 ? 1 : (1 - lt) / 0.15).toFixed(4)
      } else {
        line.style.opacity = "0"
      }
    }
    return true
  })
}

/**
 * A concentric 1 px hairline echo growing softly outward from a submit control
 * right after Deadbolt clicks it. Uses explicit box expansion (never
 * `transform: scale`) so stroke thickness and corner radii stay crisp.
 */
export function tapEcho(button: Element) {
  if (document.hidden || holds > 0 || !button.isConnected) return
  try {
    startTapEcho(button)
  } catch {
    // Visual feedback must never disrupt form submission.
  }
}

function startTapEcho(button: Element) {
  const first = button.getBoundingClientRect()
  const vh = typeof innerHeight === "number" && innerHeight > 0 ? innerHeight : 900
  if (first.width < 12 || first.height < 12 || first.width > 480 || first.height > 120) return
  if (first.bottom < 0 || first.top > vh) return
  const tone = toneOf(button.parentElement ?? button)
  const rgb = rgbOf(tone)
  const peak = tone === "dark" ? 0.75 : 0.7
  const radii = corners(button, first)
  const reduced = reducedMotion()
  const duration = reduced ? REDUCED_ECHO_MS : ECHO_MS
  const { host, root } = mountOverlayHost(button)
  const ring = document.createElement("div")
  ring.style.cssText = `position:fixed;box-sizing:border-box;padding:1px;background:rgb(${rgb});pointer-events:none;${RING_MASK}`
  root.append(ring)

  feedback(button, host, duration, (r, elapsed) => {
    if (r.width < 12 || r.height < 12) return false
    const u = elapsed / duration
    const s = elapsed / 1000
    const d = reduced ? 2 : ECHO_REACH * (1 - (1 + ECHO_OMEGA * s) * Math.exp(-ECHO_OMEGA * s))
    const alpha = reduced ? 0.6 * (1 - u) : peak * (1 - u) * (1 - u)
    Object.assign(ring.style, {
      left: `${(r.left - d).toFixed(2)}px`,
      top: `${(r.top - d).toFixed(2)}px`,
      width: `${(r.width + 2 * d).toFixed(2)}px`,
      height: `${(r.height + 2 * d).toFixed(2)}px`,
      borderRadius: cornerCSS(radii, d),
      opacity: alpha.toFixed(4),
    })
    return true
  })
}