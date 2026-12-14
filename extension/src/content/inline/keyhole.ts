// Deadbolt's keyhole at the right end of the focused login field: a quiet
// button that opens the account list (or puts it away) without a trip to the
// toolbar, and stays reachable when something of the browser's own (its
// passkey dropdown) sits over the list below the field.
//
// Its host is an element of Deadbolt's own with a closed shadow root, like
// the menu's, so the page can neither read nor restyle what's in it. It is
// NOT in the top layer: anything there makes every visibility reading in
// the page say "not visible" (see content/toplayer.ts), so a keyhole up
// there would stop Deadbolt's own menu from ever taking a pick. It sits
// over the field instead, so a visibility reading of the field itself would
// count it as a cover: every such reading runs with it put away
// (holdKeyhole, see embed.ts ownBoxes), and the fill's own checks skip
// Deadbolt's hosts as they skip the menu.

import { MENU_MOTION } from "../../ui/motion.generated"
import { keyhole } from "../../ui/keyhole"
import { pageColors, geometry } from "../../ui/geometry.generated"
import { clippedBox } from "../fill"
import { markOwnHost } from "../shadow"
import { fieldRadius } from "../sweep"
import { endButton } from "./chip"
import { toneOf } from "./ground"
import { hostTag, important, modalAround, unzoom } from "./dom"

/** The button's side, in CSS pixels, on a field tall enough for it. */
export const KEYHOLE_SIZE = geometry.badge
/** The smallest field it shows on. */
const MIN_FIELD = { width: 120, height: 24 }
/** The most it sits in on a normal field. A capsule centres it in the end cap. */
const MAX_INSET = 10
/** How often the field's own end button is read again while moving. */
const REREAD_MS = 250
/** Unchanged frames before pausing the rAF loop until an event wakes it. */
const SETTLE_FRAMES = 8

const CSS = `
button {
  all: unset;
  box-sizing: border-box;
  display: grid;
  place-items: center;
  width: 100%;
  height: 100%;
  border-radius: ${geometry.badgeRadius}px;
  cursor: pointer;
  color: var(--ink);
  background: var(--rest);
  box-shadow: inset 0 0 0 var(--rim-width, 1px) var(--rim), 0 1px 3px var(--shadow);
  -webkit-tap-highlight-color: transparent;
  transition: opacity 140ms ease-in-out, background-color 140ms ease-out, scale 140ms ease-out;
}
button[data-pill] { border-radius: 50%; }
@starting-style { button { opacity: 0; } }
button:hover { background: var(--hover); scale: 1.035; }
button:active { background: var(--press); scale: .94; }
button[data-resting] {
  pointer-events: none;
  opacity: 0;
  scale: .82;
  transition: opacity ${MENU_MOTION.keyhole}ms ease-in-out, scale ${MENU_MOTION.keyhole}ms ease-out;
}
${pageColors.map((c, i) => `button[data-tone="${i ? "dark" : "light"}"] { --ink: ${c.keyhole}; --rest: ${c.raised}; --hover: ${c.hover}; --press: ${c.pressed}; --rim: ${c.rim}; --shadow: ${c.shadow}; }`).join("\n")}
@media (min-resolution: 2dppx) { button { --rim-width: 0.5px; } }
@media (prefers-contrast: more) { button[data-tone] { --rim: currentColor; } }
svg { display: block; width: min(100%, 20px); height: min(100%, 20px); pointer-events: none; }
@media (prefers-reduced-motion: reduce) { button, button:hover, button:active, button[data-resting] { scale: none; transition: opacity 140ms ease-in-out; } }
`

let host: HTMLElement | null = null
let button: HTMLButtonElement | null = null
let field: HTMLInputElement | null = null
let pressed: ((el: HTMLInputElement) => void) | null = null
let quiet: () => boolean = () => false
let raf = 0
let restTimer: ReturnType<typeof setTimeout> | null = null
let resizeObs: ResizeObserver | null = null
let listening = false
let stableFrames = 0
let lastRectKey = ""
let holds = 0
let read = { at: -Infinity, end: null as number | null, shown: false, pill: false }
/** Until when it rests out of sight: a pick's pill is on its field (see restKeyhole). */
let restUntil = 0
/** The style last written, and how it read back: unchanged, it isn't written again. */
let wrote = ""
let readBack = ""

/** The keyhole's host, while it's on a field: Deadbolt's own, never a cover of its field (see top). */
export const keyholeHost = (): HTMLElement | null => host

/** Whether an event is on the keyhole (its host, as the page sees it). */
export const onKeyhole = (event: Event): boolean => !!host && event.composedPath().includes(host)

function make(): HTMLElement {
  const h = document.createElement(hostTag())
  markOwnHost(h)
  const root = h.attachShadow({ mode: "closed" })
  const sheet = new CSSStyleSheet()
  sheet.replaceSync(CSS)
  root.adoptedStyleSheets = [sheet]
  const b = document.createElement("button")
  b.type = "button"
  b.tabIndex = -1
  b.title = "Show Deadbolt options"
  b.setAttribute("aria-label", b.title)
  b.append(keyhole())
  // The field keeps focus: a press here is about it.
  b.addEventListener("mousedown", (e) => {
    e.preventDefault()
    e.stopPropagation()
  })
  b.addEventListener("pointerdown", (e) => e.stopPropagation())
  b.addEventListener("click", (e) => {
    e.preventDefault()
    e.stopPropagation()
    if (e.isTrusted && field && pressed) pressed(field)
  })
  root.append(b)
  button = b
  return h
}

function kick() {
  if (!field || !host) return
  stableFrames = 0
  if (!raf) raf = requestAnimationFrame(place)
}

function kickAndReread() {
  read.at = -Infinity
  kick()
}

function attachWatchers(el: HTMLInputElement) {
  if (!listening) {
    listening = true
    window.addEventListener("scroll", kickAndReread, { capture: true, passive: true })
    window.addEventListener("resize", kickAndReread, { passive: true })
    document.addEventListener("transitionrun", kick, { capture: true, passive: true })
    document.addEventListener("animationstart", kick, { capture: true, passive: true })
    document.addEventListener("input", kickAndReread, { capture: true, passive: true })
  }
  resizeObs?.disconnect()
  if (typeof ResizeObserver === "function") {
    resizeObs = new ResizeObserver(kickAndReread)
    resizeObs.observe(el)
  }
}

function detachWatchers() {
  if (listening) {
    listening = false
    window.removeEventListener("scroll", kickAndReread, true)
    window.removeEventListener("resize", kickAndReread)
    document.removeEventListener("transitionrun", kick, true)
    document.removeEventListener("animationstart", kick, true)
    document.removeEventListener("input", kickAndReread, true)
  }
  resizeObs?.disconnect()
  resizeObs = null
  if (restTimer !== null) {
    clearTimeout(restTimer)
    restTimer = null
  }
}

/** Whether `parent` establishes a containing block for `position: fixed` descendants. */
function fixedContainingOffset(parent: Node | null): { dx: number; dy: number } | null {
  for (let n: Node | null = parent; n instanceof Element; n = n.parentNode ?? (n.getRootNode() instanceof ShadowRoot ? (n.getRootNode() as ShadowRoot).host : null)) {
    const s = getComputedStyle(n)
    const contain = s.getPropertyValue("contain") || "none"
    const wc = s.getPropertyValue("will-change") || "auto"
    const creates =
      (s.transform && s.transform !== "none") ||
      (s.getPropertyValue("translate") && s.getPropertyValue("translate") !== "none") ||
      (s.getPropertyValue("rotate") && s.getPropertyValue("rotate") !== "none") ||
      (s.getPropertyValue("scale") && s.getPropertyValue("scale") !== "none") ||
      (s.filter && s.filter !== "none") ||
      (s.getPropertyValue("backdrop-filter") && s.getPropertyValue("backdrop-filter") !== "none") ||
      (s.getPropertyValue("perspective") && s.getPropertyValue("perspective") !== "none") ||
      /\b(layout|paint|strict|content)\b/.test(contain) ||
      /\b(transform|filter|backdrop-filter|perspective)\b/.test(wc)
    if (!creates) continue
    // Non-translation transforms (scale/rotate/skew) distort a fixed child's box: hide cleanly.
    const t = s.transform || "none"
    if (t !== "none" && !/^matrix\(1, 0, 0, 1, -?[\d.e+-]+, -?[\d.e+-]+\)$/.test(t)) return null
    if (["rotate", "scale"].some((p) => (s.getPropertyValue(p) || "none") !== "none")) return null
    const pr = n.getBoundingClientRect()
    const bl = parseFloat(s.borderLeftWidth) || 0
    const bt = parseFloat(s.borderTopWidth) || 0
    return { dx: pr.left + bl, dy: pr.top + bt }
  }
  return { dx: 0, dy: 0 }
}

/**
 * Puts the keyhole on `el` (or keeps it there): `press` runs on the user's
 * own click on it. `hush`: asked every frame, true hides it for then (a
 * pill on the field, say).
 */
export function showKeyhole(el: HTMLInputElement, press: (el: HTMLInputElement) => void, hush: () => boolean = () => false) {
  if (el.readOnly || el.disabled) return hideKeyhole()
  pressed = press
  quiet = hush
  if (field !== el) {
    read.at = -Infinity
    lastRectKey = ""
  }
  field = el
  host ??= make()
  const parent = modalAround(el) ?? document.documentElement
  if (host.parentNode !== parent) parent.append(host)
  if (button) button.dataset.tone = toneOf(el)
  attachWatchers(el)
  stableFrames = 0
  cancelAnimationFrame(raf)
  place()
}

/** Takes the keyhole off its field. Pass `resetHolds = true` on page teardown / bfcache exit. */
export function hideKeyhole(resetHolds = false) {
  cancelAnimationFrame(raf)
  raf = 0
  detachWatchers()
  field = null
  restUntil = 0
  lastRectKey = ""
  stableFrames = 0
  if (resetHolds) holds = 0
  wrote = readBack = ""
  const leaving = host
  if (!leaving) return
  host = null
  button = null
  leaving.style.setProperty("pointer-events", "none", "important")
  if (resetHolds || !leaving.animate || !leaving.getClientRects().length) return leaving.remove()
  const remove = () => leaving.remove()
  leaving.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 140, easing: "ease-out", fill: "forwards" }).finished.then(remove, remove)
}

/**
 * Puts the keyhole away at once, for a visibility reading of its field, and
 * answers how to bring it back. Nested holds stack.
 */
export function holdKeyhole(): () => void {
  holds++
  if (host) host.style.setProperty("display", "none", "important")
  let released = false
  return () => {
    if (released) return
    released = true
    holds = Math.max(0, holds - 1)
    if (holds === 0) kick()
  }
}

/**
 * Out of sight for `ms`: a pick or a fill is under way on this frame's
 * fields, and its pill rests where the keyhole is. The user's next press in
 * the field brings it back sooner (wakeKeyhole).
 */
export function restKeyhole(ms = 2600) {
  restUntil = performance.now() + ms
  button?.setAttribute("data-resting", "")
  kick()
  if (restTimer !== null) clearTimeout(restTimer)
  restTimer = setTimeout(() => {
    restTimer = null
    kick()
  }, ms + 20)
}

export function wakeKeyhole() {
  restUntil = 0
  if (restTimer !== null) {
    clearTimeout(restTimer)
    restTimer = null
  }
  kick()
}

/** Where the keyhole goes on field `r`, clear of a button at its end (`end`, that button's left edge). */
export function keyholeBox(r: { left: number; top: number; width: number; height: number }, end: number | null, pill = false): { left: number; top: number; size: number } | null {
  if (r.width < MIN_FIELD.width || r.height < MIN_FIELD.height) return null
  const size = Math.min(KEYHOLE_SIZE, r.height - 6)
  const gap = (r.height - size) / 2
  const inset = pill ? gap : Math.max(4, Math.min(MAX_INSET, gap))
  const right = r.left + r.width
  const edge = end !== null && end > r.left + r.width * 0.5 ? Math.min(right - inset, end - 4) : right - inset
  return { left: Math.round(edge - size), top: Math.round(r.top + gap), size }
}

function fieldVisible(el: HTMLInputElement, r: DOMRect): boolean {
  if (r.width <= 0 || r.height <= 0) return false
  const clip = clippedBox(el)
  if (!clip) return false
  const visH = Math.max(0, clip.bottom - clip.top)
  const visW = Math.max(0, clip.right - clip.left)
  return visH >= r.height * 0.75 && visW >= Math.min(r.width, MIN_FIELD.width) && clip.right >= r.right - 2
}

function place() {
  raf = 0
  const h = host
  const el = field
  if (!h || !el) return
  if (!el.isConnected) return hideKeyhole()
  if (el.readOnly || el.disabled) {
    h.style.setProperty("display", "none", "important")
    wrote = ""
    return
  }
  const r = el.getBoundingClientRect()
  const now = performance.now()
  const rectKey = `${Math.round(r.left)},${Math.round(r.top)},${Math.round(r.width)},${Math.round(r.height)}`
  const moved = rectKey !== lastRectKey
  if (moved || now - read.at > REREAD_MS) {
    lastRectKey = rectKey
    const shown = fieldVisible(el, r)
    const pill = shown && fieldRadius(el, r) >= r.height / 2 - 2
    read = { at: now, end: endButton(el, r), shown, pill }
    button?.toggleAttribute("data-pill", pill)
  }
  const rawBox = read.shown ? keyholeBox(r, read.end, read.pill) : null
  const cb = rawBox && h.parentNode !== document.documentElement ? fixedContainingOffset(h.parentNode) : { dx: 0, dy: 0 }
  const box = rawBox && cb ? { left: Math.round(rawBox.left - cb.dx), top: Math.round(rawBox.top - cb.dy), size: rawBox.size } : null
  const hushed = quiet()
  // Only a visibility measurement needs immediate removal. A chip takes
  // over visually while the resting button is already inert.
  const resting = now < restUntil || hushed
  button?.toggleAttribute("data-resting", resting)
  const hidden = !box || holds > 0
  const style = important({
    all: "initial",
    zoom: String(unzoom(h)),
    position: "fixed",
    inset: "auto",
    left: `${box?.left ?? 0}px`,
    top: `${box?.top ?? 0}px`,
    width: `${box?.size ?? 0}px`,
    height: `${box?.size ?? 0}px`,
    margin: "0",
    padding: "0",
    border: "0",
    "z-index": "2147483646",
    display: hidden ? "none" : "block",
    "pointer-events": resting ? "none" : "auto",
  })
  const changed = style !== wrote || h.style.cssText !== readBack
  if (changed) {
    h.style.cssText = style
    wrote = style
    readBack = h.style.cssText
  }
  // Keep polling only while moving, changing, hushed (waiting for pill to leave), or settling.
  if (moved || changed || hushed) stableFrames = 0
  else stableFrames++
  if (stableFrames < SETTLE_FRAMES) raf = requestAnimationFrame(place)
}
