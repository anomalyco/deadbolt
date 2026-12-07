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

import { ICONS } from "../../ui/dom"
import { markOwnHost } from "../shadow"
import { endButton, toneOf } from "./chip"
import { hostTag, important, modalAround, unzoom } from "./dom"

/** The button's side, in CSS pixels, on a field tall enough for it. */
export const KEYHOLE_SIZE = 24
/** The smallest field it shows on. */
const MIN_FIELD = { width: 120, height: 24 }
/** The most it sits in from the field's right edge (or from a button there). */
const MAX_INSET = 10
/** How often the field's own end button and visibility are read again; placing follows every frame. */
const REREAD_MS = 250

const CSS = `
button {
  all: unset;
  box-sizing: border-box;
  display: grid;
  place-items: center;
  width: 100%;
  height: 100%;
  border-radius: 7px;
  cursor: pointer;
  color: var(--ink);
  background: var(--rest);
  opacity: 0.9;
  -webkit-tap-highlight-color: transparent;
  transition: opacity 140ms ease-out, background-color 140ms ease-out;
}
button:hover { opacity: 1; background: var(--hover); }
button:active { background: var(--press); }
button[data-tone="light"] { --ink: #e2312b; --rest: #0000000a; --hover: #00000012; --press: #0000001c; }
button[data-tone="dark"] { --ink: #ff5d55; --rest: #ffffff0f; --hover: #ffffff1c; --press: #ffffff29; }
svg { display: block; width: 80%; height: 80%; pointer-events: none; }
@media (prefers-reduced-motion: reduce) { button { transition: none; } }
`

let host: HTMLElement | null = null
let button: HTMLButtonElement | null = null
let field: HTMLInputElement | null = null
let pressed: ((el: HTMLInputElement) => void) | null = null
let quiet: () => boolean = () => false
let raf = 0
let holds = 0
let read: { at: number; end: number | null; shown: boolean } = { at: -Infinity, end: null, shown: false }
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
  b.setAttribute("aria-label", "Deadbolt")
  b.title = "Deadbolt"
  const t = document.createElement("template")
  t.innerHTML = ICONS.keyhole
  b.append(t.content)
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

/**
 * Puts the keyhole on `el` (or keeps it there): `press` runs on the user's
 * own click on it. `hush`: asked every frame, true hides it for then (a
 * pill on the field, say).
 */
export function showKeyhole(el: HTMLInputElement, press: (el: HTMLInputElement) => void, hush: () => boolean = () => false) {
  pressed = press
  quiet = hush
  if (field !== el) read = { at: -Infinity, end: null, shown: false }
  field = el
  host ??= make()
  const parent = modalAround(el) ?? document.documentElement
  if (host.parentNode !== parent) parent.append(host)
  if (button) button.dataset.tone = toneOf(el)
  cancelAnimationFrame(raf)
  place()
}

/** Takes the keyhole off its field. */
export function hideKeyhole() {
  cancelAnimationFrame(raf)
  raf = 0
  field = null
  wrote = readBack = ""
  host?.remove()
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
  }
}

/**
 * Out of sight for `ms`: a pick or a fill is under way on this frame's
 * fields, and its pill rests where the keyhole is. The user's next press in
 * the field brings it back sooner (wakeKeyhole).
 */
export function restKeyhole(ms = 2600) {
  restUntil = performance.now() + ms
  if (host) host.style.setProperty("display", "none", "important")
}

export function wakeKeyhole() {
  restUntil = 0
}

/** Where the keyhole goes on field `r`, clear of a button at its end (`end`, that button's left edge). */
export function keyholeBox(r: { left: number; top: number; width: number; height: number }, end: number | null): { left: number; top: number; size: number } | null {
  if (r.width < MIN_FIELD.width || r.height < MIN_FIELD.height) return null
  const size = Math.min(KEYHOLE_SIZE, r.height - 6)
  const inset = Math.max(4, Math.min(MAX_INSET, (r.height - size) / 2))
  const right = r.left + r.width
  const edge = end !== null && end > r.left + r.width * 0.5 ? Math.min(right - inset, end - 4) : right - inset
  return { left: Math.round(edge - size), top: Math.round(r.top + (r.height - size) / 2), size }
}

function place() {
  raf = 0
  const h = host
  const el = field
  if (!h || !el) return
  if (!el.isConnected) return hideKeyhole()
  const r = el.getBoundingClientRect()
  const now = performance.now()
  if (now - read.at > REREAD_MS) {
    const top = Math.max(r.top, 0)
    const bottom = Math.min(r.bottom, innerHeight)
    read = { at: now, end: endButton(el, r), shown: bottom - top >= r.height * 0.75 && r.right <= innerWidth + 1 && r.left >= -1 }
  }
  const box = read.shown ? keyholeBox(r, read.end) : null
  const hidden = !box || holds > 0 || now < restUntil || quiet()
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
  })
  if (style !== wrote || h.style.cssText !== readBack) {
    h.style.cssText = style
    wrote = style
    readBack = h.style.cssText
  }
  raf = requestAnimationFrame(place)
}
