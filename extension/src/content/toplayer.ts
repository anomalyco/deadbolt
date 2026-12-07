// The top layer, as Chromium's visibility readings see it. While anything
// shows there (an open popover, a modal dialog, the full-screen element),
// every Intersection Observer v2 reading in the page says nothing is
// visible: each top-layer element's ::backdrop is a box the size of the
// viewport, painted or not, and the occlusion test counts it. A login
// frame's element then never reads as shown (see embed.ts db:frame-child),
// even when the only thing up there is a toast in the far corner.
//
// clearOfTopLayer stands in for that reading only then, and only as strictly:
// every top-layer element is found, none is modal or full screen, none
// holds the frame, no ::backdrop draws anything, and no part of any of them
// (their descendants, text, shadows, outlines and reflections included)
// reaches the fields' boxes. The frame element itself sits as laid out with
// nothing faded, filtered, blended, masked or transformed up its tree, and
// at the middle and four inner corners of each field's box the frame element
// is what a click lands on, with nothing painted over it there (paintedOver:
// what lets clicks through, outlines, shadows). Anything it can't read means
// no.

import type { Box } from "../messages"
import { filterFunctions, masked, paintedOver, pseudoDraws, renderedParent, shadows, transformed } from "./fill"
import { isOwnHost, openRoots, shadowRootOf } from "./shadow"

/** Shadow roots the walk reads; a page with more is never cleared. */
const MAX_ROOTS = 5000
/** Elements under the top layer read at most; more and nothing is cleared. */
const MAX_ELEMENTS = 4000
/** How far Deadbolt's own surfaces paint past their boxes: their shadow (inline/dom.ts SHADOW). */
const OWN_REACH = 24
/** Where in each field's box the frame element has to be hit, as fractions of its size. */
export const POINTS: Array<[number, number]> = [
  [0.5, 0.5],
  [0.1, 0.25],
  [0.9, 0.25],
  [0.1, 0.75],
  [0.9, 0.75],
]

/**
 * This document's top layer: open popovers, modal dialogs, the full-screen
 * element, across every shadow root (closed ones a content script may open
 * too). Null when it can't be read whole: too many roots, or an open picker
 * of a select (drawn in the top layer, not an element of its own).
 */
export function topLayer(): Element[] | null {
  const roots = openRoots(document, MAX_ROOTS)
  if (roots.length >= MAX_ROOTS) return null
  const found: Element[] = []
  for (const r of roots) {
    for (const el of Array.from(r.querySelectorAll(":popover-open, dialog:modal, :fullscreen"))) found.push(el)
    for (const select of Array.from(r.querySelectorAll("select"))) {
      try {
        if (select.matches(":open")) return null
      } catch {}
    }
  }
  return found
}

/** Whether `outer` is `inner` or holds it, across shadow roots. */
function holds(outer: Node, inner: Node): boolean {
  for (let n: Node | null = inner; n; n = n.parentNode ?? (n instanceof ShadowRoot ? n.host : null)) if (n === outer) return true
  return false
}

const alpha = (color: string) => {
  if (!color || color === "transparent") return 0
  const legacy = /^rgba\([^,]+,[^,]+,[^,]+,\s*([\d.]+)\s*\)$/.exec(color)
  if (legacy) return Number(legacy[1])
  const slash = /\/\s*([\d.]+)(%?)\s*\)$/.exec(color)
  if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1)
  // A colour it can't read counts as opaque.
  return 1
}

/**
 * Whether a top-layer element's ::backdrop draws anything: it covers the
 * whole viewport, so any colour, image, filter, shadow or border counts.
 */
export function backdropDraws(el: Element, s: CSSStyleDeclaration = getComputedStyle(el, "::backdrop")): boolean {
  if (!s || s.display === "none") return false
  if (alpha(s.backgroundColor) >= 0.02 || (s.backgroundImage || "none") !== "none") return true
  if ((s.getPropertyValue("backdrop-filter") || "none") !== "none" || (s.filter || "none") !== "none") return true
  if ((s.boxShadow || "none") !== "none" || (s.getPropertyValue("border-image-source") || "none") !== "none") return true
  const outline = s.getPropertyValue("outline-style")
  if (outline && outline !== "none" && (parseFloat(s.getPropertyValue("outline-width")) || 0) > 0) return true
  return ["top", "right", "bottom", "left"].some((side) => (parseFloat(s.getPropertyValue(`border-${side}-width`)) || 0) > 0 && !/none|hidden/.test(s.getPropertyValue(`border-${side}-style`)))
}

/** How far past its box a box with this style may paint (outline, shadows, drop-shadow, blur); Infinity where it can't say. */
export function reachOf(s: CSSStyleDeclaration): number {
  let reach = 0
  const outline = s.getPropertyValue("outline-style")
  if (outline && outline !== "none") reach = Math.max(reach, (parseFloat(s.getPropertyValue("outline-width")) || 0) + Math.max(0, parseFloat(s.getPropertyValue("outline-offset")) || 0))
  const far = (list: string, spread: boolean) => {
    for (const sh of shadows(list)) {
      if (sh.inset) continue
      const [ox = 0, oy = 0, blur = 0, grow = 0] = sh.lengths
      reach = Math.max(reach, Math.abs(ox) + Math.abs(oy) + Math.max(0, blur) + (spread ? Math.max(0, grow) : 0))
    }
  }
  far(s.boxShadow || "none", true)
  far(s.getPropertyValue("text-shadow") || "none", false)
  const filter = s.getPropertyValue("filter") || "none"
  if (filter !== "none") {
    const fns = filterFunctions(filter)
    if (!fns) return Infinity
    for (const f of fns) {
      if (f.name === "url") return Infinity
      if (f.name === "drop-shadow") far(f.arg, false)
      if (f.name === "blur") reach = Math.max(reach, (parseFloat(f.arg) || 0) * 3)
    }
  }
  if ((s.getPropertyValue("-webkit-box-reflect") || "none") !== "none") return Infinity
  if ((s.getPropertyValue("border-image-source") || "none") !== "none" && !/^0(px)?(\s+0(px)?)*$/.test((s.getPropertyValue("border-image-outset") || "0").trim())) return Infinity
  return reach
}

const grow = (r: { left: number; top: number; right: number; bottom: number }, by: number): Box => ({ left: r.left - by, top: r.top - by, right: r.right + by, bottom: r.bottom + by })
const overlaps = (a: Box, b: Box) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
const EVERYWHERE: Box = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity }

/**
 * Everywhere a top-layer element and everything in it may paint: each
 * element's box grown by its reach, its text's boxes, and everywhere for a
 * pseudo-element that draws away from its element (positioned or
 * transformed). Null past MAX_ELEMENTS. Deadbolt's own surfaces, whose
 * closed roots aren't walked, reach their box and shadow.
 */
export function paintReach(top: Element): Box[] | null {
  if (isOwnHost(top)) return [grow(top.getBoundingClientRect(), OWN_REACH)]
  const out: Box[] = []
  let count = 0
  const scopes: Array<Element | ShadowRoot> = [top]
  for (let i = 0; i < scopes.length; i++) {
    const scope = scopes[i]
    const range = document.createRange()
    range.selectNodeContents(scope)
    for (const r of Array.from(range.getClientRects())) if (r.width > 0 && r.height > 0) out.push(grow(r, 0))
    const all = scope instanceof Element ? [scope, ...Array.from(scope.querySelectorAll("*"))] : Array.from(scope.querySelectorAll("*"))
    for (const el of all) {
      if (++count > MAX_ELEMENTS) return null
      if (isOwnHost(el)) {
        out.push(grow(el.getBoundingClientRect(), OWN_REACH))
        continue
      }
      const inner = shadowRootOf(el)
      if (inner) scopes.push(inner)
      const s = getComputedStyle(el)
      if (s.display === "none") continue
      const reach = reachOf(s)
      if (!Number.isFinite(reach)) return [EVERYWHERE]
      for (const r of Array.from(el.getClientRects())) out.push(grow(r, reach))
      for (const p of ["::before", "::after"]) {
        const ps = getComputedStyle(el, p)
        if (!pseudoDraws(ps)) continue
        if (ps.position !== "static" || transformed(ps) || !Number.isFinite(reachOf(ps))) return [EVERYWHERE]
        const r = el.getBoundingClientRect()
        out.push(grow(r, reach + reachOf(ps)))
      }
    }
  }
  return out
}

/**
 * Whether `el` and every box up its rendered tree draw it as laid out:
 * fully opaque, unfiltered, unblended, unmasked, unclipped by a clip-path,
 * and untransformed but for a plain translation (what the observer's
 * reading requires).
 */
export function untouched(el: Element): boolean {
  for (let node: Element | null | undefined = el; node; node = renderedParent(node)) {
    const s = getComputedStyle(node)
    if (s.visibility === "hidden" || s.visibility === "collapse" || s.display === "none") return false
    if (parseFloat(s.opacity || "1") < 1 || (s.filter || "none") !== "none" || (s.getPropertyValue("mix-blend-mode") || "normal") !== "normal") return false
    if (masked(s) || (s.getPropertyValue("clip-path") || "none") !== "none") return false
    const t = s.transform || "none"
    if (t !== "none" && !/^matrix\(1, 0, 0, 1, -?[\d.e+-]+, -?[\d.e+-]+\)$/.test(t)) return false
    if (["rotate", "scale", "offset-path"].some((p) => (s.getPropertyValue(p) || "none") !== "none")) return false
    if (renderedParent(node) === undefined) return false
  }
  return true
}

/**
 * Whether a fresh visibility reading of frame element `frame` failed only
 * because something else is in the top layer, nowhere over `boxes` (the
 * fields' boxes in this page): see the top of this file. Never true with
 * the top layer empty (then the reading was right) or anything unread.
 */
export function clearOfTopLayer(frame: Element, boxes: Box[]): boolean {
  if (!boxes.length || !frame.isConnected) return false
  const layer = topLayer()
  if (!layer?.length) return false
  if (layer.some((t) => t.matches("dialog:modal, :fullscreen") || holds(t, frame))) return false
  if (!untouched(frame)) return false
  for (const t of layer) {
    if (backdropDraws(t)) return false
    const reach = paintReach(t)
    if (!reach || reach.some((r) => boxes.some((b) => overlaps(r, b)))) return false
  }
  const root = frame.getRootNode() as Document | ShadowRoot
  for (const b of boxes)
    for (const [fx, fy] of POINTS) {
      const x = b.left + (b.right - b.left) * fx
      const y = b.top + (b.bottom - b.top) * fy
      if (root.elementFromPoint?.(x, y) !== frame || paintedOver(frame, root, x, y, null)) return false
    }
  return true
}
