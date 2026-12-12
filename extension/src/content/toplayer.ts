// The top layer, as Chromium's visibility readings see it. While anything
// shows there (an open popover, a modal dialog, the full-screen element),
// every Intersection Observer v2 reading in the page says nothing is
// visible: each top-layer element's ::backdrop is a box the size of the
// viewport, painted or not, and the occlusion test counts it. A login
// frame's element then never reads as shown (see embed.ts db:frame-child),
// even when the only thing up there is a toast in the far corner.
//
// clearOfTopLayer stands in for that reading only then (and only for verified
// login frames, never payment/form frames), and strictly: no active view
// transition, every top-layer element is found (with closed shadow roots
// readable in extension runtime), none is modal or full screen, none holds
// the frame (through slots via renderedParent), no ::backdrop draws anything
// (any alpha > 0 counts), and no part of any of them (their descendants,
// slotted nodes, text, shadows, outlines, scaled reaches and reflections
// included) reaches the fields' boxes. The frame element itself sits as laid
// out with nothing faded, filtered, blended, masked, zoomed or transformed up
// its tree; no non-ancestor element that can paint at or above the frame
// overlaps any field box while drawing anything; and at the middle and four
// inner corners of each field's box the frame element is what a click lands
// on, with nothing painted over it there. Anything it can't read means no.

import type { Box } from "../messages"
import { alpha, filterFunctions, masked, paintedOver, pseudoDraws, renderedParent, shadows, transformed } from "./fill"
import { isOwnHost, openRoots, shadowRootOf } from "./shadow"

/** Shadow roots the walk reads; a page with more is never cleared. */
const MAX_ROOTS = 5000
/** Elements read at most in a walk; more and nothing is cleared. */
const MAX_ELEMENTS = 4000
/** How far Deadbolt's own surfaces paint past their boxes: their shadow (inline/dom.ts SHADOW). */
const OWN_REACH = 24
const GRAPHIC = new Set(["IMG", "VIDEO", "IFRAME", "EMBED", "OBJECT", "INPUT", "TEXTAREA", "SELECT", "BUTTON", "METER", "PROGRESS", "CANVAS"])
/** Where in each field's box the frame element has to be hit, as fractions of its size. */
export const POINTS: Array<[number, number]> = [
  [0.5, 0.5],
  [0.1, 0.25],
  [0.9, 0.25],
  [0.1, 0.75],
  [0.9, 0.75],
]

const cssZoom = (el: Element): number => {
  const z = (el as HTMLElement & { currentCSSZoom?: number }).currentCSSZoom
  return typeof z === "number" && Number.isFinite(z) && z > 0 ? z : 1
}

function closedRootsReadable(): boolean {
  const c = (globalThis as { chrome?: { runtime?: { id?: string }; dom?: { openOrClosedShadowRoot?: unknown } } }).chrome
  // Outside an extension runtime (unit tests), openRoots still walks open roots.
  if (!c?.runtime?.id) return true
  return typeof c.dom?.openOrClosedShadowRoot === "function"
}

function viewTransitionActive(): boolean {
  const d = document as Document & { activeViewTransition?: unknown }
  if ("activeViewTransition" in d) return d.activeViewTransition != null
  try {
    const s = getComputedStyle(document.documentElement, "::view-transition")
    // UA stylesheet places an active ::view-transition as position: fixed (avoids happy-dom returning <html>'s style).
    if (s && s.display !== "none" && (s.position === "fixed" || s.position === "absolute")) return true
  } catch {
    return true
  }
  return false
}

/**
 * This document's top layer: open popovers, modal dialogs, the full-screen
 * element, across every shadow root (closed ones a content script may open
 * too). Null when it can't be read whole: closed shadow roots unreadable,
 * active view transition, too many roots, or an open picker of a select
 * (drawn in the top layer, not an element of its own).
 */
export function topLayer(): Element[] | null {
  if (!closedRootsReadable() || viewTransitionActive()) return null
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

/** Whether `outer` is `inner` or holds it in the flat rendered tree (including slot projection). `onUnknown` sets the fail-closed result when a parent cannot be read. */
function holds(outer: Element, inner: Element, onUnknown = true): boolean {
  for (let node: Element | null | undefined = inner; node; ) {
    if (node === outer) return true
    const next = renderedParent(node)
    if (next === undefined) return onUnknown
    node = next
  }
  return false
}

/**
 * Whether a top-layer element's ::backdrop draws anything: it covers the
 * whole viewport, so any non-zero alpha, image, filter, shadow or border counts.
 */
export function backdropDraws(el: Element, s: CSSStyleDeclaration = getComputedStyle(el, "::backdrop")): boolean {
  if (!s || s.display === "none") return false
  if (alpha(s.backgroundColor) > 0 || (s.backgroundImage || "none") !== "none") return true
  if ((s.getPropertyValue("backdrop-filter") || "none") !== "none" || (s.filter || "none") !== "none") return true
  if ((s.boxShadow || "none") !== "none" || (s.getPropertyValue("border-image-source") || "none") !== "none") return true
  const outline = s.getPropertyValue("outline-style")
  if (outline && outline !== "none" && (parseFloat(s.getPropertyValue("outline-width")) || 0) > 0) return true
  return ["top", "right", "bottom", "left"].some((side) => (parseFloat(s.getPropertyValue(`border-${side}-width`)) || 0) > 0 && !/none|hidden/.test(s.getPropertyValue(`border-${side}-style`)))
}

function textShadowReach(s: CSSStyleDeclaration, zoom = 1): number {
  let reach = 0
  for (const sh of shadows(s.getPropertyValue("text-shadow") || "none")) {
    if (sh.inset || sh.alpha <= 0) continue
    const [ox = 0, oy = 0, blur = 0] = sh.lengths
    reach = Math.max(reach, (Math.abs(ox) + Math.abs(oy) + Math.max(0, blur) * 2) * zoom)
  }
  return reach
}

/** How far past its box a box with this style may paint (outline, shadows, drop-shadow, blur); Infinity where it can't say. */
export function reachOf(s: CSSStyleDeclaration, zoom = 1): number {
  let reach = 0
  const outline = s.getPropertyValue("outline-style")
  if (outline && outline !== "none") reach = Math.max(reach, ((parseFloat(s.getPropertyValue("outline-width")) || 0) + Math.max(0, parseFloat(s.getPropertyValue("outline-offset")) || 0)) * zoom)
  const far = (list: string, spread: boolean) => {
    for (const sh of shadows(list)) {
      if (sh.inset) continue
      const [ox = 0, oy = 0, blur = 0, grow = 0] = sh.lengths
      reach = Math.max(reach, (Math.abs(ox) + Math.abs(oy) + Math.max(0, blur) * 2 + (spread ? Math.max(0, grow) : 0)) * zoom)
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
      if (f.name === "blur") reach = Math.max(reach, (parseFloat(f.arg) || 0) * 3 * zoom)
    }
  }
  if ((s.getPropertyValue("-webkit-box-reflect") || "none") !== "none") return Infinity
  if ((s.getPropertyValue("border-image-source") || "none") !== "none" && !/^0(px)?(\s+0(px)?)*$/.test((s.getPropertyValue("border-image-outset") || "0").trim())) return Infinity
  if (reach > 0 && !plainTranslate(s)) return Infinity
  return reach
}

const grow = (r: { left: number; top: number; right: number; bottom: number }, by: number): Box => ({ left: r.left - by, top: r.top - by, right: r.right + by, bottom: r.bottom + by })
const overlaps = (a: Box, b: Box) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
const EVERYWHERE: Box = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity }

const px = (v: string): number | null => (/^-?(?:\d+\.?\d*|\.\d+)px$/.test(v.trim()) ? parseFloat(v) : null)
const optPx = (v: string): number | null => {
  const t = v.trim()
  return !t || t === "0" ? 0 : px(t)
}
const insetPx = (v: string): number | "auto" | null => {
  const t = v.trim()
  return !t || t === "auto" ? "auto" : t === "0" ? 0 : px(t)
}
const TRANSLATE_2D = /^matrix\(1, 0, 0, 1, (-?[\d.e+-]+), (-?[\d.e+-]+)\)$/

/** Pure 2D translation offset of `s`, or null for any scale/rotate/skew/3D/individual transform property. */
function plainTranslate(s: CSSStyleDeclaration): { tx: number; ty: number } | null {
  for (const p of ["translate", "rotate", "scale", "offset-path"]) {
    const v = s.getPropertyValue(p)
    if (v && v !== "none") return null
  }
  const t = s.getPropertyValue("transform") || s.transform || "none"
  if (t === "none") return { tx: 0, ty: 0 }
  const m = TRANSLATE_2D.exec(t)
  if (!m) return null
  const tx = Number(m[1])
  const ty = Number(m[2])
  return Number.isFinite(tx) && Number.isFinite(ty) ? { tx, ty } : null
}

const FLOW_HOST = new Set(["block", "flow-root", "inline-block"])

function clipsBoth(st: CSSStyleDeclaration): boolean {
  const ox = (st.overflowX || st.getPropertyValue("overflow-x")).trim()
  const oy = (st.overflowY || st.getPropertyValue("overflow-y")).trim()
  if ((ox !== "hidden" && ox !== "clip") || (oy !== "hidden" && oy !== "clip")) return false
  if (ox === "clip" || oy === "clip") {
    const ocm = st.getPropertyValue("overflow-clip-margin").trim()
    if (ocm && ocm !== "0px" && ocm !== "0") return false
  }
  return true
}

/** Exact viewport box of a drawing ::before/::after when provably bounded; null (fails closed to EVERYWHERE) otherwise. */
function pseudoBox(el: Element, pseudo: "::before" | "::after", s: CSSStyleDeclaration, ps: CSSStyleDeclaration, hostRect: DOMRect, parentReach: number, zoom: number): Box | null {
  if (s.display === "contents") return null
  if ((ps.position === "static" || ps.position === "relative") && clipsBoth(s)) return grow(hostRect, parentReach)
  const tr = plainTranslate(ps)
  if (!tr) return null
  const pReach = reachOf(ps, zoom)
  if (!Number.isFinite(pReach)) return null
  const pad = parentReach + pReach
  const shift = (b: Box): Box => ({ left: b.left + tr.tx * zoom, top: b.top + tr.ty * zoom, right: b.right + tr.tx * zoom, bottom: b.bottom + tr.ty * zoom })
  const ml = optPx(ps.marginLeft)
  const mr = optPx(ps.marginRight)
  const mt = optPx(ps.marginTop)
  const mb = optPx(ps.marginBottom)
  if (ml === null || mr === null || mt === null || mb === null) return null
  const bwl = optPx(ps.borderLeftWidth), bwr = optPx(ps.borderRightWidth)
  const bwt = optPx(ps.borderTopWidth), bwb = optPx(ps.borderBottomWidth)
  const pdl = optPx(ps.paddingLeft), pdr = optPx(ps.paddingRight)
  const pdt = optPx(ps.paddingTop), pdb = optPx(ps.paddingBottom)
  if (bwl === null || bwr === null || bwt === null || bwb === null || pdl === null || pdr === null || pdt === null || pdb === null) return null
  const bw = bwl + bwr + pdl + pdr
  const bh = bwt + bwb + pdt + pdb
  const sbl = optPx(s.borderLeftWidth), sbr = optPx(s.borderRightWidth)
  const sbt = optPx(s.borderTopWidth), sbb = optPx(s.borderBottomWidth)
  if (sbl === null || sbr === null || sbt === null || sbb === null) return null
  const content = ps.getPropertyValue("content").trim()
  const emptyContent = content === '""' || content === "''"
  const psClipped = clipsBoth(ps)
  if (!emptyContent && !psClipped) return null
  if (ps.position === "static" || ps.position === "relative") {
    // Only a lone non-floated block pseudo in an empty LTR horizontal-tb block container is provably unshifted inside hostRect.
    if (!FLOW_HOST.has(s.display.trim()) || ps.display.trim() !== "block") return null
    const pfl = (ps.getPropertyValue("float") || ps.cssFloat || "none").trim()
    if (pfl && pfl !== "none") return null
    if (optPx(s.textIndent) !== 0) return null
    if ((s.getPropertyValue("writing-mode") || s.writingMode || "horizontal-tb").trim() !== "horizontal-tb") return null
    if ((s.getPropertyValue("direction") || s.direction || "ltr").trim() !== "ltr") return null
    if (el.childNodes.length !== 0) return null
    if (pseudo === "::after") {
      const bc = getComputedStyle(el, "::before").getPropertyValue("content").trim()
      if (bc && bc !== "none" && bc !== "normal") return null
    }
    // Non-zero margins (negative or positive) can shift a flow pseudo outside hostRect.
    if (ml !== 0 || mr !== 0 || mt !== 0 || mb !== 0) return null
    const spl = optPx(s.paddingLeft), spr = optPx(s.paddingRight)
    const spt = optPx(s.paddingTop), spb = optPx(s.paddingBottom)
    if (spl === null || spr === null || spt === null || spb === null) return null
    const pw = insetPx(ps.width)
    const ph = insetPx(ps.height)
    if (pw === null || ph === null) return null
    const hasBgImage = (ps.backgroundImage || "none") !== "none"
    // Auto-sized text, image, counter, or attr pseudos can overflow hostRect even when clipped.
    if ((pw === "auto" || ph === "auto") && (!emptyContent || hasBgImage)) return null
    const w = (pw === "auto" ? bw : ps.boxSizing === "border-box" ? Math.max(pw, bw) : pw + bw) * zoom
    const h = (ph === "auto" ? bh : ps.boxSizing === "border-box" ? Math.max(ph, bh) : ph + bh) * zoom
    const maxW = hostRect.width - (sbl + sbr + spl + spr) * zoom + 1
    const maxH = hostRect.height - (sbt + sbb + spt + spb) * zoom + 1
    if (w > maxW || h > maxH) return null
    if (ps.position === "static") return shift(grow(hostRect, pad))
    const pl = insetPx(ps.left), pr = insetPx(ps.right), pt = insetPx(ps.top), pb = insetPx(ps.bottom)
    if (pl === null || pr === null || pt === null || pb === null) return null
    const dx = pl !== "auto" ? pl : pr !== "auto" ? -pr : 0
    const dy = pt !== "auto" ? pt : pb !== "auto" ? -pb : 0
    return shift(grow({ left: hostRect.left + dx * zoom, top: hostRect.top + dy * zoom, right: hostRect.right + dx * zoom, bottom: hostRect.bottom + dy * zoom }, pad))
  }
  if (ps.position === "absolute" && s.position !== "static") {
    // Containing block is `el`'s padding box; require exact resolved pixel dimensions and offsets.
    const pw = px(ps.width)
    const ph = px(ps.height)
    if (pw === null || ph === null) return null
    const w = (ps.boxSizing === "border-box" ? Math.max(pw, bw) : pw + bw) * zoom
    const h = (ps.boxSizing === "border-box" ? Math.max(ph, bh) : ph + bh) * zoom
    const bl = sbl * zoom
    const br = sbr * zoom
    const bt = sbt * zoom
    const bb = sbb * zoom
    const pl = px(ps.left)
    const pr = px(ps.right)
    const pt = px(ps.top)
    const pb = px(ps.bottom)
    // Both insets must be resolved (or static box inside hostRect) — fail closed on auto-positioned absolutes without both axes.
    const left = pl !== null ? hostRect.left + bl + (pl + ml) * zoom : pr !== null ? hostRect.right - br - (pr + mr) * zoom - w : null
    const top = pt !== null ? hostRect.top + bt + (pt + mt) * zoom : pb !== null ? hostRect.bottom - bb - (pb + mb) * zoom - h : null
    if (left === null || top === null) return null
    return shift(grow({ left, top, right: left + w, bottom: top + h }, pad))
  }
  return null
}

function addTextRects(node: Node, pad: number, out: Box[]) {
  const range = document.createRange()
  range.selectNodeContents(node)
  for (const r of Array.from(range.getClientRects())) if (r.width > 0 && r.height > 0) out.push(grow(r, pad))
}

/**
 * Everywhere a top-layer element and everything in it may paint: each
 * element's box grown by its reach, slotted light-DOM elements and text
 * nodes, text boxes grown by text-shadow reach, and everywhere for a
 * pseudo-element that may draw outside its element. Null past MAX_ELEMENTS.
 * Deadbolt's own surfaces reach at least their shadow (`OWN_REACH`), plus
 * any page-mutated outer reach on the host element itself.
 */
export function paintReach(top: Element): Box[] | null {
  if (isOwnHost(top)) {
    const extra = reachOf(getComputedStyle(top), cssZoom(top))
    if (!Number.isFinite(extra)) return [EVERYWHERE]
    return [grow(top.getBoundingClientRect(), Math.max(OWN_REACH, extra))]
  }
  const out: Box[] = []
  let count = 0
  const seen = new Set<Node>()
  const scopes: Array<Element | ShadowRoot> = [top]
  for (let i = 0; i < scopes.length; i++) {
    const scope = scopes[i]
    if (seen.has(scope)) continue
    seen.add(scope)
    const scopeTextPad = scope instanceof Element ? textShadowReach(getComputedStyle(scope), cssZoom(scope)) : 0
    addTextRects(scope, scopeTextPad, out)
    const all = scope instanceof Element ? [scope, ...Array.from(scope.querySelectorAll("*"))] : Array.from(scope.querySelectorAll("*"))
    for (const el of all) {
      if (el !== scope && seen.has(el)) continue
      seen.add(el)
      if (++count > MAX_ELEMENTS) return null
      const z = cssZoom(el)
      const s = getComputedStyle(el)
      if (isOwnHost(el)) {
        const extra = reachOf(s, z)
        if (!Number.isFinite(extra)) return [EVERYWHERE]
        out.push(grow(el.getBoundingClientRect(), Math.max(OWN_REACH, extra)))
        continue
      }
      const inner = shadowRootOf(el)
      if (inner) scopes.push(inner)
      if (s.display === "none") continue
      if (el instanceof HTMLSlotElement) {
        for (const assigned of el.assignedNodes({ flatten: true })) {
          if (assigned instanceof Element) scopes.push(assigned)
          else if (assigned.nodeType === Node.TEXT_NODE && assigned.textContent?.trim()) addTextRects(assigned, textShadowReach(s, z), out)
        }
      }
      const reach = reachOf(s, z)
      if (!Number.isFinite(reach)) return [EVERYWHERE]
      for (const r of Array.from(el.getClientRects())) out.push(grow(r, reach))
      const tPad = textShadowReach(s, z)
      if (tPad > 0) {
        for (const child of Array.from(el.childNodes)) {
          if (child.nodeType === Node.TEXT_NODE && child.textContent?.trim()) addTextRects(child, tPad, out)
        }
      }
      for (const p of ["::before", "::after"] as const) {
        const ps = getComputedStyle(el, p)
        if (!pseudoDraws(ps)) continue
        const pb = pseudoBox(el, p, s, ps, el.getBoundingClientRect(), reach, z)
        if (!pb) return [EVERYWHERE]
        out.push(pb)
      }
    }
  }
  return out
}

/**
 * Whether `el` and every box up its rendered tree draw it as laid out:
 * fully opaque, unfiltered, unblended, unmasked, unclipped by a clip-path,
 * unzoomed, visible content-visibility, and untransformed but for a plain
 * translation (what the observer's reading requires).
 */
export function untouched(el: Element): boolean {
  for (let node: Element | null | undefined = el; node; ) {
    const s = getComputedStyle(node)
    if (s.visibility === "hidden" || s.visibility === "collapse" || s.display === "none") return false
    if (s.getPropertyValue("content-visibility") === "hidden") return false
    if (Math.abs(cssZoom(node) - 1) > 1e-4) return false
    if (parseFloat(s.opacity || "1") < 1 || (s.filter || "none") !== "none" || (s.getPropertyValue("mix-blend-mode") || "normal") !== "normal") return false
    if (masked(s) || (s.getPropertyValue("clip-path") || "none") !== "none") return false
    const t = s.getPropertyValue("transform") || s.transform || "none"
    if (t !== "none" && !/^matrix\(1, 0, 0, 1, -?[\d.e+-]+, -?[\d.e+-]+\)$/.test(t)) return false
    if (["rotate", "scale", "offset-path"].some((p) => (s.getPropertyValue(p) || "none") !== "none")) return false
    const next = renderedParent(node)
    if (next === undefined) return false
    node = next
  }
  return true
}

function createsStacking(s: CSSStyleDeclaration): boolean {
  if (s.position !== "static") return true
  if ((s.zIndex || "auto").trim() !== "auto") return true
  const order = s.getPropertyValue("order").trim()
  if (order && order !== "0") return true
  const fl = (s.getPropertyValue("float") || s.cssFloat || "none").trim()
  if (fl && fl !== "none") return true
  if (parseFloat(s.opacity || "1") < 1) return true
  if ((s.filter || "none") !== "none" || (s.getPropertyValue("backdrop-filter") || "none") !== "none") return true
  if ((s.getPropertyValue("mix-blend-mode") || "normal") !== "normal" || (s.getPropertyValue("isolation") || "auto") !== "auto") return true
  if (transformed(s) || masked(s) || (s.getPropertyValue("clip-path") || "none") !== "none") return true
  const contain = s.getPropertyValue("contain") || "none"
  if (/\b(layout|paint|strict|content)\b/.test(contain)) return true
  const wc = s.getPropertyValue("will-change") || "auto"
  if (wc !== "auto" && /\b(transform|opacity|filter|backdrop-filter|clip-path|mask|mix-blend-mode|isolation|position|z-index)\b/.test(wc)) return true
  return false
}

function strictlyBefore(el: Element, frame: Element, s: CSSStyleDeclaration): boolean {
  if (el.getRootNode() !== frame.getRootNode()) return false
  if (createsStacking(s)) return false
  const pos = el.compareDocumentPosition(frame)
  if (!(pos & Node.DOCUMENT_POSITION_FOLLOWING)) return false
  // An ancestor with a stacking context, float, z-index, or flex/grid order could put `el` ahead of `frame`.
  // Any slot projection / shadow crossing (renderedParent !== parentElement) invalidates light-DOM document order.
  let lca: Element | null = null
  for (let node: Element | null | undefined = el; node; ) {
    const next = renderedParent(node)
    if (next === undefined || next !== node.parentElement) return false
    if (!next) break
    if (holds(next, frame, false)) {
      lca = next
      break
    }
    if (createsStacking(getComputedStyle(next))) return false
    node = next
  }
  if (!lca) return false
  // A negative z-index, reordered, floated, or slotted ancestor on `frame`'s side below the LCA puts `frame` behind `el`.
  for (let node: Element | null | undefined = frame; node && node !== lca; ) {
    const fs = getComputedStyle(node)
    const zi = (fs.zIndex || "auto").trim()
    if (zi !== "auto") {
      const n = Number(zi)
      if (!Number.isFinite(n) || n < 0) return false
    }
    const order = fs.getPropertyValue("order").trim()
    if (order && order !== "0") return false
    const fl = (fs.getPropertyValue("float") || fs.cssFloat || "none").trim()
    if (fl && fl !== "none") return false
    const next = renderedParent(node)
    if (next === undefined || next !== node.parentElement) return false
    node = next
  }
  return true
}

function drawsAnything(el: Element, s: CSSStyleDeclaration, boxes: Box[], zoom: number): boolean {
  if (GRAPHIC.has(el.tagName) || el instanceof SVGElement) return true
  if (alpha(s.backgroundColor) > 0 || (s.backgroundImage || "none") !== "none") return true
  if ((s.getPropertyValue("backdrop-filter") || "none") !== "none" || (s.filter || "none") !== "none") return true
  if ((s.getPropertyValue("mix-blend-mode") || "normal") !== "normal") return true
  if ((s.boxShadow || "none") !== "none" || (s.getPropertyValue("border-image-source") || "none") !== "none") return true
  const outline = s.getPropertyValue("outline-style")
  if (outline && outline !== "none" && (parseFloat(s.getPropertyValue("outline-width")) || 0) > 0 && alpha(s.getPropertyValue("outline-color")) > 0) return true
  if (["top", "right", "bottom", "left"].some((side) => (parseFloat(s.getPropertyValue(`border-${side}-width`)) || 0) > 0 && !/none|hidden/.test(s.getPropertyValue(`border-${side}-style`)) && alpha(s.getPropertyValue(`border-${side}-color`)) > 0)) return true
  const tPad = textShadowReach(s, zoom)
  for (const child of Array.from(el.childNodes)) {
    if (child.nodeType !== Node.TEXT_NODE || !child.textContent?.trim()) continue
    const range = document.createRange()
    range.selectNodeContents(child)
    for (const r of Array.from(range.getClientRects())) {
      if (r.width > 0 && r.height > 0 && boxes.some((b) => overlaps(grow(r, tPad), b))) return true
    }
  }
  return false
}

/** Bounds of a single small inline extension icon at the far-right edge of a wide login input. */
const BADGE_MAX_W = 64
const BADGE_MAX_H = 34
const BADGE_MIN_FIELD_W = 220
const BADGE_MIN_FIELD_H = 28
const BADGE_MAX_AREA_SHARE = 0.1
const BADGE_MIN_RAW_X = 0.72
const BADGE_MIN_PAINT_X = 0.65

function unionBoxes(list: Box[]): Box | null {
  let out: Box | null = null
  for (const b of list) {
    if (![b.left, b.top, b.right, b.bottom].every(Number.isFinite)) return null
    if (b.right <= b.left && b.bottom <= b.top) continue
    out = out
      ? { left: Math.min(out.left, b.left), top: Math.min(out.top, b.top), right: Math.max(out.right, b.right), bottom: Math.max(out.bottom, b.bottom) }
      : { ...b }
  }
  return out
}

/**
 * Whether an overlapping non-modal top-layer popover is solely a single small
 * trailing badge (e.g. another password manager's or spell-checker's inline
 * field icon during migration) confined to the rightmost 28% of one wide field
 * (<= 10% of its area, shadows staying right of 65%).
 */
function rawRectsUnion(top: Element): Box | null {
  const rects: Box[] = []
  const seen = new Set<Node>()
  const scopes: Array<Element | ShadowRoot> = [top]
  let count = 0
  for (let i = 0; i < scopes.length; i++) {
    const scope = scopes[i]
    if (seen.has(scope)) continue
    seen.add(scope)
    const all = scope instanceof Element ? [scope, ...Array.from(scope.querySelectorAll("*"))] : Array.from(scope.querySelectorAll("*"))
    for (const el of all) {
      if (el !== scope && seen.has(el)) continue
      seen.add(el)
      if (++count > MAX_ELEMENTS) return null
      const inner = shadowRootOf(el)
      if (inner) scopes.push(inner)
      if (getComputedStyle(el).display === "none") continue
      if (el instanceof HTMLSlotElement) {
        for (const assigned of el.assignedNodes({ flatten: true })) {
          if (assigned instanceof Element) scopes.push(assigned)
        }
      }
      for (const r of Array.from(el.getClientRects())) {
        if (r.width > 0 && r.height > 0) rects.push({ left: r.left, top: r.top, right: r.right, bottom: r.bottom })
      }
    }
  }
  return unionBoxes(rects)
}

function trailingBadgeIndex(top: Element, reach: Box[], boxes: Box[]): { index: number; paint: Box } | null {
  if (isOwnHost(top)) return null
  const paint = unionBoxes(reach)
  if (!paint) return null
  const hitIndices = boxes.map((b, i) => (overlaps(paint, b) ? i : -1)).filter((i) => i >= 0)
  if (hitIndices.length !== 1) return null
  const index = hitIndices[0]
  const b = boxes[index]
  const bw = b.right - b.left
  const bh = b.bottom - b.top
  if (bw < BADGE_MIN_FIELD_W || bh < BADGE_MIN_FIELD_H) return null
  // Union every rendered element rect inside `top` (supports 0x0 wrapper popovers and rejects tiny wrappers holding wide children).
  const raw = rawRectsUnion(top)
  if (!raw) return null
  const rw = raw.right - raw.left
  const rh = raw.bottom - raw.top
  if (rw <= 0 || rh <= 0 || rw > BADGE_MAX_W || rh > BADGE_MAX_H) return null
  if (rw * rh > bw * bh * BADGE_MAX_AREA_SHARE) return null
  const pw = paint.right - paint.left
  const ph = paint.bottom - paint.top
  if (pw <= 0 || ph <= 0 || pw > BADGE_MAX_W || ph > BADGE_MAX_H) return null
  if (pw * ph > bw * bh * BADGE_MAX_AREA_SHARE) return null
  if (raw.left < b.left + bw * BADGE_MIN_RAW_X || raw.right > b.right + 4 || raw.top < b.top - 4 || raw.bottom > b.bottom + 4) return null
  if (paint.left < b.left + bw * BADGE_MIN_PAINT_X || paint.right > b.right + 24 || paint.top < b.top - 24 || paint.bottom > b.bottom + 24) return null
  return { index, paint }
}

/**
 * Full-box sweep across the document when falling back from IOv2: rejects
 * any non-ancestor element that could paint at or above `frame` whose visual
 * reach overlaps any field box while drawing any non-zero ink/veil (closes
 * 5-point pinhole gaps, stacked low-alpha covers, and blurred shadow veils).
 */
function obscuredByPage(frame: Element, boxes: Box[], topList: Element[], adornment?: (el: Element, rect: Box) => boolean): boolean {
  const roots = openRoots(document, MAX_ROOTS)
  if (roots.length >= MAX_ROOTS) return true
  let count = 0
  for (const r of roots) {
    for (const el of Array.from(r.querySelectorAll("*"))) {
      if (++count > MAX_ELEMENTS) return true
      if (el === frame || frame.contains(el) || topList.some((t) => t === el || holds(t, el, false))) continue
      const s = getComputedStyle(el)
      if (s.display === "none" || s.visibility === "hidden" || s.visibility === "collapse") continue
      const z = cssZoom(el)
      if (isOwnHost(el)) {
        const extra = reachOf(s, z)
        if (!Number.isFinite(extra)) return true
        const ownBox = grow(el.getBoundingClientRect(), Math.max(OWN_REACH, extra))
        if (boxes.some((b) => overlaps(ownBox, b))) return true
        continue
      }
      if (holds(el, frame)) {
        for (const p of ["::before", "::after"]) {
          if (pseudoDraws(getComputedStyle(el, p))) return true
        }
        continue
      }
      if (strictlyBefore(el, frame, s)) continue
      const reach = reachOf(s, z)
      if (!Number.isFinite(reach)) return true
      const rects = Array.from(el.getClientRects())
      const hits = rects.some((rect) => (rect.width > 0 || rect.height > 0 || reach > 0) && boxes.some((b) => overlaps(grow(rect, reach), b)))
      if (hits && adornment) {
        // A small host never vouches for its children: the walk checks their
        // rects, shadow trees, overflow, text and pseudo-elements separately.
        for (const r of rects) if (overlaps(grow(r, reach), boxes[0]) && !adornment(el, grow(r, reach))) return true
        const text: Box[] = []
        for (const child of Array.from(el.childNodes)) {
          if (child.nodeType === Node.TEXT_NODE && child.textContent?.trim()) addTextRects(child, textShadowReach(s, z), text)
        }
        if (text.some(r => overlaps(r, boxes[0]) && !adornment(el, r))) return true
      } else if (hits && drawsAnything(el, s, boxes, z)) return true
      for (const p of ["::before", "::after"] as const) {
        const ps = getComputedStyle(el, p)
        if (!pseudoDraws(ps)) continue
        const r = el.getBoundingClientRect()
        // A single in-flow icon glyph in an otherwise empty trailing box.
        if (adornment && !el.childNodes.length && /^"."$/u.test(ps.content) &&
            ps.position === "static" && ps.display === "inline" && !transformed(ps) &&
            ps.margin === "0px" && ps.padding === "0px" && ps.borderWidth === "0px" &&
            s.textIndent === "0px" && s.writingMode === "horizontal-tb" && !reachOf(ps, z) &&
            parseFloat(ps.fontSize) <= Math.min(r.width, r.height) && (!overlaps(grow(r, r.height), boxes[0]) || adornment(el, r))) continue
        const pb = pseudoBox(el, p, s, ps, r, reach, z)
        if (!pb || boxes.some((b) => overlaps(pb, b) && !adornment?.(el, pb))) return true
      }
    }
  }
  return false
}

/** Top-document password preflight only. Chromium's v2 observer treats
 * even one trailing icon as a cover. Require positive evidence for that
 * exception, and audit the whole field, not just a few clear pixels. */
export function clearExceptAdornments(el: HTMLInputElement): boolean {
  if (window !== window.top || !untouched(el)) return false
  const layer = topLayer()
  if (!layer || layer.some(t => t.matches("dialog:modal, :fullscreen") || backdropDraws(t))) return false
  const r = el.getBoundingClientRect()
  if (r.width < 160 || r.height < 24) return false
  const edge = r.right - Math.min(88, r.width / 4)
  let decorated = false
  const allowed = (node: Element, box: Box) => {
    if (node.matches("iframe, frame, object, embed, input, select, textarea")) return false
    const icon = box.left >= edge && box.right <= r.right + 4 && box.right - box.left <= 40 &&
      box.top >= r.top - 4 && box.bottom <= r.bottom + 4 && box.bottom - box.top <= 40
    const label = node instanceof HTMLLabelElement && node.control === el &&
      box.bottom <= r.top + r.height / 4 && box.right - box.left <= r.width / 2
    if (!icon && !label) return false
    if (overlaps(box, r)) decorated = true
    return true
  }
  if (obscuredByPage(el, [r], [], allowed) || !decorated) return false
  const root = el.getRootNode() as Document | ShadowRoot
  return POINTS.every(([fx, fy]) => {
    const x = r.left + (edge - r.left) * fx
    const y = r.top + r.height * fy
    return root.elementFromPoint(x, y) === el && !paintedOver(el, root, x, y, null)
  })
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
  const allowedBadge = new Map<number, Box>()
  for (const t of layer) {
    if (backdropDraws(t)) return false
    const reach = paintReach(t)
    if (!reach) return false
    if (reach.some((r) => boxes.some((b) => overlaps(r, b)))) {
      const badge = trailingBadgeIndex(t, reach, boxes)
      // At most one compact trailing badge per wide field (never allow tiling multiple small covers).
      if (!badge || allowedBadge.has(badge.index)) return false
      allowedBadge.set(badge.index, badge.paint)
    }
  }
  if (obscuredByPage(frame, boxes, layer)) return false
  const root = frame.getRootNode() as Document | ShadowRoot
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i]
    const badge = allowedBadge.get(i)
    for (const [fx, fy] of POINTS) {
      let x = b.left + (b.right - b.left) * fx
      const y = b.top + (b.bottom - b.top) * fy
      if (badge && x >= badge.left && x <= badge.right && y >= badge.top && y <= badge.bottom) {
        // Shift sample just left of the trailing-badge zone so all 5 points still probe unobstructed frame.
        x = b.left + (b.right - b.left) * (BADGE_MIN_PAINT_X - 0.02)
      }
      if (root.elementFromPoint?.(x, y) !== frame || paintedOver(frame, root, x, y, null)) return false
    }
  }
  return true
}