// Where a pick's chip rests on its field, read from the field as the page
// draws it: its height (shorter on a short field, so it never crosses the
// field's border), how far in from the field's right edge it sits (clear of
// a show-password or clear button there), how wide it may get, and whether
// the field is light or dark, so the chip and the hairline read on it.

import { chipHeight } from "../../ui/curtain"
import { isOwnHost, shadowRootOf } from "../shadow"

export type Tone = "light" | "dark"

export interface FieldChip {
  height: number
  /** From the field's right edge to the chip's. */
  end: number
  maxWidth: number
  /** The field's own ground: null when it can't be read (a frame's field). */
  tone: Tone | null
}

/** The chip's place on field `el`, drawn at `r`; `el` null for a frame's field, read only by its box. */
export function fieldChip(el: Element | null, r: { left: number; top: number; width: number; height: number }): FieldChip {
  const height = chipHeight(r.height)
  const inset = (r.height - height) / 2
  const button = el ? endButton(el, r) : null
  const end = button === null ? inset : Math.max(inset, r.left + r.width - button + 4)
  // Room for the field's own text on a wide field; on a narrow one, as wide as fits inside it.
  const maxWidth = Math.max(48, Math.min(r.width - 12 - (end - inset), Math.max(96, r.width * 0.62)))
  return { height, end, maxWidth, tone: el ? toneOf(el) : null }
}

/**
 * The left edge of a small control drawn over the field's right end (an
 * eye, a clear button, a spinner), or null: what the chip moves left of.
 */
export function endButton(el: Element, r: { left: number; top: number; width: number; height: number }): number | null {
  const scope = el.parentElement?.parentElement ?? el.parentElement ?? (el.parentNode instanceof ShadowRoot ? el.parentNode : null)
  if (!scope) return null
  let left: number | null = null
  const candidates = Array.from(scope.querySelectorAll('button, [role="button"], a, svg, img, [aria-label]')).slice(0, 40)
  for (const c of candidates) {
    if (c === el || c.contains(el)) continue
    const b = c.getBoundingClientRect()
    const mid = b.top + b.height / 2
    if (b.width < 6 || b.height < 6 || b.width > 44 || b.height > r.height + 4) continue
    if (mid < r.top || mid > r.top + r.height || b.left < r.left + r.width * 0.55 || b.right > r.left + r.width + 2) continue
    left = left === null ? b.left : Math.min(left, b.left)
  }
  // Also dodge compact trailing overlays painted above the field's right end
  // (for example, another password manager's top-layer or body-mounted badge).
  // Pure geometry, never trusting tag names; skip Deadbolt's own shadow hosts.
  const mid = r.top + r.height / 2
  if (r.width >= 120 && r.height >= 20 && mid >= 0 && mid <= innerHeight && typeof document.elementsFromPoint === "function") {
    let docEl: Element = el
    for (let d = 0; d < 16; d++) {
      const root = docEl.getRootNode()
      if (!(root instanceof ShadowRoot)) break
      docEl = root.host
    }
    const minX = r.left + r.width * 0.55
    const right = r.left + r.width
    const maxH = Math.max(36, r.height + 4)
    const seen = new Set<Element>()
    const consider = (node: Element) => {
      if (seen.has(node)) return
      seen.add(node)
      const b = node.getBoundingClientRect()
      if (b.width < 8 || b.height < 8 || b.width > 64 || b.height > maxH) return
      if (b.left < minX || b.right > right + 6) return
      const cs = getComputedStyle(node)
      if (cs.visibility === "hidden" || parseFloat(cs.opacity) < 0.05) return
      left = left === null ? b.left : Math.min(left, b.left)
    }
    for (const inset of [12, 28, 44, 60, 76, 92]) {
      const x = right - inset
      if (x < minX || x < 0 || x >= innerWidth) continue
      for (const h of document.elementsFromPoint(x, mid)) {
        if (h === docEl || h.contains(docEl)) break
        if (isOwnHost(h)) continue
        consider(h)
        const sr = shadowRootOf(h)
        if (sr && typeof sr.elementsFromPoint === "function") {
          for (const inner of sr.elementsFromPoint(x, mid)) consider(inner)
        }
      }
    }
  }
  return left
}

/** Whether the field's ground (its own, or what shows through it) is light or dark. */
export function toneOf(el: Element): Tone {
  for (let n: Element | null = el; n; n = above(n)) {
    const c = colorOf(getComputedStyle(n).backgroundColor)
    if (c && c.alpha >= 0.5) return darkGround(c) ? "dark" : "light"
  }
  return matchMedia("(prefers-color-scheme: dark)").matches && getComputedStyle(document.documentElement).colorScheme.includes("dark") ? "dark" : "light"
}

/**
 * `n`'s parent, out of a shadow root to its host: a field in a component's
 * shadow tree takes its ground from the page's own boxes around it.
 */
function above(n: Element): Element | null {
  if (n.parentElement) return n.parentElement
  const root = n.getRootNode()
  return root instanceof ShadowRoot ? root.host : null
}

/**
 * A colour as the page computes it, however it wrote it: `rgb()`/`rgba()`,
 * CSS Color 4's `oklch()`/`oklab()` (a page in another colour space computes
 * as itself), and `color(srgb …)` / `color(display-p3 …)`. A wide-gamut
 * colour's channels are read as sRGB's, which is all the chip decides with
 * them: a ground near the split may take the other chip, and nothing else
 * changes.
 */
export interface Color {
  /**
   * How light the colour is, 0 (black) to 1 (white): WCAG relative luminance
   * for the sRGB syntaxes, OKLab L for `oklch()`/`oklab()`.
   */
  light: number
  /** The lightness under which it's a dark ground (see darkGround). */
  split: number
  alpha: number
}

/** OKLab L is perceptual, where relative luminance is not: half its scale is a different grey, so the two split apart. */
const SPLIT = { rgb: 0.4, ok: 0.65 }

/** Whether `c` is a ground for light words: a dark box that a white chip would stand out on. */
export const darkGround = (c: Color) => c.light < c.split

/** The colour `css` names, or null when it isn't one this can read. */
export function colorOf(css: string): Color | null {
  const m = css.match(/^\s*(rgba?|oklch|oklab|color)\((.*)\)\s*$/i)
  if (!m) return null
  const kind = m[1].toLowerCase()
  const at = m[2].indexOf("/")
  const body = at < 0 ? m[2] : m[2].slice(0, at)
  const after = at < 0 ? undefined : m[2].slice(at + 1).trim()
  const args = body.trim().split(/[\s,]+/).filter(Boolean)
  if (kind === "rgb" || kind === "rgba") {
    // The legacy comma form carries its alpha as a fourth argument.
    if (args.length < 3) return null
    const rgb = args.slice(0, 3).map((v) => channel(v, 255))
    if (rgb.some((v) => v === null)) return null
    return { light: luminance(rgb as number[]), split: SPLIT.rgb, alpha: alpha(after ?? args[3]) }
  }
  if (kind === "oklch" || kind === "oklab") {
    const l = channel(args[0], 1)
    if (l === null) return null
    return { light: l, split: SPLIT.ok, alpha: alpha(after) }
  }
  // color(srgb|display-p3 r g b / a)
  const space = (args.shift() ?? "").toLowerCase()
  if (space !== "srgb" && space !== "display-p3") return null
  const rgb = args.slice(0, 3).map((v) => channel(v, 1))
  if (rgb.length < 3 || rgb.some((v) => v === null)) return null
  return { light: luminance((rgb as number[]).map((v) => v * 255)), split: SPLIT.rgb, alpha: alpha(after) }
}

/** A channel at `scale` (255 for sRGB's, 1 for a fraction), a percentage of it taken as such, or null. */
function channel(v: string | undefined, scale: number): number | null {
  if (v === undefined) return null
  const n = v.endsWith("%") ? (Number(v.slice(0, -1)) / 100) * scale : Number(v)
  return Number.isFinite(n) ? Math.min(scale, Math.max(0, n)) : null
}

/** An alpha, a fraction or a percentage of one: 1 when it isn't there or can't be read. */
function alpha(v: string | undefined): number {
  return channel(v, 1) ?? 1
}

const luminance = ([r, g, b]: number[]) => {
  const lin = (v: number) => ((v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}
