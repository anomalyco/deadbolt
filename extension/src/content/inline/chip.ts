// Where a pick's chip rests on its field, read from the field as the page
// draws it: its height (shorter on a short field, so it never crosses the
// field's border), how far in from the field's right edge it sits (clear of
// a show-password or clear button there), how wide it may get, and whether
// the field is light or dark, so the chip and the hairline read on it.

import { CHIP, chipHeight } from "../../ui/curtain"
import { isOwnHost, shadowRootOf } from "../shadow"
import { fieldRadius } from "../sweep"
import { toneOf, type Tone } from "./ground"

export interface FieldChip {
  height: number
  /** Corner of the host clip in viewport px, like height. */
  radius: number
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
  const scale = height / CHIP.height
  const outer = el ? fieldRadius(el, r) : null
  // Keep the usual chip on ordinary inputs. Tighten only at a square end;
  // on a round one share the field's corner centre, up to a full capsule.
  const normal = CHIP.radius * scale
  const radius = outer === null ? normal
    : Math.max(Math.min(normal, (outer + CHIP.padLeft) * scale), outer - inset)
  const button = el ? endButton(el, r) : null
  const end = button === null ? inset : Math.max(inset, r.left + r.width - button + 4)
  // Room for the field's own text on a wide field; on a narrow one, as wide as fits inside it.
  const maxWidth = Math.max(48, Math.min(r.width - 12 - (end - inset), Math.max(96, r.width * 0.62)))
  return { height, radius, end, maxWidth, tone: el ? toneOf(el) : null }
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
