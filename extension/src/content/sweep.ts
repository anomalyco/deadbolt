// The filled fields' answer to a pick: a green hairline runs once along each
// one's edge, and goes. Drawn by Deadbolt on its own element per field (a
// closed shadow root, transparent, letting every click and hit test through:
// nothing of the page changes, and no check of the page counts it as a
// cover), following the field as the page lays out.
//
// Only round a field that draws a box: one with no border and no ground of
// its own (an underline, or a bare input inside the site's own wrapper) gets
// none, so no box appears where the site has none. The chip on the field
// says it filled either way. The line's corners are the field's own, and its
// green the one that reads on the field's ground.

import { reducedMotion } from "../ui/motion"
import { colorOf, toneOf } from "./inline/chip"
import { hostTag, important, modalAround, unzoom } from "./inline/dom"
import { markOwnHost } from "./shadow"

/** How long the light takes along the field. */
const SWEEP_MS = 640
const REDUCED_MS = 360

const ease = (t: number) => 1 - Math.pow(1 - t, 3)

/** A hairline sweep along each of `fields` that shows and draws a box. */
export function sweep(fields: Element[]) {
  for (const el of fields) if (el.isConnected && boxed(el)) one(el)
}

/** Whether the field draws a box of its own: a border all round, or a ground that shows. */
export function boxed(el: Element): boolean {
  const s = getComputedStyle(el)
  const width = (side: string) => (s.getPropertyValue(`border-${side}-style`) === "none" ? 0 : parseFloat(s.getPropertyValue(`border-${side}-width`)) || 0)
  const sides = ["top", "right", "bottom", "left"].map(width)
  if (sides.every((w) => w > 0)) return true
  const alpha = colorOf(s.backgroundColor)?.alpha ?? 0
  return alpha >= 0.1 && sides.filter((w) => w > 0).length !== 1
}

function one(el: Element) {
  const first = el.getBoundingClientRect()
  if (first.width < 2 || first.height < 2 || first.bottom < 0 || first.top > innerHeight) return
  const color = toneOf(el) === "dark" ? "#6bd586" : "#167a3b"
  const radius = Math.min(parseFloat(getComputedStyle(el).borderTopLeftRadius) || 0, first.height / 2)
  // A custom element of its own, as the menu's host is: the page has no rule for a name it can't know.
  const host = document.createElement(hostTag())
  markOwnHost(host)
  const root = host.attachShadow({ mode: "closed" })
  const line = document.createElement("div")
  // A 1px ring inside the field's edge: a box with its middle masked out.
  line.style.cssText = `position:fixed;box-sizing:border-box;padding:1px;border-radius:${radius}px;pointer-events:none;-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);`
  root.append(line)
  ;(modalAround(el) ?? document.documentElement).append(host)
  // Fixed, but the page's CSS zoom scales what's fixed too: undo the zoom over
  // the host, so the box written here each frame, in viewport pixels, lands
  // where the field is (see unzoom).
  host.style.cssText = important({ all: "initial", position: "fixed", left: "0", top: "0", width: "0", height: "0", display: "block", background: "transparent", "pointer-events": "none", "z-index": "2147483647", zoom: String(unzoom(host)) })
  const reduced = reducedMotion()
  const duration = reduced ? REDUCED_MS : SWEEP_MS
  const start = performance.now()
  const step = (now: number) => {
    const t = Math.min(1, (now - start) / duration)
    if (!host.isConnected || !el.isConnected || t >= 1) return host.remove()
    const r = el.getBoundingClientRect()
    // Gone to nothing (the page hid it, or collapsed it as it filled): no line to draw, and none to leave behind.
    if (r.width < 2 || r.height < 2) {
      host.remove()
      return
    }
    Object.assign(line.style, { left: `${r.left}px`, top: `${r.top}px`, width: `${r.width}px`, height: `${r.height}px` })
    if (reduced) {
      // No travel: the whole edge lights and fades.
      line.style.background = color
      line.style.opacity = String(Math.sin(Math.PI * t) * 0.9)
    } else {
      const at = -30 + 160 * ease(t)
      line.style.background = `linear-gradient(90deg, transparent ${at - 30}%, ${color} ${at}%, transparent ${at + 30}%)`
      line.style.opacity = String(t < 0.85 ? 1 : (1 - t) / 0.15)
    }
    requestAnimationFrame(step)
  }
  step(start)
}
