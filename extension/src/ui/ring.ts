// The ring round a picked tile while its fill is on the way: a comet with a
// bright round head and a tail that thins and fades behind it, gliding round
// a faint track at one speed. It follows the tile's own shape: a rounded
// rect concentric with it, a hairline gap out, each corner's radius the
// tile's plus how far out it is. The pill round both is concentric too
// (menu.css .pill: 9px, the tile's 5 plus its 4px inset), so the air on
// either side of the stroke is even round every corner.
//
// When the fill lands, the head eases on round to meet its tail, the tail
// fills in and the ring turns green: a whole green frame, which lights once
// as the check pops onto the tile's corner (its cutout knocks the frame out
// under it) and the tile's ground warms, then breathes out, leaving the
// check alone, as a fill that never waited rests. When the fill doesn't
// land, the tail draws back into the head as it fades.
//
// The path runs round the tile twice and the comet always sits inside it,
// so it never crosses the path's ends: no seam where a lap starts again. One
// loop on one clock draws it, once the pick has landed and the frame has
// nothing else to draw.

import { MENU_MOTION, reducedMotion } from "./motion"

const SVG = "http://www.w3.org/2000/svg"
/** The clear gap between the tile and the stroke, and the stroke's width (CSS px). */
const GAP = 0.75
const STROKE = 1.25
/** The stroke thins to this at the tail's end. */
const TAIL_STROKE = 0.9
/** One lap of the comet, in seconds. */
const LAP = 0.8
/** How much of a lap the tail covers. */
const TAIL = 0.42
/** The layers the comet is drawn in: the shortest is the head, the longest reaches the tail's end. */
const LAYERS = 14
/** How long the head takes to meet its tail once the fill lands (ms). */
const CLOSE_MS = 520
/** The whole green frame lighting as the check comes, then breathing out (ms). */
const LIGHT_MS = 420
const FADE_AFTER_MS = 180
const FADE_MS = 340
/** A fill not answered this long after its pill landed shows that it's waiting. */
const WAITS_MS = 80

export interface Ring {
  /** The fill landed: the comet closes into a green frame, and `then` runs as it's whole (the check comes then). */
  close(then?: () => void): void
  /** It didn't: the tail draws back into the head as the ring fades. */
  stop(): void
}

/**
 * Rings `tile` once it has `landed`, if the answer hasn't come a beat later
 * (and `filled` doesn't say the values are already in): a fast fill never
 * shows a ring at all. Call what it returns as the answer comes: it gives
 * the ring, if one started.
 */
export function ringIfSlow(tile: HTMLElement, landed: Promise<void>, filled = () => false): () => Ring | null {
  let answered = false
  let turning: Ring | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  let observer: ResizeObserver | undefined
  const stopWaiting = () => {
    clearTimeout(timer)
    timer = undefined
    observer?.disconnect()
    observer = undefined
  }
  const tryStart = () => {
    if (answered || turning || filled() || !tile.isConnected) return stopWaiting()
    if (tile.offsetWidth > 0 && tile.offsetHeight > 0) {
      stopWaiting()
      turning = ring(tile)
      return
    }
    if (!observer && typeof ResizeObserver === "function") {
      observer = new ResizeObserver(tryStart)
      observer.observe(tile)
    }
  }
  void landed.then(() => {
    if (!answered) timer = setTimeout(tryStart, WAITS_MS)
  })
  return () => {
    answered = true
    stopWaiting()
    return turning
  }
}

const svgEl = <K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number>) => {
  const e = document.createElementNS(SVG, tag)
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v))
  return e
}

/** Twice round a rounded rect, clockwise from the middle of its top edge. */
function twiceRound(x0: number, y0: number, x1: number, y1: number, r: number): string {
  const a = `A${r} ${r} 0 0 1`
  const lap = `H${x1 - r}${a} ${x1} ${y0 + r}V${y1 - r}${a} ${x1 - r} ${y1}H${x0 + r}${a} ${x0} ${y1 - r}V${y0 + r}${a} ${x0 + r} ${y0}H${(x0 + x1) / 2}`
  return `M${(x0 + x1) / 2} ${y0}${lap}${lap}`
}

/**
 * How opaque each layer is (head first). Where layers j…n−1 overlap, the
 * comet is 1 − Π(1 − aᵢ) bright; these make that `shape(j / n)`, from 1 at
 * the head down to nothing past the tail's end.
 */
function layerAlphas(n: number, shape: (x: number) => number): number[] {
  const c = (j: number) => (j >= n ? 0 : shape(j / n))
  return Array.from({ length: n }, (_, j) => (j === 0 ? 1 : Math.min(1, Math.max(0, 1 - (1 - c(j)) / (1 - c(j + 1))))))
}
const ALPHAS = layerAlphas(LAYERS, (x) => (1 - x) ** 1.25)

/** From speed `k` (distance per duration) to rest, covering 0 → 1 (a cubic Hermite). */
const glide = (u: number, k: number) => (u ** 3 - 2 * u ** 2 + u) * k + (3 * u ** 2 - 2 * u ** 3)
const easeOut = (u: number) => 1 - (1 - u) ** 3

/** Where the comet is: its head (in laps), its length, and how far its tail has filled in. */
type Comet = { head: number; length: number; fill: number }

/** Starts the ring on `tile` (which must be positioned). */
export function ring(tile: HTMLElement): Ring {
  const reduced = reducedMotion()
  const w = tile.offsetWidth
  const h = tile.offsetHeight
  if (!(w > 0 && h > 0)) return { close: (then) => { if (tile.isConnected) then?.() }, stop: () => {} }
  const r = Number.parseFloat(getComputedStyle(tile).borderTopLeftRadius) || 0
  // The stroke's centre line: out by the gap and half the stroke, its corners' radius grown by as much.
  const out = GAP + STROKE / 2
  const pad = GAP + STROKE
  const wrap = document.createElement("span")
  wrap.className = "ring"
  wrap.setAttribute("aria-hidden", "true")
  const svg = svgEl("svg", { viewBox: `0 0 ${w + 2 * pad} ${h + 2 * pad}`, fill: "none", stroke: "currentColor" })
  // Sized here (the tile's own `svg` rules would size it otherwise) and
  // placed in the tile's own layout px, so it stays concentric with it at any
  // pixel ratio and on a pill drawn scaled on a short field.
  svg.style.cssText = `position:absolute;left:${-pad}px;top:${-pad}px;width:${w + 2 * pad}px;height:${h + 2 * pad}px;overflow:visible`
  const bw = w + 2 * out
  const bh = h + 2 * out
  const box = { x: pad - out, y: pad - out, width: bw, height: bh, rx: Math.min(r + out, bw / 2, bh / 2), "stroke-width": STROKE }
  const d = twiceRound(box.x, box.y, box.x + box.width, box.y + box.height, box.rx)
  const track = svgEl("rect", { ...box, class: "ring-track" })
  const comet = svgEl("g", { class: "ring-comet" })
  const layers = ALPHAS.map((a, i) =>
    svgEl("path", { d, pathLength: 2, "stroke-opacity": a, "stroke-width": STROKE - ((STROKE - TAIL_STROKE) * i) / (LAYERS - 1), "stroke-linecap": i === 0 ? "round" : "butt" }),
  )
  // Over the comet, as long and solid: fills its tail in as it closes.
  const solid = svgEl("path", { d, pathLength: 2, "stroke-width": STROKE, "stroke-opacity": 0, "stroke-linecap": "round" })
  const light = svgEl("rect", { ...box, class: "ring-light", opacity: 0 })
  comet.append(...layers, solid)
  svg.append(track, comet, light)
  wrap.append(svg)
  tile.append(wrap)

  const born = performance.now()
  const speed = 1 / (LAP * 1000)
  const growMs = MENU_MOTION.ringIn * 1000
  let at = (t: number): Comet =>
    reduced ? { head: 1, length: 1, fill: 1 } : { head: (t - born) * speed, length: TAIL * easeOut(Math.min(1, (t - born) / growMs)), fill: 0 }
  const dash = (p: SVGElement, length: number, head: number) => {
    p.setAttribute("stroke-dasharray", `${length.toFixed(5)} 3`)
    p.setAttribute("stroke-dashoffset", (length - head).toFixed(5))
  }
  const draw = (t: number) => {
    const c = at(t)
    // Whole laps back, so the tail's end is on the first lap and the head on the path (length ≤ 1).
    const head = c.head - Math.floor(c.head - c.length)
    layers.forEach((p, i) => dash(p, (c.length * (i + 1)) / LAYERS, head))
    dash(solid, c.length, head)
    solid.setAttribute("stroke-opacity", c.fill.toFixed(3))
  }
  let raf = 0
  const loop = (t: number) => {
    // Taken off the page with its tile (a pill gone, a menu closed): nothing left to draw.
    if (!wrap.isConnected) return
    draw(t)
    raf = requestAnimationFrame(loop)
  }
  draw(born)
  if (reduced) comet.animate([{ opacity: 0.35 }, { opacity: 0.8 }], { duration: 900, direction: "alternate", iterations: Infinity, easing: "ease-in-out" })
  else raf = requestAnimationFrame(loop)
  wrap.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 180, easing: "ease-out" })

  // A fill that lands at once still lets the comet come in first, so the
  // ring reads as a beat of its own instead of flashing straight to its end.
  const after = (go: () => void) => {
    const wait = born + growMs - performance.now()
    if (wait > 0) setTimeout(go, wait)
    else go()
  }
  let ended = false
  const end = (go: (then?: () => void) => void, then?: () => void) => {
    if (ended) return
    ended = true
    after(() => (wrap.isConnected ? go(then) : remove()))
  }
  let fallback: ReturnType<typeof setTimeout> | undefined
  /** Idempotent: an animation's end, its cancel and the fallback timer may all call it. */
  const remove = () => {
    clearTimeout(fallback)
    cancelAnimationFrame(raf)
    wrap.remove()
  }
  return { close: (then) => end(closeNow, then), stop: () => end(stopNow) }

  /**
   * The head carries on at its speed and eases to rest on its tail's end,
   * which holds still; the tail fills in behind it as it all turns green.
   * Whole, the frame lights as the check comes, and goes.
   */
  function closeNow(then?: () => void) {
    wrap.classList.add("ok")
    const t0 = performance.now()
    const from = at(t0)
    const gap = 1 - from.length
    const ms = reduced ? 180 : CLOSE_MS
    const k = reduced ? 0 : (speed * ms) / gap
    at = (t) => {
      const u = Math.min(1, (t - t0) / ms)
      const s = glide(u, k)
      return { head: from.head + gap * s, length: from.length + gap * s, fill: easeOut(u) }
    }
    if (reduced) for (const a of comet.getAnimations()) a.cancel()
    track.animate([{ opacity: 1 }, { opacity: 0 }], { duration: ms, easing: "ease-out", fill: "forwards" })
    setTimeout(() => {
      cancelAnimationFrame(raf)
      if (!wrap.isConnected) return remove()
      at = () => ({ head: from.head + gap, length: 1, fill: 1 })
      draw(t0 + ms)
      then?.()
      flashTile()
      if (!reduced) light.animate([{ opacity: 0 }, { opacity: 1, offset: 0.3 }, { opacity: 0 }], { duration: LIGHT_MS, easing: "ease-out" })
      const fade = reduced ? 180 : FADE_MS
      const delay = reduced ? 300 : FADE_AFTER_MS
      wrap.animate([{ opacity: 1 }, { opacity: 0 }], { duration: fade, delay, easing: "ease-in-out", fill: "forwards" }).finished.then(remove, remove)
      fallback = setTimeout(remove, delay + fade + 50)
    }, ms)
  }

  /** The tile's ground warms green and cools; it keeps its logo. */
  function flashTile() {
    const ground = getComputedStyle(tile).backgroundColor
    tile.animate(
      [{ backgroundColor: ground }, { backgroundColor: "color-mix(in srgb, var(--text-success) 30%, transparent)", offset: 0.25 }, { backgroundColor: ground }],
      { duration: MENU_MOTION.ringFlash * 1000, easing: "ease-out" },
    )
  }

  /** The tail draws back into the head, which slows to a stop, as the ring fades. */
  function stopNow() {
    const t0 = performance.now()
    const from = at(t0)
    const ms = MENU_MOTION.ringOut * 1000
    // At its speed, easing out (a cubic's starting slope is 3), it goes a third as far as it would have.
    const travel = reduced ? 0 : (speed * ms) / 3
    at = (t) => {
      const u = easeOut(Math.min(1, (t - t0) / ms))
      return { head: from.head + travel * u, length: from.length * (1 - u), fill: from.fill }
    }
    if (reduced) for (const a of comet.getAnimations()) a.cancel()
    const fade = reduced ? 180 : ms
    wrap.animate([{ opacity: 1 }, { opacity: 0 }], { duration: fade, easing: "ease-out", fill: "forwards" }).finished.then(remove, remove)
    // A document that never runs the fade to its end (hidden, or its animations paused) still loses the ring.
    fallback = setTimeout(remove, fade + 50)
  }
}