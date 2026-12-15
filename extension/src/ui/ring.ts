// The save countdown and a pending pick trace the same tile perimeter.
// While a fill is on the way, the ring is a comet with a
// bright round head and a tail that thins and fades behind it, gliding round
// a faint track at one speed. It follows the tile's own shape: a rounded
// rect concentric with it, a hairline gap out, each corner's radius the
// tile's plus how far out it is. The pill round both is concentric too
// (menu.css .pill: 9px, the tile's 5 plus its 4px inset), so the air on
// either side of the stroke is even round every corner.
//
// When the fill lands, the comet closes immediately from wherever it is (no
// extra minimum-wait delay): a young ring (<12% lap) solidifies cleanly in
// 180 ms; an established comet keeps its entry speed and eases round to meet
// its tail's end in 240–420 ms, turning green, flashing the tile as the check
// pops onto its corner, then breathing out. When the fill doesn't land, the
// tail draws back into the head as it fades.
//
// The path runs round the tile twice and the comet always sits inside it,
// so it never crosses the path's ends: no seam where a lap starts again.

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
/** Comet length below which closing cross-fades straight to a solid green frame. */
const YOUNG_LENGTH = 0.12
const YOUNG_CLOSE_MS = 180
/** Bounded close duration (ms) for an established comet: clamp(600 * gap, 240, 420). */
const CLOSE_MIN_MS = 240
const CLOSE_MAX_MS = 420
/** The whole green frame lighting as the check comes, then breathing out (ms). */
const LIGHT_MS = 420
const FADE_AFTER_MS = 180
const FADE_MS = 340
/** A fill not answered this long after its pill landed shows that it's waiting. */
export const WAITS_MS = 220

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
export function ringIfSlow(tile: HTMLElement, landed: Promise<void>, filled = () => false, delayMs = WAITS_MS): () => Ring | null {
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
  if (delayMs <= 0) {
    tryStart()
  } else {
    void landed.then(() => {
      if (!answered) timer = setTimeout(tryStart, delayMs)
    })
  }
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

/** Clockwise from twelve o'clock. The countdown needs one lap, the comet two for a seamless tail. */
function ringFrame(w: number, h: number, radius: number, laps: 1 | 2) {
  const out = GAP + STROKE / 2
  const pad = GAP + STROKE
  const width = w + 2 * pad
  const height = h + 2 * pad
  const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, fill: "none", stroke: "currentColor", "stroke-width": STROKE })
  svg.style.cssText = `position:absolute;left:${-pad}px;top:${-pad}px;width:${width}px;height:${height}px;overflow:visible`
  // Grow the corner radius as far as the stroke's centre moves out from the tile.
  const x0 = STROKE / 2
  const y0 = STROKE / 2
  const x1 = width - x0
  const y1 = height - y0
  const r = Math.min(radius, w / 2, h / 2) + out
  const box = { x: x0, y: y0, width: x1 - x0, height: y1 - y0, rx: r }
  const a = `A${r} ${r} 0 0 1`
  const lap = `H${x1 - r}${a} ${x1} ${y0 + r}V${y1 - r}${a} ${x1 - r} ${y1}H${x0 + r}${a} ${x0} ${y1 - r}V${y0 + r}${a} ${x0 + r} ${y0}H${width / 2}`
  return { svg, box, d: `M${width / 2} ${y0}${lap.repeat(laps)}` }
}

/** The clockwise gap grows from the top; a full ring has no seam and an empty one no end cap. */
export function countdownRing(size: number, radius: number) {
  const { svg, d } = ringFrame(size, size, radius, 1)
  const track = svgEl("path", { class: "track", d: `${d}Z` })
  const left = svgEl("path", { class: "left", d: `${d}Z`, pathLength: 1 })
  svg.classList.add("offer-ring")
  svg.append(track, left)
  let drawn = 1
  function drain(k: number) {
    if (k === drawn) return
    drawn = k
    left.style.strokeDasharray = k < 1 ? "1" : ""
    left.style.strokeDashoffset = (k - 1).toFixed(4)
    left.style.visibility = k > 0 ? "" : "hidden"
  }
  return { svg, drain }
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

/** From speed `k` (distance per duration) to rest, covering 0 → 1 (a cubic Hermite, monotonic for k ≤ 3). */
const glide = (u: number, k: number) => (u ** 3 - 2 * u ** 2 + u) * k + (3 * u ** 2 - 2 * u ** 3)
const easeOut = (u: number) => 1 - (1 - u) ** 3

/** Duration (ms) for closing a comet with current lap `length`. Exported for deterministic motion tests. */
export const ringCloseMs = (length: number, reduced = false): number => {
  if (reduced || length < YOUNG_LENGTH) return YOUNG_CLOSE_MS
  return Math.round(Math.max(CLOSE_MIN_MS, Math.min(CLOSE_MAX_MS, 600 * (1 - length))))
}

/** Where the comet is: its head (in laps), its length, how far its tail filled in, and optional young-comet layer fade. */
type Comet = { head: number; length: number; fill: number; cometAlpha?: number; fullSolid?: boolean }

/** Starts the ring on `tile` (which must be positioned). */
export function ring(tile: HTMLElement): Ring {
  const reduced = reducedMotion()
  const w = tile.offsetWidth
  const h = tile.offsetHeight
  if (!(w > 0 && h > 0)) return { close: (then) => { if (tile.isConnected) then?.() }, stop: () => {} }
  const r = Number.parseFloat(getComputedStyle(tile).borderTopLeftRadius) || 0
  const wrap = document.createElement("span")
  wrap.className = "ring"
  wrap.setAttribute("aria-hidden", "true")
  const { svg, box, d } = ringFrame(w, h, r, 2)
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
    reduced ? { head: 1, length: 1, fill: 1 } : { head: (t - born) * speed, length: TAIL * easeOut(Math.min(1, Math.max(0, (t - born) / growMs))), fill: 0 }
  const dash = (p: SVGElement, length: number, head: number) => {
    p.setAttribute("stroke-dasharray", `${length.toFixed(5)} 3`)
    p.setAttribute("stroke-dashoffset", (length - head).toFixed(5))
  }
  const draw = (t: number) => {
    const c = at(t)
    const len = Math.min(1, Math.max(0, c.length))
    // Whole laps back, so the tail's end is on the first lap and the head on the path (length ≤ 1).
    const head = c.head - Math.floor(c.head - len)
    const layerScale = c.cometAlpha ?? 1
    layers.forEach((p, i) => {
      dash(p, (len * (i + 1)) / LAYERS, head)
      if (c.cometAlpha !== undefined) p.setAttribute("stroke-opacity", (ALPHAS[i] * layerScale).toFixed(4))
    })
    dash(solid, c.fullSolid ? 1 : len, c.fullSolid ? 1 : head)
    solid.setAttribute("stroke-opacity", c.fill.toFixed(3))
  }
  let raf = 0
  const loop = (t: number) => {
    if (!wrap.isConnected) return
    draw(t)
    raf = requestAnimationFrame(loop)
  }
  draw(born)
  if (!reduced) raf = requestAnimationFrame(loop)
  wrap.animate([{ opacity: 0 }, { opacity: 1 }], { duration: MENU_MOTION.fadeIn, easing: "ease-out" })

  let ended = false
  let closeTimer: ReturnType<typeof setTimeout> | undefined
  let fallback: ReturnType<typeof setTimeout> | undefined
  /** Idempotent: an animation's end, its cancel and the fallback timer may all call it. */
  const remove = () => {
    clearTimeout(closeTimer)
    clearTimeout(fallback)
    cancelAnimationFrame(raf)
    wrap.remove()
  }
  const end = (go: (then?: () => void) => void, then?: () => void) => {
    if (ended) return
    ended = true
    if (wrap.isConnected) go(then)
    else remove()
  }
  return { close: (then) => end(closeNow, then), stop: () => end(stopNow) }

  /**
   * Immediately closes the comet from its current arc length into a full green
   * frame: young rings cross-fade solid in 180 ms; established comets carry
   * their current velocity into a monotonic Hermite glide (240–420 ms).
   */
  function closeNow(then?: () => void) {
    wrap.classList.add("ok")
    const t0 = performance.now()
    const from = at(t0)
    const gap = Math.max(0.001, 1 - from.length)
    const young = !reduced && from.length < YOUNG_LENGTH
    const ms = ringCloseMs(from.length, reduced)
    if (young) {
      at = (t) => {
        const u = easeOut(Math.min(1, Math.max(0, (t - t0) / ms)))
        return { head: from.head, length: from.length, fill: u, cometAlpha: 1 - u, fullSolid: true }
      }
    } else {
      const k = reduced ? 0 : Math.min(3, (speed * ms) / gap)
      at = (t) => {
        const u = Math.min(1, Math.max(0, (t - t0) / ms))
        const s = glide(u, k)
        return { head: from.head + gap * s, length: Math.min(1, from.length + gap * s), fill: easeOut(u) }
      }
    }
    track.animate([{ opacity: 1 }, { opacity: 0 }], { duration: ms, easing: "ease-out", fill: "forwards" })
    closeTimer = setTimeout(() => {
      cancelAnimationFrame(raf)
      if (!wrap.isConnected) return remove()
      at = () => ({ head: from.head + gap, length: 1, fill: 1, cometAlpha: young ? 0 : 1, fullSolid: true })
      draw(t0 + ms)
      then?.()
      if (!reduced) light.animate([{ opacity: 0 }, { opacity: 1, offset: 0.3 }, { opacity: 0 }], { duration: LIGHT_MS, easing: "ease-out" })
      const fade = reduced ? MENU_MOTION.fadeOut : FADE_MS
      const delay = reduced ? 300 : FADE_AFTER_MS
      wrap.animate([{ opacity: 1 }, { opacity: 0 }], { duration: fade, delay, easing: "ease-in-out", fill: "forwards" }).finished.then(remove, remove)
      fallback = setTimeout(remove, delay + fade + 50)
    }, ms)
  }

  /** The tail draws back into the head, which slows to a stop, as the ring fades. */
  function stopNow() {
    const t0 = performance.now()
    const from = at(t0)
    const ms = MENU_MOTION.ringOut * 1000
    const travel = reduced ? 0 : (speed * ms) / 3
    at = (t) => {
      const u = easeOut(Math.min(1, Math.max(0, (t - t0) / ms)))
      return { head: from.head + travel * u, length: from.length * (1 - u), fill: from.fill }
    }
    const fade = reduced ? MENU_MOTION.fadeOut : ms
    wrap.animate([{ opacity: 1 }, { opacity: 0 }], { duration: fade, easing: "ease-out", fill: "forwards" }).finished.then(remove, remove)
    fallback = setTimeout(remove, fade + 50)
  }
}
