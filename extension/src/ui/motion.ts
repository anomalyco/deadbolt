// Motion for the extension's own pages and the in-page surface, after
// Anomaly's UI rules: springs given as duration / bounce with bounce 0, that
// retarget from where they are instead of restarting, and a short fade in
// place of travel when the system asks for reduced motion.
//
// Two forms of the same spring: `springEasing` is a CSS linear() curve for
// WAAPI (element.animate), and `Spring` is a numeric value stepped every
// frame, for geometry that follows a moving target and carries its speed
// when the target changes.

/** ω for a spring that settles in `duration` seconds (ω = 2π / duration, ζ = 1 − bounce). */
const omega = (duration: number) => (2 * Math.PI) / duration

/** How far a critically damped spring has gone at time t (0 → 1). */
const progress = (w: number, t: number) => 1 - (1 + w * t) * Math.exp(-w * t)

/**
 * A spring as WAAPI timing: a linear() easing sampled from the spring's
 * curve and how long to run it. The curve runs a little past `duration`, so
 * the last step that snaps to 1 is too small to see.
 */
export function spring(duration: number, bounce = 0): { easing: string; duration: number } {
  void bounce // product UI uses bounce 0; the curve below is the critically damped one.
  const w = omega(duration)
  const total = duration * 1.15
  const points: string[] = []
  const steps = 24
  for (let i = 0; i <= steps; i++) {
    const t = (total * i) / steps
    points.push((i === steps ? 1 : progress(w, t)).toFixed(4))
  }
  return { easing: `linear(${points.join(", ")})`, duration: Math.round(total * 1000) }
}

/**
 * The inline menu's springs, in seconds (bounce 0), by what moves: the list
 * (menu.ts) and the frame around it (content/inline.ts). Labels morph as
 * everywhere else (morphLabel). What the user moves, the highlight under a key
 * or the pointer, moves at once and isn't here.
 */
export const MENU_MOTION = {
  /** The list growing in under its field. */
  open: 0.25,
  /** The save offer and the corner offer sliding in from the corner. */
  openCorner: 0.24,
  /** Rows sliding into the gap a row left as the list narrows, and the highlight riding on its row. */
  reflow: 0.4,
  /** A row that stops matching fading where it is. */
  rowOut: 0.25,
  /** A row that matches again coming back. */
  rowIn: 0.3,
  /** What doesn't go into the pill fading where it is, as the list folds. */
  foldOut: 0.25,
  /** The Save mark and label travelling into the pill when the frame's springs never came (they go with them otherwise). */
  foldIn: 0.38,
  /** The ring round a picked avatar coming in, its comet's tail growing as it turns (ui/ring.ts). */
  ringIn: 0.45,
  /** The ring going when the fill doesn't land: the tail draws back into the head as it fades. */
  ringOut: 0.3,
  /** The tile's ground flashing green and cooling as the ring closes. */
  ringFlash: 0.9,
  /** The frame springing to a new mode's place, size and corners. */
  frameMode: 0.38,
  /** The frame springing to a new size in the same mode, and the offer's corners. */
  frameSize: 0.37,
  /** The surface going, in place. */
  leave: 0.25,
  /** A saved login's surface going toward the toolbar button. */
  leaveTravel: 0.5,
}

/** The fade that stands in for travel, scale and blur when motion is reduced. */
export const REDUCED_FADE = { easing: "ease-out", duration: 180 }

export const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches

/** Timing for a spring, or the reduced fade. */
export const timing = (duration: number): { easing: string; duration: number } => (reducedMotion() ? REDUCED_FADE : spring(duration))

/**
 * Animates `el` to `to` from wherever it is now: running animations are
 * read where they are (computed style), committed, and cancelled, so a
 * reversal carries on from the current state rather than jumping back. With
 * reduced motion only opacity moves; other properties land at once.
 */
export function animateTo(el: HTMLElement, to: Keyframe, duration: number, options: { from?: Keyframe; fill?: boolean } = {}): Animation | null {
  if (typeof el.animate !== "function") {
    Object.assign(el.style, to)
    return null
  }
  const reduced = reducedMotion()
  const props = Object.keys(to).filter((k) => k !== "offset" && k !== "easing" && k !== "composite")
  const style = getComputedStyle(el)
  const from: Keyframe = {}
  for (const p of props) from[p] = options.from?.[p] ?? (style as unknown as Record<string, string>)[p]
  for (const a of el.getAnimations()) {
    a.commitStyles?.()
    a.cancel()
  }
  const target: Keyframe = { ...to }
  if (reduced) {
    for (const p of props) {
      if (p === "opacity") continue
      ;(el.style as unknown as Record<string, unknown>)[p] = to[p]
      delete from[p]
      delete target[p]
    }
    if (!("opacity" in target)) return null
  }
  const anim = el.animate([from, target], { ...timing(duration), fill: "forwards" })
  // Land on the final style and let go of the animation, so nothing is left
  // transformed or translucent (the visibility guard refuses both).
  anim.finished.then(
    () => {
      Object.assign(el.style, options.fill === false ? {} : stringify(target))
      anim.cancel()
    },
    () => {},
  )
  return anim
}

const stringify = (k: Keyframe) => Object.fromEntries(Object.entries(k).map(([p, v]) => [p, String(v)]))

export interface SpringState {
  x: number
  v: number
  w: number
}

/** The frame being drawn, in ms since the epoch, while inFrame runs. */
let drawing: number | null = null

/**
 * Milliseconds since the epoch, comparable between documents. Inside
 * inFrame it's the frame's own instant, so two documents that move one
 * picture between them (the host and the pill inside it) read their springs
 * at the same moment, not whenever each one's turn in the frame came: off
 * by a millisecond, a fast fold put the pill a pixel either way, a jiggle.
 */
export const epochNow = () => drawing ?? performance.timeOrigin + performance.now()

/**
 * `v` CSS pixels, on the screen's pixel grid. The host's box and the pill's
 * offset inside it are both put on it, so the frame's edge (which the
 * browser snaps to whole device pixels anyway) and the pill's counter-move
 * cancel exactly, instead of each rounding its own way.
 */
export const devicePx = (v: number) => Math.round(v * devicePixelRatio) / devicePixelRatio

type Edges<T> = { left: T; top: T; width: T; height: T }
/** `box` moved by springs `by`, its edges and the offsets alike on the pixel grid (content/inline.ts position), so a pill (ui/pill-frame.ts placePill) can undo the same numbers. */
export function gridBox(box: Edges<number>, by: Edges<{ value: number }>): Edges<number> {
  const left = devicePx(box.left)
  const top = devicePx(box.top)
  return {
    left: left + devicePx(by.left.value),
    top: top + devicePx(by.top.value),
    width: Math.max(1, devicePx(box.left + box.width) - left + devicePx(by.width.value)),
    height: Math.max(1, devicePx(box.top + box.height) - top + devicePx(by.height.value)),
  }
}

/** Runs `go` for the frame at `time` (a requestAnimationFrame time), reading epochNow as that frame's instant. */
export function inFrame(time: number, go: () => void) {
  drawing = performance.timeOrigin + time
  try {
    go()
  } finally {
    drawing = null
  }
}

/**
 * A number that springs toward a target, stepped once per frame. Changing
 * the target mid-flight keeps the current value and speed (critically damped:
 * x(t) = (x₀ + (v₀ + ωx₀)t)·e^(−ωt), with x the distance to the target).
 */
export class Spring {
  private x0 = 0
  private v0 = 0
  private start = 0
  private w: number
  target: number

  constructor(
    value: number,
    duration = 0.3,
    private now: () => number = () => performance.now(),
  ) {
    this.target = value
    this.w = omega(duration)
  }

  /** Where it is now, and how fast it's going (units per second). */
  private state(): { x: number; v: number } {
    const t = (this.now() - this.start) / 1000
    const b = this.v0 + this.w * this.x0
    const e = Math.exp(-this.w * t)
    return { x: (this.x0 + b * t) * e, v: (b - this.w * (this.x0 + b * t)) * e }
  }

  get value(): number {
    return this.target + this.state().x
  }

  get done(): boolean {
    const { x, v } = this.state()
    return Math.abs(x) < 0.25 && Math.abs(v) < 2
  }

  /** Spring to `target` from where it is now, keeping its speed. `duration` changes how quickly. */
  to(target: number, duration?: number) {
    const { x, v } = this.state()
    const current = this.target + x
    if (duration) this.w = omega(duration)
    if (reducedMotion()) return this.jump(target)
    this.target = target
    this.x0 = current - target
    this.v0 = v
    this.start = this.now()
  }

  /** Move the value by `by` at once, keeping its speed, and spring from there. */
  shift(by: number, duration?: number) {
    if (reducedMotion()) return this.jump(this.target)
    const { x, v } = this.state()
    if (duration) this.w = omega(duration)
    this.x0 = x + by
    this.v0 = v
    this.start = this.now()
  }

  /** Where it is now relative to its target, its speed, and its ω: enough for another document to carry on the same motion. */
  snapshot(): SpringState {
    const { x, v } = this.state()
    return { x, v, w: this.w }
  }

  /**
   * The same motion, from a snapshot another document took at `at` (ms since
   * the epoch), stepped by this document's clock: the surface frame follows
   * the host's springs without a message per frame.
   */
  static resume(state: SpringState, at: number, clock: () => number = epochNow): Spring {
    const s = new Spring(0, 1, clock)
    s.x0 = state.x
    s.v0 = state.v
    s.w = state.w
    s.start = at
    return s
  }

  /** Land on `value` now, at rest. */
  jump(value: number) {
    this.target = value
    this.x0 = 0
    this.v0 = 0
    this.start = this.now()
  }
}

/** A label's text morph, in seconds: what goes is gone in its first quarter, before anything new shows. */
const MORPH = 0.38
const MORPH_OUT_MS = 95
/** A growing label's old letters take a little longer, so its width is most of the way there before new ones show. */
const MORPH_OUT_GROWING_MS = 133
/** How long a shrinking pill's frame waits for its label: the old letters are gone by then, so the frame's edge never cuts one. */
export const SHRINK_WAITS_MS = MORPH_OUT_MS
/** How far past a growing label's edge new letters show, fading: its width catches up under them. */
const FEATHER = 6

const segmenter = typeof Intl.Segmenter === "function" ? new Intl.Segmenter(undefined, { granularity: "grapheme" }) : null
const graphemes = (s: string): string[] => (segmenter ? Array.from(segmenter.segment(s), (g) => g.segment) : Array.from(s))
/** Hebrew, Arabic, Syriac, Thaana, N'Ko and their presentation forms: right to left, and joined letters reshape when split. */
const RTL_OR_JOINED = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]/

/** A stretch of a morph: letters that stay (`keep`), come (`in`) or go (`out`), by index into the old and new letters. */
export interface MorphRun {
  kind: "keep" | "in" | "out"
  from: number
  to: number
  n: number
}

/**
 * How one text becomes another: the longest run of letters both share stay,
 * each gap between them goes and comes. Lone shared letters don't count
 * (they'd fly across the word), and words that share less than three, or
 * swap six letters or more at once, change whole.
 */
export function morphPlan(a: string[], b: string[]): { whole: boolean; runs: MorphRun[] } {
  const n = a.length
  const m = b.length
  const lcs = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1))
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!)
  const kept: MorphRun[] = []
  for (let i = 0, j = 0; i < n && j < m; ) {
    if (a[i] === b[j]) {
      const last = kept.at(-1)
      if (last && last.from + last.n === i && last.to + last.n === j) last.n++
      else kept.push({ kind: "keep", from: i, to: j, n: 1 })
      i++
      j++
    } else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) i++
    else j++
  }
  const keep = kept.filter((r) => r.n >= 2)
  const runs: MorphRun[] = []
  let i = 0
  let j = 0
  for (const k of [...keep, { kind: "keep" as const, from: n, to: m, n: 0 }]) {
    if (k.from > i) runs.push({ kind: "out", from: i, to: j, n: k.from - i })
    if (k.to > j) runs.push({ kind: "in", from: k.from, to: j, n: k.to - j })
    if (k.n) runs.push(k)
    i = k.from + k.n
    j = k.to + k.n
  }
  const same = keep.reduce((t, r) => t + r.n, 0)
  const whole = same < 3 || runs.some((r) => r.kind !== "keep" && r.n >= 6)
  if (!whole) return { whole, runs }
  return { whole, runs: [...(n ? [{ kind: "out" as const, from: 0, to: 0, n }] : []), ...(m ? [{ kind: "in" as const, from: 0, to: 0, n: m }] : [])] }
}

/** Letters as drawn: where each starts, in the label's layout px, and how they show. */
interface Piece {
  span: HTMLElement | null
  from: number
  n: number
  /** Each letter's left edge, and the last one's right. */
  xs: number[]
  opacity: number
  scale: number
  width?: number
}

interface Morph {
  pieces: Piece[]
  exits: Set<HTMLElement>
  /** It changes whole: an interruption carries on that way. */
  whole: boolean
}

const morphs = new WeakMap<HTMLElement, Morph>()

/**
 * Each letter's left edge in `node`, and the last one's right, from `box`'s
 * left in layout px; the rightmost edge any letter reaches; and whether the
 * text can only change whole: it wraps, runs right to left anywhere, or has
 * letters that join (split into spans, they'd lose their joined shapes).
 */
function measure(node: Text, gs: string[], box: DOMRect, k: number): { xs: number[]; right: number; whole: boolean } {
  const range = document.createRange()
  const xs: number[] = []
  let off = 0
  let top: number | null = null
  let whole = RTL_OR_JOINED.test(node.data)
  let last = 0
  let right = 0
  for (const g of gs) {
    range.setStart(node, off)
    range.setEnd(node, off + g.length)
    const r = range.getBoundingClientRect()
    const x = (r.left - box.left) / k
    if (xs.length && x < xs.at(-1)! - 0.5) whole = true
    xs.push(x)
    last = (r.right - box.left) / k
    right = Math.max(right, last)
    top ??= r.top
    if (Math.abs(r.top - top) > 2) whole = true
    off += g.length
  }
  xs.push(last)
  return { xs, right, whole }
}

/** The morph under way, if any, ends where it was going: the label is its text again. */
export function endMorph(el: HTMLElement) {
  if (morphs.has(el)) rest(el, el.dataset.text ?? el.textContent ?? "")
}

function rest(el: HTMLElement, text: string) {
  // Its width animation too: ended early, the label is its new text's own width.
  if (typeof el.getAnimations === "function") for (const a of el.getAnimations()) a.cancel()
  el.style.width = ""
  morphs.delete(el)
  delete el.dataset.morph
  el.textContent = text
}

/**
 * Morphs a label to new text, after Torph: letters both texts share stay
 * and glide to their new place, letters that go fade and shrink a little in
 * the first quarter of the morph, and only then do new ones fade and grow
 * in, so old and new never show in the same place at once. Nothing slides
 * up or down and no edge cuts a letter: old letters are gone before a
 * shrinking label's width moves, and new ones past a growing label's edge
 * fade there. At rest the label is its plain text; while it moves, a
 * transparent copy of the new text lays it out and is what a screen reader
 * reads. `el` holds the label and nothing else.
 */
export function morphLabel(el: HTMLElement, text: string) {
  const current = el.dataset.text ?? el.textContent ?? ""
  if (current === text) return
  el.dataset.text = text
  if (typeof el.animate !== "function" || !el.isConnected || typeof document.createRange !== "function") return rest(el, text)
  const reduced = reducedMotion()
  const a = graphemes(current)
  const b = graphemes(text)
  const box = el.getBoundingClientRect()
  // Drawn px per layout px: a chip on a short field is drawn scaled.
  const k = box.width / el.offsetWidth || 1
  const was = morphs.get(el)
  // Where the old letters are now: mid-morph, as they're drawn this frame.
  let pieces: Piece[]
  let whole = was?.whole ?? false
  if (was) {
    pieces = was.pieces.map((p) => {
      const r = p.span!.getBoundingClientRect()
      const width = p.span!.offsetWidth
      const scale = r.width / (width * k) || 1
      const x = (r.left - box.left) / k
      return { span: null, from: p.from, n: p.n, xs: p.xs.map((o) => x + (o - p.xs[0]!) * scale), opacity: Number(getComputedStyle(p.span!).opacity), scale, width: width || undefined }
    })
    for (const p of was.pieces) for (const anim of p.span!.getAnimations()) anim.cancel()
  } else {
    if (!(el.childNodes.length === 1 && el.firstChild instanceof Text)) el.textContent = current
    const old = el.firstChild instanceof Text ? measure(el.firstChild, a, box, k) : { xs: [0], right: 0, whole: false }
    whole = old.whole || old.right > el.clientWidth + 0.5
    pieces = [{ span: null, from: 0, n: a.length, xs: old.xs, opacity: 1, scale: 1 }]
  }
  const oldWidth = box.width / k
  for (const anim of el.getAnimations()) anim.cancel()
  el.style.width = ""
  const { whiteSpace } = getComputedStyle(el)
  const span = (cls: string, t: string) => {
    const s = document.createElement("span")
    s.className = cls
    s.textContent = t
    s.setAttribute("aria-hidden", "true")
    return s
  }
  const ghost = span("morph-ghost", text)
  ghost.removeAttribute("aria-hidden")
  const layer = span("morph-layer", "")
  const exits = new Set([...(was?.exits ?? [])].filter((x) => x.isConnected))
  el.dataset.morph = ""
  el.replaceChildren(ghost, layer, ...exits)
  const after = el.getBoundingClientRect()
  const fresh = measure(ghost.firstChild as Text, b, after, k)
  const newWidth = after.width / k
  // A label that wraps, runs right to left, joins its letters or ends in an ellipsis, before or after, changes whole.
  if (fresh.whole || fresh.right > newWidth + 0.5) whole = true
  const plan = morphPlan(whole ? [] : a, whole ? [] : b)
  whole ||= plan.whole
  const runs: MorphRun[] = whole
    ? [...(a.length ? [{ kind: "out" as const, from: 0, to: 0, n: a.length }] : []), ...(b.length ? [{ kind: "in" as const, from: 0, to: 0, n: b.length }] : [])]
    : plan.runs
  // A whole word lays out as the label does: its width, wrap and ellipsis.
  const asLabel = (s: HTMLElement, width: number) => {
    Object.assign(s.style, { width: `${width}px`, whiteSpace: whiteSpace })
    if (s.scrollWidth > width + 1) Object.assign(s.style, { overflow: "clip visible", textOverflow: "ellipsis" })
  }
  // An old stretch cut where the pieces it was drawn in meet.
  const cut = (from: number, n: number) =>
    pieces.flatMap((p) => {
      const lo = Math.max(from, p.from)
      const hi = Math.min(from + n, p.from + p.n)
      return hi > lo ? [{ p, lo, hi }] : []
    })
  const out = reduced ? REDUCED_FADE.duration / 2 : newWidth > oldWidth + 0.5 ? MORPH_OUT_GROWING_MS : MORPH_OUT_MS
  const glide = reduced ? REDUCED_FADE : spring(MORPH)
  const anims: Animation[] = []
  const next: Piece[] = []
  // Scaled about its centre, a span's drawn left is this far right of its layout left.
  const inset = (s: HTMLElement, scale: number) => (s.offsetWidth * (1 - scale)) / 2
  for (const run of runs) {
    if (run.kind === "out") {
      for (const { p, lo, hi } of cut(run.from, run.n)) {
        const s = span("morph-out", a.slice(lo, hi).join(""))
        el.append(s)
        const wholeOut = whole && (!was || was.whole)
        if (wholeOut) asLabel(s, p.width ?? oldWidth)
        // A whole word laid out as the label was starts at its left edge, whichever way it runs.
        s.style.left = `${wholeOut ? 0 : p.xs[lo - p.from]! - inset(s, p.scale)}px`
        const shrink = reduced ? {} : { scale: String(p.scale * (whole ? 0.92 : 0.94)) }
        const anim = s.animate([{ opacity: p.opacity, ...(reduced ? {} : { scale: String(p.scale) }) }, { opacity: 0, ...shrink }], { duration: out, easing: "linear", fill: "forwards" })
        anim.finished.then(() => (s.remove(), exits.delete(s)), () => {})
        exits.add(s)
        anims.push(anim)
      }
    } else if (run.kind === "keep") {
      let j = run.to
      for (const { p, lo, hi } of cut(run.from, run.n)) {
        const n = hi - lo
        const s = span("morph-run", b.slice(j, j + n).join(""))
        layer.append(s)
        s.style.left = `${fresh.xs[j]}px`
        const dx = p.xs[lo - p.from]! - fresh.xs[j]! - inset(s, p.scale)
        if (Math.abs(dx) > 0.01 || p.opacity < 1 || p.scale !== 1) {
          const from = reduced ? { opacity: p.opacity } : { translate: `${dx}px 0`, opacity: p.opacity, scale: String(p.scale) }
          const to = reduced ? { opacity: 1 } : { translate: "0px 0", opacity: 1, scale: "1" }
          anims.push(s.animate([from, to], glide))
        }
        next.push({ span: s, from: j, n, xs: fresh.xs.slice(j, j + n + 1), opacity: 1, scale: 1 })
        j += n
      }
    } else {
      const s = span("morph-run", b.slice(run.to, run.to + run.n).join(""))
      layer.append(s)
      if (whole) asLabel(s, newWidth)
      s.style.left = `${whole ? 0 : fresh.xs[run.to]}px`
      anims.push(s.animate([{ opacity: 0 }, { opacity: 1 }], { duration: reduced ? REDUCED_FADE.duration : MORPH * 1000 * 0.45, delay: out, easing: "linear", fill: "backwards" }))
      if (!reduced) anims.push(s.animate([{ scale: whole ? "0.95" : "0.94" }, { scale: "1" }], { ...glide, delay: out, fill: "backwards" }))
      next.push({ span: s, from: run.to, n: run.n, xs: fresh.xs.slice(run.to, run.to + run.n + 1), opacity: 1, scale: 1 })
    }
  }
  // The label's width springs from the old text's to the new, at once
  // either way: going letters stay where they were drawn, outside its box
  // and unclipped. The animation sets layout px: drawn widths are scaled back by k.
  if (!reduced && Math.abs(newWidth - oldWidth) > 0.5) {
    const anim = el.animate([{ width: `${oldWidth}px` }, { width: `${newWidth}px` }], spring(0.37))
    anim.finished.then(() => anim.cancel(), () => {})
    anims.push(anim)
  }
  const morph = { pieces: next, exits, whole }
  morphs.set(el, morph)
  Promise.all(anims.map((x) => x.finished)).then(() => morphs.get(el) === morph && rest(el, text), () => {})
}

/** The styles morphLabel needs, for pages that use it. */
export const MORPH_CSS = `[data-morph]{position:relative;overflow:visible!important}.morph-ghost{color:transparent}.morph-layer{position:absolute;left:0;top:0;bottom:0;width:calc(100% + ${FEATHER}px);pointer-events:none;mask-image:linear-gradient(to right,#000 calc(100% - ${FEATHER}px),#0000)}.morph-run,.morph-out{position:absolute;top:0;white-space:pre;pointer-events:none}`