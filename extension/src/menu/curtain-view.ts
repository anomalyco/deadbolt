// The frame's side of the curtain tuck (ui/curtain.ts): the picked row's
// tile and title lift out onto the chip while the list slides back under the
// field, everything drawn here, on this frame's clock, inside the still box
// the content script holds the host at. The frame finds out which box it is
// in from its own size: the list's (before the tuck), the tuck's, or the
// chip's (landed), so the host's two jumps and this layout always agree.

import type { SurfaceMode } from "../messages"
import { CHIP, CURTAIN_MS, curtainAt, ease, lerp, type Box, type CurtainPlan, type CurtainState } from "../ui/curtain"
import { avatar, h, icon } from "../ui/dom"
import { epochNow, inFrame, reducedMotion, spring } from "../ui/motion"
import { chipLabelMax, pillBox, placePill } from "../ui/pill-frame"

/** A pick's chip: the tile and the title, lifted out of their row. */
export interface Chip {
  pill: HTMLElement
  label: HTMLElement
  tile: HTMLElement
  /** Once it has landed on the field and is the pill. */
  landed: Promise<void>
}

export interface LiftHost {
  surface: HTMLElement
  stage: HTMLElement
  highlight: HTMLElement
  setMode(mode: SurfaceMode): void
  report(): void
  port(): MessagePort | undefined
}

/** The row's highlight's corners (menu.css .highlight): the chip's at the pick, before they turn into the pill's. */
const ROW_RADIUS = 6
/** How long a lifted chip waits for the content script's plan before it just lands. */
const PLAN_WAITS_MS = 300
/** The shell's shadow while it tucks or folds (SHADOW in content/inline/dom.ts, faded by `k`). */
const dark = () => matchMedia("(prefers-color-scheme: dark)").matches
export function shellShadow(k: number): string {
  if (k <= 0.001) return "none"
  const a = (v: number) => (v * k).toFixed(3)
  return dark()
    ? `0 0 0 0.5px rgba(255,255,255,${a(0.16)}), 0 -0.5px 0 rgba(255,255,255,${a(0.06)}), 0 4px 8px rgba(0,0,0,${a(0.3)}), 0 8px 16px rgba(0,0,0,${a(0.3)})`
    : `0 0 0 0.5px rgba(0,0,0,${a(0.12)}), 0 4px 8px rgba(0,0,0,${a(0.08)}), 0 8px 16px rgba(0,0,0,${a(0.04)})`
}
/** The chip's own shadow while it travels: the floating elevation the frame takes over once it lands. */
const chipShadow = () => shellShadow(1)

interface Lifting {
  host: LiftHost
  chip: Chip
  hl: HTMLElement
  slot: HTMLElement
  row: HTMLElement
  /** The row in the list's box, as it was at the pick. */
  rowBox: Box
  tileFrom: { left: number; size: number }
  labelFrom: { left: number; top: number }
  title: HTMLElement | null
  fading: HTMLElement[]
  plan: CurtainPlan | null
  /** When the chip lifted: the longest its tuck may run, whether or not it ever found the tuck's box. */
  born: number
  start: number | null
  raf: number
  land: () => void
  done: boolean
}

let lifting: Lifting | null = null

/**
 * The picked row lifts: its chip is laid out at its size on the field (the
 * frame is told it, see report), and waits for the content script's plan
 * (onCurtain) to travel.
 */
export function lift(host: LiftHost, row: HTMLElement, tile: HTMLElement | null, name: string): Chip {
  const rowRect = row.getBoundingClientRect()
  const rowBox = { left: rowRect.left, top: rowRect.top, width: rowRect.width, height: rowRect.height }
  // A row without a tile (site icons off) gets the login's letter on its chip, for the check to sit on.
  const t = tile ?? avatar(name)
  const tr = tile?.getBoundingClientRect()
  const tileFrom = tr ? { left: tr.left - rowRect.left, size: tr.width } : { left: 12, size: CHIP.tile }
  const title = row.querySelector<HTMLElement>(".title")
  const ttl = title?.getBoundingClientRect()
  const labelFrom = ttl ? { left: ttl.left - rowRect.left, top: ttl.top - rowRect.top + 1 } : { left: tileFrom.left + tileFrom.size + 10, top: (rowRect.height - 18) / 2 }

  host.setMode("pill")
  const hl = h("span", { class: "chip-hl", "aria-hidden": "true" })
  const slot = h("span", { class: "pill-slot chip-slot" })
  // The tile's place at rest, so the chip's width is said before the tile is in it.
  slot.style.cssText = `display:inline-block;flex-shrink:0;width:${CHIP.tile}px;height:${CHIP.tile}px`
  const label = h("span", { class: "pill-label" }, name)
  label.dataset.text = name
  const pill = h("div", { class: "pill chip waiting" }, hl, slot, label)
  if (pillBox.k !== 1) pill.style.scale = String(pillBox.k)
  // As wide as the field has room for: a long title ends in an ellipsis.
  label.style.maxWidth = chipLabelMax(false)
  document.body.append(pill)
  let land = () => {}
  const landed = new Promise<void>((resolve) => (land = resolve))
  const chip = { pill, label, tile: t, landed }
  lifting = { host, chip, hl, slot, row, rowBox, tileFrom, labelFrom, title, fading: Array.from(row.querySelectorAll<HTMLElement>(".sub, .tags")), plan: null, born: epochNow(), start: null, raf: 0, land, done: false }
  // Said before the size, so the content script plans the tuck instead of folding the frame.
  host.port()?.postMessage({ type: "db:curtain-lift" })
  host.report()
  const mine = lifting
  setTimeout(() => {
    if (lifting === mine && !mine.plan) finish(mine)
  }, PLAN_WAITS_MS)
  return chip
}

/** The content script's plan for the tuck (db:curtain): take the parts out of the row, say ready, and draw. */
export function onCurtain(plan: CurtainPlan) {
  const l = lifting
  if (!l || l.plan || l.done) return
  l.plan = plan
  takeParts(l)
  // Reduced motion draws no travel: the row's highlight goes at once instead of waiting for the landing.
  if (plan.reduced) l.hl.remove()
  else l.chip.pill.classList.add("lifting")
  addEventListener("resize", onResize)
  draw(l)
  l.host.port()?.postMessage({ type: "db:curtain-ready" })
}

/**
 * The content script has landed the chip (db:curtain-end): the tuck ends
 * here, on the chip's own box, whatever this frame's clock still had to run.
 * A frame in a background tab draws no more frames, and a host that waited
 * out its timer lands anyway.
 */
export function onCurtainEnd() {
  if (lifting) finish(lifting)
}

function takeParts(l: Lifting) {
  const { tile } = l.chip
  if (tile.isConnected) {
    // A gap of its size stays behind, so the row doesn't reflow under the tuck.
    const r = tile.getBoundingClientRect()
    const gap = h("span", { "aria-hidden": "true" })
    gap.style.cssText = `display:inline-block;flex-shrink:0;width:${r.width}px;height:${r.height}px`
    tile.replaceWith(gap)
  }
  tile.classList.add("chip-tile")
  l.slot.replaceWith(tile)
  // On the field, the chip takes the field's own ground (a white box on a dark page, say).
  if (pillBox.tone) l.chip.pill.classList.add(`tone-${pillBox.tone}`)
  if (l.title) l.title.style.visibility = "hidden"
  l.host.highlight.style.opacity = "0"
  l.chip.pill.classList.remove("waiting")
}

const onResize = () => lifting && draw(lifting)

function loop(l: Lifting) {
  if (l.raf || l.done) return
  l.raf = requestAnimationFrame((time) => {
    l.raf = 0
    inFrame(time, () => draw(l))
  })
}

const px = (v: number) => `${Math.round(v * 100) / 100}px`

function draw(l: Lifting) {
  const plan = l.plan
  if (!plan || l.done) return
  const near = (b: Box) => Math.abs(innerWidth - b.width) <= 2 && Math.abs(innerHeight - b.height) <= 2
  const inTuck = near(plan.union)
  // The host is on the chip's box: it has landed.
  if (!inTuck && near(plan.chip)) return finish(l)
  if (inTuck && l.start === null) l.start = epochNow()
  const ms = l.start === null ? 0 : epochNow() - l.start
  const at = inTuck ? plan.union : plan.menu
  const row = { ...l.rowBox, left: plan.menu.left + l.rowBox.left, top: plan.menu.top + l.rowBox.top }
  const s = curtainAt(plan, row, ms)
  if (inTuck) drawShell(l, plan, s, at)
  drawChip(l, plan, s, at)
  // The content script always lands it; this is only for a host that never did,
  // or one whose frames stopped (a tab in the background) before it could:
  // counted from the lift, so a tuck that never found its box still ends.
  if (epochNow() - l.born > CURTAIN_MS + 600) return finish(l)
  loop(l)
}

function drawShell(l: Lifting, plan: CurtainPlan, s: CurtainState, at: Box) {
  const { surface, stage } = l.host
  const edge = s.edge - at.top
  const below = plan.side === "below"
  const mask = plan.reduced
    ? "none"
    : below
      ? `linear-gradient(to bottom, transparent ${px(edge)}, #000 ${px(edge + 6)})`
      : `linear-gradient(to bottom, #000 ${px(edge - 6)}, transparent ${px(edge)})`
  stage.style.cssText = `position:fixed;inset:0;-webkit-mask-image:${mask};mask-image:${mask}`
  Object.assign(surface.style, {
    position: "absolute",
    left: px(plan.menu.left - at.left),
    top: px(s.menuTop - at.top),
    width: px(plan.menu.width),
    height: px(plan.menu.height),
    margin: "0",
    opacity: String(s.menuOpacity),
    boxShadow: shellShadow(s.shadow),
    visibility: s.menuOpacity > 0 ? "visible" : "hidden",
  })
  // The rest of the picked row goes as its tile and title lift away.
  const away = plan.reduced ? 1 : 1 - ease(0, 0.3, s.lw)
  for (const el of l.fading) el.style.opacity = String(away)
}

function drawChip(l: Lifting, plan: CurtainPlan, s: CurtainState, at: Box) {
  const { pill, label, tile } = l.chip
  const z = s.scale
  const c = s.chip
  Object.assign(pill.style, {
    left: px(c.left - at.left),
    top: px(c.top - at.top),
    right: "auto",
    width: plan.reduced ? "" : px(c.width / z),
    height: px(c.height / z),
    scale: z === 1 ? "" : String(z),
    transformOrigin: "0 0",
    // Drawn scaled by z: the row's corners at the pick, the pill's (scaled to the field) as it lands.
    borderRadius: plan.reduced ? "" : px(lerp(ROW_RADIUS, CHIP.radius * (plan.chip.height / CHIP.height), s.lw) / z),
    opacity: String(s.chipOpacity),
    boxShadow: chipShadow(),
  })
  if (plan.reduced) return
  const H = c.height / z
  const lw = s.lw
  const ts = lerp(l.tileFrom.size, CHIP.tile, lw)
  const tl = lerp(l.tileFrom.left, CHIP.padLeft, lw)
  Object.assign(tile.style, {
    left: px(tl),
    top: px((H - ts) / 2),
    width: px(ts),
    height: px(ts),
    borderRadius: px(lerp(7, CHIP.tileRadius, lw)),
    // Resolved favicons hide the fallback monogram with font-size: 0 (theme.css).
    fontSize: tile.classList.contains("resolved") ? "" : px(lerp(12, 9.5, lw)),
  })
  Object.assign(label.style, {
    left: px(lerp(l.labelFrom.left, CHIP.padLeft + CHIP.tile + CHIP.gap, lw)),
    top: px(lerp(l.labelFrom.top, (H - 18) / 2, lw)),
    fontSize: px(lerp(13, 12.5, lw)),
    fontWeight: String(Math.round(lerp(440, 530, lw))),
  })
  l.hl.style.opacity = String(1 - lw)
}

/** Landed: the chip is the pill now, laid out as one (placePill), and the frame holds only it. */
function finish(l: Lifting) {
  if (l.done) return
  l.done = true
  cancelAnimationFrame(l.raf)
  removeEventListener("resize", onResize)
  if (!l.plan) takeParts(l)
  const { pill, label, tile } = l.chip
  pill.classList.remove("lifting", "waiting")
  for (const k of ["left", "top", "right", "width", "height", "scale", "transformOrigin", "opacity", "boxShadow", "borderRadius"] as const) pill.style[k] = ""
  for (const k of ["left", "top", "width", "height", "borderRadius", "fontSize"] as const) tile.style[k] = ""
  for (const k of ["left", "top", "fontSize", "fontWeight"] as const) label.style[k] = ""
  l.hl.remove()
  l.host.stage.style.cssText = ""
  l.host.surface.style.visibility = "hidden"
  placePill()
  if (lifting === l) lifting = null
  l.land()
}

/** The fill landed: a green check pops onto the tile's corner. */
export function badge(tile: HTMLElement) {
  const b = h("span", { class: "pill-badge", "aria-hidden": "true" }, icon("check"))
  tile.append(b)
  if (reducedMotion()) return void b.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 160, easing: "ease-out" })
  b.animate([{ opacity: 0, scale: "0.6" }, { opacity: 1, scale: "1" }], spring(0.28))
}
