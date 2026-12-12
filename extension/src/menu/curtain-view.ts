// The frame's side of the curtain tuck (ui/curtain.ts) and the shared harness
// for the corner fold (menu/fold-view.ts): the picked row's tile and title
// lift out onto the chip while the list slides back under the field, drawn
// here on this frame's clock inside the still box the content script holds the
// host at. The frame finds out which box it is in from its own size: the
// list's (before), the union box, or the chip's (landed), so the host's two
// jumps and this layout always agree.

import type { SurfaceMode } from "../messages"
import { CHIP, CURTAIN_MS, curtainAt, ease, lerp, type Box, type CurtainPlan, type CurtainState, type FoldPlan } from "../ui/curtain"
import { avatar, h, icon } from "../ui/dom"
import { epochNow, inFrame, reducedMotion, spring } from "../ui/motion"
import { chipLabelMax, pillBox, placePill } from "../ui/pill-frame"
import { repaintTile } from "../ui/site-icon"

/** A pick's chip or corner pill: the tile and the title, lifted out of their row. */
export interface Chip {
  pill: HTMLElement
  label: HTMLElement
  tile: HTMLElement
  /** Once it has landed at rest and is the pill. */
  landed: Promise<void>
}

export interface CurtainHost {
  surface: HTMLElement
  stage: HTMLElement
  setMode(mode: SurfaceMode): void
  report(revision: number): void
  port(): MessagePort | undefined
}

export interface LiftHost extends CurtainHost {
  highlight: HTMLElement
}

/** The row's highlight's corners (menu.css .highlight): the chip's at the pick, before they turn into the pill's. */
const ROW_RADIUS = 6
/** How long a lifted chip or corner fold waits for the content script's plan before it just lands. */
const PLAN_WAITS_MS = 300
export const px = (v: number) => `${Math.round(v * 100) / 100}px`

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

export function pillSlot(cls = ""): HTMLElement {
  const slot = h("span", { class: cls ? `pill-slot ${cls}` : "pill-slot" })
  slot.style.cssText = `display:inline-block;flex-shrink:0;width:${CHIP.tile}px;height:${CHIP.tile}px`
  return slot
}

export function pillLabel(name: string, maxWidth: string): HTMLElement {
  const label = h("span", { class: "pill-label" }, name)
  label.dataset.text = name
  label.style.maxWidth = maxWidth
  return label
}

let sequence = 0
interface ActiveRun {
  revision: number
  host: CurtainHost
  plan: FoldPlan | null
  born: number
  start: number | null
  raf: number
  said: boolean
  done: boolean
  latestMs: number
  land: () => void
  takePlan(raw: FoldPlan | CurtainPlan): FoldPlan | null
  frame(at: Box, inUnion: boolean, ms: number): boolean
  cleanup(planned: boolean): void
}

let active: ActiveRun | null = null
const onResize = () => active && draw(active)

export function startCurtainView<P extends FoldPlan>(opts: {
  host: CurtainHost
  latestMs: number
  setup(): { pill: HTMLElement; label: HTMLElement; tile: HTMLElement }
  accept(plan: FoldPlan | CurtainPlan): P | null
  prepare(plan: P): void
  frame(plan: P, at: Box, inUnion: boolean, ms: number): boolean
  cleanup(planned: boolean): void
}): Chip {
  // Any tuck or fold still under way lands first: two never draw at once.
  if (active && !active.done) finish(active)
  const { pill, label, tile } = opts.setup()
  opts.host.setMode("pill")
  document.body.append(pill)
  let land = () => {}
  const landed = new Promise<void>((resolve) => (land = resolve))
  let accepted: P | null = null
  const run: ActiveRun = {
    revision: ++sequence,
    host: opts.host,
    plan: null,
    born: epochNow(),
    start: null,
    raf: 0,
    said: false,
    done: false,
    latestMs: opts.latestMs,
    land,
    takePlan(raw) {
      accepted = opts.accept(raw)
      if (accepted) opts.prepare(accepted)
      return accepted
    },
    frame: (at, inUnion, ms) => (accepted ? opts.frame(accepted, at, inUnion, ms) : false),
    cleanup: opts.cleanup,
  }
  active = run
  // Said before the size, so the content script plans the tuck/fold instead of springing the frame.
  opts.host.report(run.revision)
  setTimeout(() => {
    if (active === run && !run.plan) finish(run)
  }, PLAN_WAITS_MS)
  return { pill, label, tile, landed }
}

/** The content script's plan (db:curtain): prepare the parts, say ready, and draw. */
export function onCurtain(revision: number | undefined, raw: FoldPlan | CurtainPlan) {
  const run = active
  if (!run || revision !== run.revision || run.plan || run.done) return
  const plan = run.takePlan(raw)
  if (!plan) return
  run.plan = plan
  addEventListener("resize", onResize)
  draw(run)
  run.host.port()?.postMessage({ type: "db:curtain-ready", revision: run.revision })
}

/** The content script has landed the pill (db:curtain-end): stop here on the pill's own box. */
export function onCurtainEnd(revision: number | undefined) {
  if (active && active.revision === revision && (!active.said || !active.plan || Math.abs(innerHeight - active.plan.chip.height) <= 2)) finish(active)
}

function draw(run: ActiveRun) {
  const plan = run.plan
  if (!plan || run.done) return
  const near = (b: Box) => Math.abs(innerWidth - b.width) <= 2 && Math.abs(innerHeight - b.height) <= 2
  const inUnion = near(plan.union)
  if (!inUnion && near(plan.chip)) return finish(run)
  if (inUnion && run.start === null) run.start = epochNow()
  const ms = run.start === null ? 0 : epochNow() - run.start
  const at = inUnion ? plan.union : plan.menu
  if (run.frame(at, inUnion, ms) && !run.said) {
    run.said = true
    run.host.port()?.postMessage({ type: "db:curtain-landed", revision: run.revision })
  }
  if (epochNow() - run.born > run.latestMs) return finish(run)
  if (!run.raf && !run.done)
    run.raf = requestAnimationFrame((time) => {
      run.raf = 0
      inFrame(time, () => draw(run))
    })
}

function finish(run: ActiveRun) {
  if (run.done) return
  run.done = true
  cancelAnimationFrame(run.raf)
  removeEventListener("resize", onResize)
  run.cleanup(run.plan !== null)
  placePill()
  if (active === run) active = null
  run.land()
}

export function lift(host: LiftHost, row: HTMLElement, tile: HTMLElement | null, name: string): Chip {
  const rowRect = row.getBoundingClientRect()
  const rowBox = { left: rowRect.left, top: rowRect.top, width: rowRect.width, height: rowRect.height }
  // A row without a tile (site icons off) gets the login's letter on its chip, for the check to sit on.
  const t = tile ?? avatar(name)
  const tr = tile?.getBoundingClientRect()
  const tileFrom = tr ? { left: tr.left - rowRect.left, size: tr.width } : { left: 12, size: CHIP.tile }
  const title = row.querySelector<HTMLElement>(".title")
  const ttl = title?.getBoundingClientRect()
  const labelFrom = ttl ? { left: ttl.left - rowRect.left, top: ttl.top - rowRect.top + (ttl.height - 18) / 2 } : { left: tileFrom.left + tileFrom.size + 10, top: (rowRect.height - 18) / 2 }
  const fading = Array.from(row.querySelectorAll<HTMLElement>(".sub, .verb"))
  const hl = h("span", { class: "chip-hl", "aria-hidden": "true" })
  const slot = pillSlot("chip-slot")
  const label = pillLabel(name, chipLabelMax(false))
  const pill = h("div", { class: "pill chip waiting" }, hl, slot, label)
  if (pillBox.k !== 1) pill.style.scale = String(pillBox.k)

  const takeParts = () => {
    if (t.isConnected) {
      const r = t.getBoundingClientRect()
      const gap = h("span", { "aria-hidden": "true" })
      gap.style.cssText = `display:inline-block;flex-shrink:0;width:${r.width}px;height:${r.height}px`
      t.replaceWith(gap)
    }
    t.classList.add("chip-tile")
    slot.replaceWith(t)
    if (pillBox.tone) {
      pill.classList.add(`tone-${pillBox.tone}`)
      repaintTile(t)
    }
    if (title) title.style.visibility = "hidden"
    host.highlight.style.opacity = "0"
    pill.classList.remove("waiting")
  }

  return startCurtainView<CurtainPlan>({
    host,
    latestMs: CURTAIN_MS + 600,
    setup: () => ({ pill, label, tile: t }),
    accept: (p) => ("field" in p ? p : null),
    prepare(plan) {
      takeParts()
      if (plan.reduced) hl.remove()
      else pill.classList.add("lifting")
    },
    frame(plan, at, inTuck, ms) {
      const s = curtainAt(plan, { ...rowBox, left: plan.menu.left + rowBox.left, top: plan.menu.top + rowBox.top }, ms, tileFrom.left + tileFrom.size / 2)
      if (inTuck) drawShell(host, fading, plan, s, at)
      drawChip(pill, label, t, hl, tileFrom, labelFrom, rowBox.height, plan, s, at)
      return inTuck && s.done
    },
    cleanup(planned) {
      if (!planned) takeParts()
      pill.classList.remove("lifting", "waiting")
      for (const k of ["left", "top", "right", "width", "height", "scale", "transformOrigin", "opacity", "boxShadow", "borderRadius"] as const) pill.style[k] = ""
      for (const k of ["left", "top", "width", "height", "borderRadius", "fontSize"] as const) t.style[k] = ""
      for (const k of ["left", "top", "fontSize", "fontWeight"] as const) label.style[k] = ""
      hl.remove()
      host.stage.style.cssText = ""
      host.surface.style.visibility = "hidden"
    },
  })
}

function drawShell(host: CurtainHost, fading: HTMLElement[], plan: CurtainPlan, s: CurtainState, at: Box) {
  const { surface, stage } = host
  const edge = s.edge - at.top
  const mask = plan.reduced
    ? "none"
    : plan.side === "below"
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
  const away = plan.reduced ? 1 : 1 - ease(0, 0.3, s.lw)
  for (const el of fading) el.style.opacity = String(away)
}

function drawChip(
  pill: HTMLElement,
  label: HTMLElement,
  tile: HTMLElement,
  hl: HTMLElement,
  tileFrom: { left: number; size: number },
  labelFrom: { left: number; top: number },
  rowHeight: number,
  plan: CurtainPlan,
  s: CurtainState,
  at: Box,
) {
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
    borderRadius: plan.reduced ? "" : px(lerp(ROW_RADIUS, CHIP.radius * (plan.chip.height / CHIP.height), s.lw) / z),
    opacity: String(s.chipOpacity),
    boxShadow: chipShadow(),
  })
  if (plan.reduced) return
  const H = c.height / z
  const lw = s.lw
  const ts = lerp(tileFrom.size, CHIP.tile, lw)
  const tl = lerp(tileFrom.left, CHIP.padLeft, lw)
  Object.assign(tile.style, {
    left: px(tl),
    top: px((H - ts) / 2),
    width: px(ts),
    height: px(ts),
    borderRadius: px(lerp(7, CHIP.tileRadius, lw)),
    fontSize: tile.classList.contains("resolved") ? "" : px(lerp(12, 9.5, lw)),
  })
  Object.assign(label.style, {
    left: px(lerp(labelFrom.left, CHIP.padLeft + CHIP.tile + CHIP.gap, lw)),
    top: px((H - 18) / 2 + (labelFrom.top + 9 - rowHeight / 2) * (1 - s.p) / z),
  })
  hl.style.opacity = String(1 - lw)
}

/** The fill landed: a green check pops onto the tile's corner. */
export function badge(tile: HTMLElement) {
  const b = h("span", { class: "pill-badge", "aria-hidden": "true" }, icon("check"))
  tile.append(b)
  if (reducedMotion()) return void b.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 160, easing: "ease-out" })
  b.animate([{ opacity: 0, scale: "0.6" }, { opacity: 1, scale: "1" }], spring(0.28))
}
