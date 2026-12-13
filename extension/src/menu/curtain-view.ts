// The frame's side of the curtain tuck (ui/curtain.ts) and the shared harness
// for the corner fold (menu/fold-view.ts): the picked row's tile and title
// lift out onto the chip while the list slides back under the field, drawn
// here on this frame's clock inside the still box the content script holds the
// host at. A landed chip stays in the same viewport until it retires.

import { shellShadow } from "../ui/shadow"
import { geometry } from "../ui/geometry.generated"
import type { SurfaceMode } from "../messages"
import { backingAt, CHIP, CURTAIN_MS, curtainAt, ease, landingInsets, lerp, type Box, type CurtainPlan, type CurtainState, type FoldPlan } from "../ui/curtain"
import { avatar, h, icon } from "../ui/dom"
import { epochNow, inFrame, reducedMotion, REDUCED_FADE, spring } from "../ui/motion"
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
const ROW_RADIUS = geometry.rowRadius
/** How long a lifted chip or corner fold waits for the content script's plan before it just lands. */
const PLAN_WAITS_MS = 300
export const px = (v: number) => `${Math.round(v * 100) / 100}px`

export { shellShadow } from "../ui/shadow"
/** The chip's own shadow while it travels: the floating elevation the frame takes over once it lands. */
const chipShadow = (rise: number) => shellShadow(rise, pillBox.tone)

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
  // The revision travels with the target size; the plan cannot overtake it.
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

/** The host has clipped the union to its pill. No resize event is needed. */
export function onCurtainEnd(revision: number | undefined) {
  if (active && active.revision === revision) finish(active)
}

function draw(run: ActiveRun) {
  const plan = run.plan
  if (!plan || run.done) return
  const near = (b: Box) => Math.abs(innerWidth - b.width) <= 2 && Math.abs(innerHeight - b.height) <= 2
  const inUnion = near(plan.union)
  if (inUnion && run.start === null) {
    run.start = epochNow()
    run.host.port()?.postMessage({ type: "db:curtain-playing", revision: run.revision, at: run.start })
  }
  const ms = run.start === null ? 0 : epochNow() - run.start
  const at = inUnion ? backingAt(plan, ms) : plan.menu
  if (run.frame(at, inUnion, ms) && inUnion) {
    run.host.port()?.postMessage({ type: "db:curtain-landed", revision: run.revision })
    return finish(run)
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
  if (run.plan && run.start !== null) {
    const { right, top } = landingInsets(run.plan)
    const pill = document.querySelector<HTMLElement>(".pill")
    pill?.style.setProperty("--rest-right", px(right))
    pill?.style.setProperty("--rest-top", px(top))
  }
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
  const fading = [host.highlight, ...row.querySelectorAll<HTMLElement>(".sub, .verb")]
  const slot = pillSlot("chip-slot")
  const label = pillLabel(name, chipLabelMax())
  const pill = h("div", { class: "pill chip waiting" }, slot, label)
  if (pillBox.k !== 1) pill.style.scale = String(pillBox.k)

  const takeParts = (reduced = false) => {
    if (t.isConnected) {
      const r = t.getBoundingClientRect()
      const gap = h("span", { "aria-hidden": "true" })
      gap.style.cssText = `display:inline-block;flex-shrink:0;width:${r.width}px;height:${r.height}px`
      t.replaceWith(reduced ? t.cloneNode(true) : gap)
    }
    t.classList.add("chip-tile")
    slot.replaceWith(t)
    if (pillBox.tone) {
      pill.classList.add(`tone-${pillBox.tone}`)
      repaintTile(t)
    }
    if (title && !reduced) title.style.visibility = "hidden"
    pill.classList.remove("waiting")
  }

  return startCurtainView<CurtainPlan>({
    host,
    latestMs: CURTAIN_MS + 600,
    setup: () => ({ pill, label, tile: t }),
    accept: (p) => ("field" in p ? p : null),
    prepare(plan) {
      takeParts(plan.reduced)
      if (!plan.reduced) pill.classList.add("lifting")
    },
    frame(plan, at, inTuck, ms) {
      const s = curtainAt(plan, { ...rowBox, left: plan.menu.left + rowBox.left, top: plan.menu.top + rowBox.top }, ms, tileFrom.left + tileFrom.size / 2)
      if (inTuck) drawShell(host, plan, s, at)
      // An opaque plate would hide the subtitle and action, then uncover
      // them as it lifts. Cross-fade only the ground; the name stays solid.
      const rise = plan.reduced ? 1 : ease(0, 0.42, s.lw)
      if (!plan.reduced) for (const el of fading) el.style.opacity = String(1 - rise)
      drawChip(pill, label, t, rise, tileFrom, labelFrom, rowBox.left, rowBox.height, plan, s, at)
      return inTuck && s.done
    },
    cleanup(planned) {
      if (!planned) takeParts()
      pill.classList.remove("lifting", "waiting")
      for (const k of ["left", "top", "right", "width", "height", "scale", "transformOrigin", "opacity", "boxShadow", "borderRadius"] as const) pill.style[k] = ""
      for (const k of ["left", "top", "width", "height", "borderRadius", "fontSize"] as const) t.style[k] = ""
      for (const k of ["left", "top"] as const) label.style[k] = ""
      pill.style.removeProperty("--rise")
      pill.style.removeProperty("--shrink")
      host.stage.style.cssText = ""
      host.surface.style.visibility = "hidden"
    },
  })
}

function drawShell(host: CurtainHost, plan: CurtainPlan, s: CurtainState, at: Box) {
  const { surface, stage } = host
  const edge = s.edge - at.top
  const mask = plan.reduced
    ? "none"
    : plan.side === "below"
      ? `linear-gradient(to bottom, transparent ${px(edge)}, currentColor ${px(edge + 6)})`
      : `linear-gradient(to bottom, currentColor ${px(edge - 6)}, transparent ${px(edge)})`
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
}

function drawChip(
  pill: HTMLElement,
  label: HTMLElement,
  tile: HTMLElement,
  rise: number,
  tileFrom: { left: number; size: number },
  labelFrom: { left: number; top: number },
  rowLeft: number,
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
    boxShadow: chipShadow(rise),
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
    borderRadius: px(lerp(geometry.tileRadius, CHIP.tileRadius, lw)),
    fontSize: tile.classList.contains("resolved") ? "" : px(lerp(12, 11, lw)),
  })
  Object.assign(label.style, {
    left: px((lerp(plan.menu.left + rowLeft + labelFrom.left,
      plan.chip.left + (CHIP.padLeft + CHIP.tile + CHIP.gap) * plan.chip.height / CHIP.height, s.p) - c.left) / z),
    top: px((H - 18) / 2 + (labelFrom.top + 9 - rowHeight / 2) * (1 - s.p) / z),
  })
  pill.style.setProperty("--rise", `${rise * 100}%`)
  pill.style.setProperty("--shrink", String(lw))
}

/** The fill landed: a green check pops onto the tile's corner. */
export function badge(tile: HTMLElement) {
  const b = h("span", { class: "pill-badge", "aria-hidden": "true" }, icon("check"))
  tile.append(b)
  if (reducedMotion()) return void b.animate([{ opacity: 0 }, { opacity: 1 }], REDUCED_FADE)
  b.animate([{ opacity: 0, scale: "0.6" }, { opacity: 1, scale: "1" }], spring(0.28))
}
