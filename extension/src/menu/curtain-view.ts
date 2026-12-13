// The frame's side of the curtain tuck (ui/curtain.ts) and the shared harness
// for the corner fold (menu/fold-view.ts): the picked row's tile and title
// lift out onto the chip while the list slides back under the field, drawn
// here on this frame's clock inside the still box the content script holds the
// host at. A landed chip stays in the same viewport until it retires.

import { shellShadow } from "../ui/shadow"
import { geometry } from "../ui/geometry.generated"
import type { SurfaceMode } from "../messages"
import { backingAt, CHIP, CURTAIN_MS, curtainAt, ease, landingInsets, lerp, type Box, type CurtainPlan, type CurtainState, type FoldPlan } from "../ui/curtain"
import { avatar, h } from "../ui/dom"
import { epochNow, inFrame, MENU_MOTION } from "../ui/motion"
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
export const px = (v: number) => `${Math.round(v * 64) / 64}px`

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

/** The subtitle and action ride *on* the row. Keep the line at its measured
 * width under a soft trailing clip, so an ellipsis never walks through it. */
function rowDetails(row: HTMLElement) {
  const sub = row.querySelector<HTMLElement>(".sub")
  const verb = row.querySelector<HTMLElement>(".verb")
  if (sub) sub.style.width = px(sub.getBoundingClientRect().width)
  return h("div", { class: "row carried", "aria-hidden": "true" }, h("span", { class: "detail-window" }, sub), verb)
}

export function lift(host: LiftHost, row: HTMLElement, tile: HTMLElement | null, name: string): Chip {
  const r = row.getBoundingClientRect()
  const t = tile ?? avatar(name)
  const tr = tile?.getBoundingClientRect()
  const from = tr ? { left: tr.left - r.left, size: tr.width } : { left: 12, size: CHIP.tile }
  const heading = row.querySelector<HTMLElement>(".title")
  const action = row.querySelector<HTMLElement>(".verb")
  const title = heading?.getBoundingClientRect()
  const textX = title ? title.left - r.left : from.left + from.size + 8
  const textY = title ? title.top + title.height / 2 - r.top : r.height / 2
  const trailing = title && action ? r.width - textX - title.width : 0
  const slot = pillSlot()
  const label = pillLabel(name, chipLabelMax())
  const pill = h("div", { class: "pill chip waiting" }, slot, label)
  if (pillBox.k !== 1) pill.style.scale = String(pillBox.k)
  const ink = Array.from(host.surface.children) as HTMLElement[]
  let details: HTMLElement | undefined
  let source: Box
  let tileRatio = 1
  let typeRatio = 1
  let labelWidth = 0

  function takeParts(reduced = false) {
    if (reduced && t.isConnected) t.replaceWith(t.cloneNode(true))
    if (!reduced) {
      const face = getComputedStyle(host.highlight).backgroundColor
      const type = getComputedStyle(heading ?? row)
      typeRatio = parseFloat(type.fontSize) / parseFloat(getComputedStyle(label).fontSize) || 1
      labelWidth = label.offsetWidth
      const letter = parseFloat(getComputedStyle(t).fontSize)
      // Keep the grid slot for the other rows but relinquish *all* of its
      // paint, including both possible keyboard focus rings, in this frame.
      row.style.visibility = host.highlight.style.visibility = "hidden"
      details = rowDetails(row)
      pill.append(details)
      pill.classList.add("lifting")
      pill.style.setProperty("--row-face", face)
      slot.replaceWith(t)
      tileRatio = letter / parseFloat(getComputedStyle(t).fontSize) || 1
    } else slot.replaceWith(t)
    if (pillBox.tone) {
      pill.classList.add(`tone-${pillBox.tone}`)
      repaintTile(t)
    }
    pill.classList.remove("waiting")
  }

  return startCurtainView<CurtainPlan>({
    host,
    latestMs: CURTAIN_MS + 600,
    setup: () => ({ pill, label, tile: t }),
    accept: (p) => ("field" in p ? p : null),
    prepare(plan) {
      source = { left: plan.menu.left + r.left, top: plan.menu.top + r.top, width: r.width, height: r.height }
      takeParts(plan.reduced)
    },
    frame(plan, at, inTuck, ms) {
      const s = curtainAt(plan, source, ms)
      if (inTuck) drawShell(host, plan, s, at)
      const lifted = plan.menu.top - s.menuTop
      for (const el of ink) {
        // Let go of the band before its letters meet the clipping edge.
        const clear = el.classList.contains("band") ? 1 - ease(0, geometry.band / 2, lifted) : 1
        el.style.opacity = String((plan.reduced ? s.menuInk : s.menuInk ** 1.5) * clear)
      }

      const { p, chip: c, scale: z } = s
      const k = plan.chip.height / CHIP.height
      // Interpolate in screen space. A short input scales the whole chip;
      // undo that scale exactly once for the local coordinates of each part.
      const local = (a: number, b: number) => lerp(a, b * k, p) / z
      Object.assign(pill.style, {
        left: px(c.left - at.left), top: px(c.top - at.top), right: "auto",
        width: px(c.width / z), height: px(c.height / z),
        scale: z === 1 ? "" : String(z), transformOrigin: "0 0",
        borderRadius: px(local(ROW_RADIUS, CHIP.radius)),
        boxShadow: chipShadow(ease(0.3, 0.85, p)),
      })
      if (!details) {
        pill.style.visibility = s.menuInk ? "hidden" : "visible"
        t.style.opacity = label.style.opacity = String(s.chipInk)
        return s.done
      }

      // Rasterize the glyphs at their resting size. Only their transforms
      // change; rounding font metrics anew each frame makes the baseline bob.
      const size = local(from.size, CHIP.tile)
      const scale = local(tileRatio, 1)
      const mid = c.height / (2 * z)
      Object.assign(t.style, {
        left: px(local(from.left, CHIP.padLeft)), top: px(mid - size / 2),
        width: px(size / scale), height: px(size / scale), scale: String(scale),
        borderRadius: px(local(geometry.tileRadius, CHIP.tileRadius) / scale),
      })
      const x = local(textX, CHIP.padLeft + CHIP.tile + CHIP.gap)
      const typeScale = local(typeRatio, 1)
      Object.assign(label.style, {
        left: px(x), top: px(mid - 8 + (textY - r.height / 2) * (1 - p) / z),
        scale: String(typeScale),
      })
      // On a narrow field the name can catch the fading action. Keep every
      // visible letter; tuck the action into whatever room is left. Only
      // reveal a longer suffix once the action has cleared, without reflow.
      if (action && title && trailing > 0) {
        const visible = Math.min(title.width / typeRatio, labelWidth)
        if (s.menuInk) {
          const room = c.width / z - x - visible * typeScale
          action.style.scale = room < trailing ? String(Math.max(0, room / trailing)) : ""
        }
        if (visible < labelWidth) {
          const reveal = ease(MENU_MOTION.rowInk, MENU_MOTION.rowInk * 1.5, ms)
          const edge = lerp(visible, labelWidth, reveal)
          label.style.maskImage = reveal < 1 ? `linear-gradient(to right, black ${px(edge)}, transparent ${px(edge + 4)})` : ""
        }
      }
      pill.style.setProperty("--fold", `${p * 100}%`)
      details.style.opacity = String(s.menuInk)
      details.style.paddingLeft = px(x)
      return s.done
    },
    cleanup(planned) {
      if (!planned) slot.replaceWith(t)
      details?.remove()
      pill.classList.remove("lifting", "waiting")
      pill.removeAttribute("style")
      for (const key of ["left", "top", "width", "height", "borderRadius", "scale", "opacity"] as const) t.style[key] = ""
      for (const key of ["left", "top", "scale", "opacity", "maskImage"] as const) label.style[key] = ""
      host.stage.style.cssText = ""
      host.surface.style.visibility = "hidden"
    },
  })
}

function drawShell({ surface, stage }: CurtainHost, plan: CurtainPlan, s: CurtainState, at: Box) {
  const edge = s.edge - at.top
  const clip = plan.side === "below" ? `inset(${px(edge)} 0 0)` : `inset(0 0 ${px(at.height - edge)})`
  stage.style.cssText = `position:fixed;inset:0;clip-path:${plan.reduced ? "none" : clip}`
  Object.assign(surface.style, {
    position: "absolute",
    left: px(plan.menu.left - at.left),
    top: px(s.menuTop - at.top),
    width: px(plan.menu.width),
    height: px(plan.menu.height),
    margin: "0",
    boxShadow: shellShadow(s.shadow),
    visibility: plan.reduced && !s.menuInk ? "hidden" : "visible",
  })
}
