// The corner card is its own travelling plate. Its top and right edges are
// fixed; all other edges and the carried mark use the same progress.
import { between, CHIP, ease, lerp, REDUCED_CURTAIN_MS, springAt, type Box, type FoldPlan } from "../ui/curtain"
import { avatar, h } from "../ui/dom"
import { geometry } from "../ui/geometry.generated"
import { MENU_MOTION } from "../ui/motion"
import { CORNER_RADIUS, CORNER_WIDTH } from "./corner"
import { pillLabel, pillSlot, px, shellShadow, startCurtainView, type Chip, type CurtainHost } from "./curtain-view"

export type FoldViewHost = CurtainHost

/** Leave the low-velocity tail of the spring in the film, down to subpixel travel. */
const FOLD_MS = MENU_MOTION.cornerFold * 1000 * 1.4

interface Parts {
  confirmation: boolean
  travel: HTMLElement
  mark: HTMLElement
  timer: SVGElement | null
  name: HTMLElement
  fading: HTMLElement[]
  tileFrom: Box
  tileRadius: number
  tileTo: Box
  titleFrom: Box
  nameTo: Box
}

export function foldInto(host: FoldViewHost, row: HTMLElement, tile: HTMLElement | null, name: string): Chip {
  let slot!: HTMLElement
  let label!: HTMLElement
  let pill!: HTMLElement
  let t!: HTMLElement
  let parts: Parts

  return startCurtainView<FoldPlan>({
    host,
    latestMs: 1500,
    setup() {
      for (const old of Array.from(document.querySelectorAll(".pill"))) old.remove()
      host.surface.classList.remove("folded")
      for (const el of Array.from(host.surface.children) as HTMLElement[]) el.style.opacity = ""
      t = tile ?? avatar(name)
      slot = pillSlot()
      const room = Math.min(CORNER_WIDTH, innerWidth || CORNER_WIDTH) - CHIP.padLeft - CHIP.tile - CHIP.gap - CHIP.padRight
      label = pillLabel(name, `${Math.max(48, room)}px`)
      pill = h("div", { class: "pill corner waiting" }, slot, label)
      return { pill, label, tile: t }
    },
    accept: (p) => p,
    prepare(plan) {
      parts = takeParts(host.surface, row, pill, slot, label, t, plan)
    },
    frame(plan, at, _inFold, ms) {
      paint(host.surface, plan, parts, at, ms)
      return ms >= (plan.reduced ? REDUCED_CURTAIN_MS : FOLD_MS)
    },
    cleanup() {
      const { surface } = host
      for (const k of ["left", "top", "width", "height", "borderRadius", "fontSize", "opacity", "backgroundColor"] as const) t.style[k] = ""
      slot.replaceWith(t)
      parts?.travel.remove()
      surface.classList.remove("fold-ground")
      surface.classList.add("folded")
      surface.style.cssText = "visibility:hidden"
      pill.classList.remove("waiting")
    },
  })
}

function takeParts(surface: HTMLElement, row: HTMLElement, pill: HTMLElement, slot: HTMLElement, label: HTMLElement, tile: HTMLElement, plan: FoldPlan): Parts {
  const page = (r: Box): Box => ({ left: r.left + plan.menu.left, top: r.top + plan.menu.top, width: r.width, height: r.height })
  const pillAt = pill.getBoundingClientRect()
  const rest = (el: HTMLElement): Box => {
    const r = el.getBoundingClientRect()
    return { left: plan.chip.left + r.left - pillAt.left, top: plan.chip.top + r.top - pillAt.top, width: r.width, height: r.height }
  }
  const tileTo = rest(slot)
  const nameTo = rest(label)
  const travel = h("div", { class: "fold-travel", "aria-hidden": "true" })
  const rowTitle = row.querySelector<HTMLElement>(".title, .question")
  const titleFrom = rowTitle ? page(rowTitle.getBoundingClientRect()) : nameTo
  const confirmation = tile.classList.contains("offer-tile")
  const tileRadius = parseFloat(getComputedStyle(tile).borderRadius) || CHIP.tileRadius
  // The countdown lives on the same centre as the moving keyhole, not on
  // the empty slot it came from. Keep the slot to preserve the band's grid.
  const mark = tile.closest<HTMLElement>(".offer-mark") ?? tile
  const timer = mark.querySelector<SVGElement>(".offer-ring")
  let tileFrom: Box
  if (mark.isConnected) {
    const r = mark.getBoundingClientRect()
    tileFrom = page(r)
    const gap = plan.reduced ? copyTile(mark) : mark.cloneNode(false) as HTMLElement
    if (!plan.reduced) gap.style.visibility = "hidden"
    mark.replaceWith(gap)
  } else {
    const r = row.getBoundingClientRect()
    tileFrom = page({ left: r.left + parseFloat(getComputedStyle(row).paddingLeft), top: r.top + (r.height - CHIP.tile) / 2, width: CHIP.tile, height: CHIP.tile })
  }
  if (rowTitle && !confirmation && !plan.reduced) rowTitle.style.visibility = "hidden"
  const name = label.cloneNode(true) as HTMLElement
  const type = getComputedStyle(label)
  Object.assign(name.style, { fontSize: type.fontSize, fontWeight: type.fontWeight, lineHeight: type.lineHeight, letterSpacing: type.letterSpacing, color: type.color })
  travel.append(mark, name)
  // The dormant dot is not part of a Save. Never turn it back on over the button.
  const fading = Array.from(surface.children).filter((el) => !el.classList.contains("dot")) as HTMLElement[]
  for (const el of fading) {
    el.setAttribute("aria-hidden", "true")
    el.style.pointerEvents = "none"
    el.style.transition = "none"
  }
  surface.classList.add("fold-ground")
  surface.append(travel)
  return { confirmation, travel, mark, timer, name, fading, tileFrom, tileRadius, tileTo, titleFrom, nameTo }
}

/** A still copy of the row's tile, its drawn favicon included (a canvas's bitmap doesn't clone). */
function copyTile(tile: HTMLElement): HTMLElement {
  const copy = tile.cloneNode(true) as HTMLElement
  copy.setAttribute("aria-hidden", "true")
  const from = tile.querySelectorAll("canvas")
  copy.querySelectorAll("canvas").forEach((c, i) => {
    try {
      if (from[i]?.width && from[i]?.height) c.getContext("2d")?.drawImage(from[i], 0, 0)
    } catch {}
  })
  return copy
}

function paint(surface: HTMLElement, plan: FoldPlan, parts: Parts, at: Box, ms: number) {
  const { menu, chip, reduced } = plan
  const { confirmation, mark, timer, titleFrom, nameTo } = parts
  const past = ms >= MENU_MOTION.fadeOut
  const p = reduced ? Number(past) : springAt(ms, MENU_MOTION.cornerFold, FOLD_MS)
  const card = between(menu, chip, p)
  const radius = lerp(CORNER_RADIUS, CHIP.radius, p)
  const ink = reduced ? 1 - ease(0, MENU_MOTION.fadeOut, ms)
    : confirmation ? 1 - ease(0, MENU_MOTION.offerInk, ms) : 1 - ease(0, 0.28, p)
  const into = reduced ? ease(MENU_MOTION.fadeOut, REDUCED_CURTAIN_MS, ms) : 1

  // One solid ground and one rim all the way down to the resting chip.
  Object.assign(surface.style, {
    left: px(card.left - at.left), top: px(card.top - at.top),
    width: px(card.width), height: px(card.height), borderRadius: px(radius),
    background: `color-mix(in srgb, var(--surface-base), var(--chip) ${p * 100}%)`,
    boxShadow: shellShadow(),
  })
  for (const el of parts.fading) el.style.opacity = String(ink)
  if (timer) timer.style.opacity = String(ink)

  const b = between(parts.tileFrom, parts.tileTo, p)
  Object.assign(mark.style, {
    left: px(b.left - card.left), top: px(b.top - card.top),
    width: px(b.width), height: px(b.height), opacity: String(into),
  })
  if (confirmation) {
    mark.style.setProperty("--growth", String(p))
    const height = (card.height - geometry.chrome) / Math.max(1, menu.height - geometry.chrome)
    surface.style.setProperty("--tray-scale", String(Math.max(0.25, height)))
  } else {
    mark.style.borderRadius = px(lerp(parts.tileRadius, CHIP.tileRadius, p))
    if (!mark.classList.contains("resolved")) mark.style.fontSize = px(lerp(12, 11, p))
  }
  // A login keeps its name in flight. A confirmation reads only once its
  // question has dissolved, always tracking the mark instead of the page.
  const left = lerp(titleFrom.left, nameTo.left, p)
  const cy = lerp(titleFrom.top + titleFrom.height / 2, nameTo.top + nameTo.height / 2, p)
  Object.assign(parts.name.style, {
    left: px(left - card.left),
    top: px(cy - nameTo.height / 2 - card.top),
    opacity: String(confirmation && !reduced ? ease(MENU_MOTION.offerInk, MENU_MOTION.offerInk + MENU_MOTION.rowInk, ms) : into),
  })
}
