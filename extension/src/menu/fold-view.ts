// The frame's side of a pick from the corner offer folding into its pill:
// the shell closes onto the pill's place in the same corner while the picked
// row's tile and name glide into it, all on one spring and one clock, drawn
// inside the still box the content script holds the host at (curtain-view.ts).

import { CHIP, ease, lerp, settled, type Box, type FoldPlan } from "../ui/curtain"
import { avatar, h } from "../ui/dom"
import { devicePx, MENU_MOTION } from "../ui/motion"
import { CORNER_RADIUS, CORNER_WIDTH } from "./corner"
import { pillLabel, pillSlot, px, shellShadow, startCurtainView, type Chip, type CurtainHost } from "./curtain-view"

export type FoldViewHost = CurtainHost

/** Reduced motion: the offer fades out where it is, then the pill in where it rests. */
const REDUCED_MS = MENU_MOTION.fadeOverlap + MENU_MOTION.fadeIn
/** The fold has landed once what moves furthest is this close to rest, in pixels. */
const LANDS_WITHIN = 0.25
/** The longest a fold draws, whether or not it ever found its box (a tab in the background). */
const FOLD_LATEST_MS = 1500
/** The sign-in and save cards share their shell, but start with different tiles. */
const SHELL_RADIUS = CORNER_RADIUS

/** What the fold draws: the shell's ground, and what travels into the pill. */
interface Parts {
  confirmation: boolean
  ground: HTMLElement
  /** Reduced motion only: the pill's own ground, fading in where it rests. */
  rest: HTMLElement | null
  travel: HTMLElement
  name: HTMLElement
  /** What fades where it is: the band and the tray. */
  fading: HTMLElement[]
  tileFrom: Box
  tileRadius: number
  tileTo: Box
  titleFrom: Box | null
  nameTo: Box
  /** The longest way anything goes, in pixels. */
  far: number
}

/**
 * The pick folds: the pill is laid out at its size (the content script is
 * told it, see report) and waits, unseen, for the plan (onCurtain).
 */
export function foldInto(host: FoldViewHost, row: HTMLElement, tile: HTMLElement | null, name: string): Chip {
  let slot!: HTMLElement
  let label!: HTMLElement
  let pill!: HTMLElement
  let t!: HTMLElement
  let parts: Parts | null = null

  return startCurtainView<FoldPlan>({
    host,
    latestMs: FOLD_LATEST_MS,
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
      parts = takeParts(host, row, pill, slot, label, t, plan)
    },
    frame(plan, at, _inFold, ms) {
      if (!parts) return false
      const p = paint(host.surface, plan, parts, at, ms)
      return plan.reduced ? ms >= REDUCED_MS : (1 - p) * parts.far <= LANDS_WITHIN
    },
    cleanup() {
      const { surface } = host
      for (const k of ["position", "left", "top", "width", "height", "borderRadius", "fontSize", "opacity", "backgroundColor"] as const) t.style[k] = ""
      slot.replaceWith(t)
      for (const el of Array.from(surface.children) as HTMLElement[]) {
        el.style.opacity = "0"
        el.setAttribute("aria-hidden", "true")
        el.style.pointerEvents = "none"
      }
      for (const k of ["position", "left", "top", "width", "height", "margin", "clipPath", "background", "opacity"] as const) surface.style[k] = ""
      surface.style.transition = "none"
      surface.classList.add("folded")
      surface.style.visibility = "hidden"
      pill.classList.remove("waiting")
      void surface.offsetWidth
      surface.style.transition = ""
      if (parts) {
        parts.ground.remove()
        parts.rest?.remove()
        parts.travel.remove()
      }
    },
  })
}

function takeParts(host: FoldViewHost, row: HTMLElement, pill: HTMLElement, slot: HTMLElement, label: HTMLElement, tile: HTMLElement, plan: FoldPlan): Parts {
  const { surface, stage } = host
  const page = (r: Box): Box => ({ left: r.left + plan.menu.left, top: r.top + plan.menu.top, width: r.width, height: r.height })
  const pillAt = pill.getBoundingClientRect()
  const rest = (el: HTMLElement): Box => {
    const r = el.getBoundingClientRect()
    return { left: plan.chip.left + r.left - pillAt.left, top: plan.chip.top + r.top - pillAt.top, width: r.width, height: r.height }
  }
  const tileTo = rest(slot)
  const nameTo = rest(label)
  const travel = h("div", { class: "fold-travel", "aria-hidden": "true" })
  const tileRadius = parseFloat(getComputedStyle(tile).borderRadius) || CHIP.tileRadius
  let tileFrom: Box
  if (tile.isConnected) {
    const r = tile.getBoundingClientRect()
    tileFrom = page(r)
    const gap = plan.reduced ? copyTile(tile) : h("span", { "aria-hidden": "true" })
    if (!plan.reduced) gap.style.cssText = `display:inline-block;flex-shrink:0;width:${r.width}px;height:${r.height}px`
    tile.replaceWith(gap)
  } else {
    const r = row.getBoundingClientRect()
    // Where the row's tile would be: at its leading padding, centred down it.
    tileFrom = page({ left: r.left + parseFloat(getComputedStyle(row).paddingLeft), top: r.top + (r.height - CHIP.tile) / 2, width: CHIP.tile, height: CHIP.tile })
  }
  travel.append(tile)
  const rowTitle = row.querySelector<HTMLElement>(".title, .question")
  const titleFrom = rowTitle ? page(rowTitle.getBoundingClientRect()) : null
  const confirmation = tile.classList.contains("offer-tile")
  // Keep a question on its original baseline until the controls fade.
  if (rowTitle && !confirmation && !plan.reduced) rowTitle.style.visibility = "hidden"
  const name = label.cloneNode(true) as HTMLElement
  const type = getComputedStyle(label)
  Object.assign(name.style, { fontSize: type.fontSize, fontWeight: type.fontWeight, lineHeight: type.lineHeight, letterSpacing: type.letterSpacing, color: type.color, opacity: "0" })
  travel.append(name)
  const ground = h("div", { class: "fold-ground", "aria-hidden": "true" })
  const restGround = plan.reduced ? h("div", { class: "fold-ground", "aria-hidden": "true" }) : null
  stage.insertBefore(ground, surface)
  if (restGround) stage.insertBefore(restGround, surface)
  document.body.append(travel)
  // A dormant dot shares the header's right edge. Never paint it on
  // top of Save by applying the departing card's opacity to both.
  const fading = Array.from(surface.children).filter((el) => !el.classList.contains("dot")) as HTMLElement[]
  for (const el of fading) {
    el.setAttribute("aria-hidden", "true")
    el.style.pointerEvents = "none"
    // An offer's dot crossfade would otherwise trail the fold by 260ms.
    if (confirmation) el.style.transition = "none"
  }
  Object.assign(surface.style, { position: "fixed", margin: "0", background: "transparent" })
  const dist = (a: Box | null, b: Box | null) => (a && b ? Math.max(Math.abs(a.left - b.left), Math.abs(a.top - b.top), Math.abs(a.width - b.width)) : 0)
  const far = Math.max(dist(plan.menu, plan.chip), Math.abs(plan.menu.height - plan.chip.height), dist(tileFrom, tileTo), dist(titleFrom, nameTo))
  return { confirmation, ground, rest: restGround, travel, name, fading, tileFrom, tileRadius, tileTo, titleFrom, nameTo, far }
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

/** A box `k` of the way from `a` to `b`, its edges on the pixel grid, so an edge that doesn't move never jiggles. */
function between(a: Box, b: Box, k: number): Box {
  const left = devicePx(lerp(a.left, b.left, k))
  const top = devicePx(lerp(a.top, b.top, k))
  const right = devicePx(lerp(a.left + a.width, b.left + b.width, k))
  const bottom = devicePx(lerp(a.top + a.height, b.top + b.height, k))
  return { left, top, width: right - left, height: bottom - top }
}

function place(el: HTMLElement, b: Box, at: Box) {
  Object.assign(el.style, { left: px(b.left - at.left), top: px(b.top - at.top), width: px(b.width), height: px(b.height) })
}

/** The card's shape as an inset of `box`, for clip-path. */
function inset(card: Box, box: Box, radius: number): string {
  const r = box.left + box.width - (card.left + card.width)
  const b = box.top + box.height - (card.top + card.height)
  return `inset(${px(card.top - box.top)} ${px(r)} ${px(b)} ${px(card.left - box.left)} round ${px(radius)})`
}

function paint(surface: HTMLElement, plan: FoldPlan, parts: Parts, at: Box, ms: number) {
  const { menu, chip, reduced } = plan
  // The action and question leave at full width. Only then may the tile
  // cross their footprint or the card start to close.
  const travel = parts.confirmation ? ms - MENU_MOTION.fadeOut : ms
  const p = reduced ? 1 : settled(travel, MENU_MOTION.frameMode)
  const out = reduced ? 1 - ease(0, 1, ms / MENU_MOTION.fadeOut) : 1
  const into = reduced ? ease(0, 1, (ms - MENU_MOTION.fadeOverlap) / MENU_MOTION.fadeIn) : 1
  const card = reduced ? menu : between(menu, chip, p)
  const radius = reduced ? SHELL_RADIUS : lerp(SHELL_RADIUS, CHIP.radius, p)
  place(surface, menu, at)
  surface.style.clipPath = inset(card, menu, radius)
  surface.style.opacity = reduced ? String(out) : parts.confirmation ? String(1 - ease(0, MENU_MOTION.fadeOut, ms)) : ""
  const away = reduced || parts.confirmation ? 1 : 1 - ease(0, 0.28, p)
  for (const el of parts.fading) el.style.opacity = String(away)
  const ground = (el: HTMLElement, box: Box, r: number, k: number, opacity: number) => {
    place(el, box, at)
    Object.assign(el.style, {
      borderRadius: px(r),
      background: `color-mix(in srgb, var(--surface-base), var(--chip) ${Math.round(k * 1000) / 10}%)`,
      // Its one edge, as the card's at rest: the frame's hairline and shadow, which a pill's is too.
      boxShadow: shellShadow(1),
      opacity: String(opacity),
    })
  }
  ground(parts.ground, card, radius, reduced ? 0 : p, out)
  if (parts.rest) ground(parts.rest, chip, CHIP.radius, 1, into)
  parts.travel.style.clipPath = reduced ? "none" : inset(card, at, radius)
  const tileBox = between(parts.tileFrom, parts.tileTo, reduced ? 1 : p)
  const tile = parts.travel.querySelector<HTMLElement>(".avatar, .offer-tile")
  if (tile) {
    const k = reduced ? 1 : p
    place(tile, tileBox, at)
    if (parts.confirmation) tile.style.backgroundColor = `color-mix(in srgb, var(--surface-tile) ${k * 100}%, transparent)`
    Object.assign(tile.style, {
      position: "absolute",
      borderRadius: px(lerp(parts.tileRadius, CHIP.tileRadius, k)),
      fontSize: tile.classList.contains("resolved") ? "" : px(lerp(12, 11, k)),
      opacity: String(into),
    })
  }
  const from = parts.titleFrom ?? parts.nameTo
  const left = lerp(from.left, parts.nameTo.left, p)
  const titleCy = lerp(from.top + from.height / 2, parts.nameTo.top + parts.nameTo.height / 2, p)
  Object.assign(parts.name.style, {
    left: px(left - at.left),
    top: px(titleCy - parts.nameTo.height / 2 - at.top),
    opacity: String(!reduced && parts.confirmation ? ease(0, MENU_MOTION.fadeIn, travel) : into),
  })
  return p
}
