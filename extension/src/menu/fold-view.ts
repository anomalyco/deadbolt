// The frame's side of a pick from the corner offer folding into its pill:
// the shell closes onto the pill's place in the same corner while the picked
// row's tile and name glide into it, all on one spring and one clock, drawn
// here inside the still box the content script holds the host at (the offer
// with room round it for its shadow; content/inline.ts startCurtain). As in
// the curtain tuck (menu/curtain-view.ts), the frame tells which box it is in
// from its own size: the offer's (before), the padded one (folding) or the
// pill's (landed), so the host's two jumps and this layout always agree.

import type { SurfaceMode } from "../messages"
import { CHIP, ease, lerp, settled, type Box, type FoldPlan } from "../ui/curtain"
import { avatar, h } from "../ui/dom"
import { devicePx, epochNow, inFrame, MENU_MOTION } from "../ui/motion"
import { placePill } from "../ui/pill-frame"
import { CORNER_WIDTH, type Folded } from "./corner"
import { shellShadow } from "./curtain-view"

export interface FoldViewHost {
  surface: HTMLElement
  stage: HTMLElement
  setMode(mode: SurfaceMode): void
  report(): void
  port(): MessagePort | undefined
}

/** How long a pick waits for the content script's plan before it just lands. */
const PLAN_WAITS_MS = 300
/** Reduced motion: the offer fades out where it is, then the pill in where it rests. */
const REDUCED_MS = 230
/** The fold has landed once what moves furthest is this close to rest, in pixels. */
const LANDS_WITHIN = 0.25
/** The longest a fold draws, whether or not it ever found its box (a tab in the background). */
const FOLD_LATEST_MS = 1500
/** The shell's corners (menu.css .surface) and the row tile's (.row .avatar). */
const SHELL_RADIUS = 12
const ROW_TILE_RADIUS = 7

/** What the fold draws: the shell's ground, and what travels into the pill. */
interface Parts {
  ground: HTMLElement
  /** Reduced motion only: the pill's own ground, fading in where it rests. */
  rest: HTMLElement | null
  travel: HTMLElement
  /** The row's title, giving way to the pill's name on the same path. */
  title: HTMLElement | null
  name: HTMLElement
  /** What fades where it is: the band and the tray. */
  fading: HTMLElement[]
  /** The shell's own rim, which fades as the card becomes the pill: a pill's only edge is the frame's hairline, so its 9px corner stays even round the ring inside it. */
  rim: string
  tileFrom: Box
  tileTo: Box
  titleFrom: Box | null
  nameTo: Box
  /** The longest way anything goes, in pixels. */
  far: number
}

interface Folding {
  host: FoldViewHost
  pill: HTMLElement
  label: HTMLElement
  slot: HTMLElement
  tile: HTMLElement
  row: HTMLElement
  plan: FoldPlan | null
  parts: Parts | null
  born: number
  start: number | null
  raf: number
  /** The content script has been told the fold landed. */
  said: boolean
  done: boolean
  land: () => void
}

let folding: Folding | null = null

/**
 * The pick folds: the pill is laid out at its size (the content script is
 * told it, see report) and waits, unseen, for the plan (onFoldPlan). It is
 * laid out at its final size: how the pick went never changes it (menu/corner.ts foldPick).
 */
export function foldInto(host: FoldViewHost, row: HTMLElement, tile: HTMLElement | null, name: string): Folded {
  // A fold still under way lands first: two never draw at once.
  if (folding && !folding.done) finish(folding)
  for (const old of Array.from(document.querySelectorAll(".pill"))) old.remove()
  host.surface.classList.remove("folded")
  for (const el of Array.from(host.surface.children) as HTMLElement[]) el.style.opacity = ""
  host.setMode("pill")
  // A row without a tile (site icons off) gets the login's letter on its pill, for the check to sit on.
  const t = tile ?? avatar(name)
  const slot = h("span", { class: "pill-slot" })
  slot.style.cssText = `display:inline-block;flex-shrink:0;width:${CHIP.tile}px;height:${CHIP.tile}px`
  const label = h("span", { class: "pill-label" }, name)
  label.dataset.text = name
  // A long title ends in an ellipsis inside the corner's width, laid out so
  // before the fold measures where it rests, so it lands where it's drawn.
  const room = Math.min(CORNER_WIDTH, innerWidth || CORNER_WIDTH) - CHIP.padLeft - CHIP.tile - CHIP.gap - CHIP.padRight
  label.style.maxWidth = `${Math.max(48, room)}px`
  const pill = h("div", { class: "pill corner waiting" }, slot, label)
  document.body.append(pill)
  let land = () => {}
  const landed = new Promise<void>((resolve) => (land = resolve))
  const f: Folding = { host, pill, label, slot, tile: t, row, plan: null, parts: null, born: epochNow(), start: null, raf: 0, said: false, done: false, land }
  folding = f
  // Said before the size, so the content script holds still for the fold instead of springing the frame.
  host.port()?.postMessage({ type: "db:curtain-lift" })
  host.report()
  setTimeout(() => {
    if (folding === f && !f.plan) finish(f)
  }, PLAN_WAITS_MS)
  return { pill, label, tile: t, landed }
}

/** The content script's plan (db:fold-plan): take the parts out, say ready, and draw. */
export function onFoldPlan(plan: FoldPlan) {
  const f = folding
  if (!f || f.plan || f.done) return
  f.plan = plan
  f.parts = takeParts(f, plan)
  addEventListener("resize", onResize)
  draw(f)
  f.host.port()?.postMessage({ type: "db:curtain-ready" })
}

/** The content script has landed the pill (db:curtain-end): the fold ends here, whatever this frame's clock still had to run. */
export function onFoldEnd() {
  if (folding) finish(folding)
}

const onResize = () => folding && draw(folding)

function takeParts(f: Folding, plan: FoldPlan): Parts {
  const { surface, stage } = f.host
  // Measured in the offer's own box, which is where the host still is: on the page, that's plan.menu.
  const page = (r: Box): Box => ({ left: r.left + plan.menu.left, top: r.top + plan.menu.top, width: r.width, height: r.height })
  const pillAt = f.pill.getBoundingClientRect()
  // Where the pill's parts rest on the page: their place in the pill, from the pill's own corner.
  const rest = (el: HTMLElement): Box => {
    const r = el.getBoundingClientRect()
    return { left: plan.chip.left + r.left - pillAt.left, top: plan.chip.top + r.top - pillAt.top, width: r.width, height: r.height }
  }
  const tileTo = rest(f.slot)
  const nameTo = rest(f.label)
  const travel = h("div", { class: "fold-travel", "aria-hidden": "true" })
  let tileFrom: Box
  if (f.tile.isConnected) {
    const r = f.tile.getBoundingClientRect()
    tileFrom = page(r)
    // A gap of its size stays behind, so the row doesn't reflow as it fades.
    // Reduced motion: a copy of the tile, so the row fades out whole where it is.
    const gap = plan.reduced ? copyTile(f.tile) : h("span", { "aria-hidden": "true" })
    if (!plan.reduced) gap.style.cssText = `display:inline-block;flex-shrink:0;width:${r.width}px;height:${r.height}px`
    f.tile.replaceWith(gap)
  } else {
    // The login's letter, made for the pill: it travels from where the row's tile would be.
    const r = f.row.getBoundingClientRect()
    tileFrom = page({ left: r.left + 12, top: r.top + (r.height - CHIP.tile) / 2, width: CHIP.tile, height: CHIP.tile })
  }
  travel.append(f.tile)
  const rowTitle = f.row.querySelector<HTMLElement>(".title")
  const titleFrom = rowTitle ? page(rowTitle.getBoundingClientRect()) : null
  let title: HTMLElement | null = null
  // Reduced motion leaves the title in its row: nothing travels.
  if (rowTitle && titleFrom && !plan.reduced) {
    title = rowTitle.cloneNode(true) as HTMLElement
    title.style.width = `${titleFrom.width}px`
    rowTitle.style.visibility = "hidden"
    travel.append(title)
  }
  // The pill's name, in the pill's type, travelling in on the title's path.
  const name = f.label.cloneNode(true) as HTMLElement
  const type = getComputedStyle(f.label)
  Object.assign(name.style, { fontSize: type.fontSize, fontWeight: type.fontWeight, lineHeight: type.lineHeight, letterSpacing: type.letterSpacing, color: type.color, opacity: "0" })
  travel.append(name)
  const ground = h("div", { class: "fold-ground", "aria-hidden": "true" })
  const restGround = plan.reduced ? h("div", { class: "fold-ground", "aria-hidden": "true" }) : null
  const rim = getComputedStyle(surface).boxShadow
  stage.insertBefore(ground, surface)
  if (restGround) stage.insertBefore(restGround, surface)
  document.body.append(travel)
  const fading = Array.from(surface.children) as HTMLElement[]
  for (const el of fading) {
    el.setAttribute("aria-hidden", "true")
    el.style.pointerEvents = "none"
  }
  // The shell's own ground and rim are the fold's now, on the card that closes onto the pill.
  Object.assign(surface.style, { position: "fixed", margin: "0", background: "transparent", boxShadow: "none" })
  const dist = (a: Box | null, b: Box | null) => (a && b ? Math.max(Math.abs(a.left - b.left), Math.abs(a.top - b.top), Math.abs(a.width - b.width)) : 0)
  const far = Math.max(dist(plan.menu, plan.chip), Math.abs(plan.menu.height - plan.chip.height), dist(tileFrom, tileTo), dist(titleFrom, nameTo))
  return { ground, rest: restGround, travel, title, name, fading, rim, tileFrom, tileTo, titleFrom, nameTo, far }
}

/** A still copy of the row's tile, its drawn favicon included (a canvas's bitmap doesn't clone). */
function copyTile(tile: HTMLElement): HTMLElement {
  const copy = tile.cloneNode(true) as HTMLElement
  copy.setAttribute("aria-hidden", "true")
  const from = tile.querySelectorAll("canvas")
  copy.querySelectorAll("canvas").forEach((c, i) => {
    try {
      if (from[i]?.width && from[i]?.height) c.getContext("2d")?.drawImage(from[i], 0, 0)
    } catch {
      // A canvas that can't be read back: the copy keeps the monogram under it.
    }
  })
  return copy
}

function loop(f: Folding) {
  if (f.raf || f.done) return
  f.raf = requestAnimationFrame((time) => {
    f.raf = 0
    inFrame(time, () => draw(f))
  })
}

function draw(f: Folding) {
  const { plan, parts } = f
  if (!plan || !parts || f.done) return
  const near = (b: Box) => Math.abs(innerWidth - b.width) <= 2 && Math.abs(innerHeight - b.height) <= 2
  const inFold = near(plan.union)
  // The host is on the pill's box: it has landed.
  if (!inFold && near(plan.chip)) return finish(f)
  if (inFold && f.start === null) f.start = epochNow()
  const ms = f.start === null ? 0 : epochNow() - f.start
  const at = inFold ? plan.union : plan.menu
  const p = plan.reduced ? 1 : settled(ms, MENU_MOTION.frameMode)
  paint(f.host.surface, plan, parts, at, ms)
  const landed = plan.reduced ? ms >= REDUCED_MS : (1 - p) * parts.far <= LANDS_WITHIN
  if (landed && !f.said) {
    f.said = true
    f.host.port()?.postMessage({ type: "db:curtain-landed" })
  }
  // The content script always lands it; this is only for one that never does.
  if (epochNow() - f.born > FOLD_LATEST_MS) return finish(f)
  loop(f)
}

const px = (v: number) => `${Math.round(v * 100) / 100}px`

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

/** A computed box-shadow with each colour's alpha scaled by `k`. */
const fadeShadow = (shadow: string, k: number) => shadow.replace(/rgba?\(([^)]+)\)/g, (_, c: string) => {
  // Comma or space/slash syntax: rgb(0, 0, 0, 0.07) or rgb(0 0 0 / 0.07).
  const [r, g, b, a = "1"] = c.trim().split(/[\s,/]+/)
  return `rgba(${r}, ${g}, ${b}, ${(Number(a) * k).toFixed(4)})`
})

/** The card's shape as an inset of `box`, for clip-path. */
function inset(card: Box, box: Box, radius: number): string {
  const r = box.left + box.width - (card.left + card.width)
  const b = box.top + box.height - (card.top + card.height)
  return `inset(${px(card.top - box.top)} ${px(r)} ${px(b)} ${px(card.left - box.left)} round ${px(radius)})`
}

/**
 * Everything `ms` into the fold, on one progress: the card closes from the
 * offer onto the pill, its corners and ground turning into the pill's and
 * the band and rows inside it going as it does, while the tile and the
 * name each take one straight line from where they were to where they rest.
 */
function paint(surface: HTMLElement, plan: FoldPlan, parts: Parts, at: Box, ms: number) {
  const { menu, chip, reduced } = plan
  const p = reduced ? 1 : settled(ms, MENU_MOTION.frameMode)
  // Reduced motion: nothing travels; the offer fades where it is, the pill in where it rests.
  const out = reduced ? 1 - ease(0, 1, ms / 150) : 1
  const into = reduced ? ease(0, 1, (ms - 60) / 150) : 1
  const card = reduced ? menu : between(menu, chip, p)
  const radius = reduced ? SHELL_RADIUS : lerp(SHELL_RADIUS, CHIP.radius, p)
  place(surface, menu, at)
  surface.style.clipPath = inset(card, menu, radius)
  surface.style.opacity = reduced ? String(out) : ""
  const away = reduced ? 1 : 1 - ease(0, 0.45, p)
  for (const el of parts.fading) el.style.opacity = String(away)
  const ground = (el: HTMLElement, box: Box, r: number, k: number, opacity: number) => {
    place(el, box, at)
    const rim = parts.rim && parts.rim !== "none" && k < 1 ? `${fadeShadow(parts.rim, 1 - k)}, ` : ""
    Object.assign(el.style, {
      borderRadius: px(r),
      background: `color-mix(in srgb, var(--shell), var(--chip) ${Math.round(k * 1000) / 10}%)`,
      boxShadow: `${rim}${shellShadow(1)}`,
      opacity: String(opacity),
    })
  }
  ground(parts.ground, card, radius, reduced ? 0 : p, out)
  if (parts.rest) ground(parts.rest, chip, CHIP.radius, 1, into)
  // What travels stays inside the card, whose edge never passes it.
  parts.travel.style.clipPath = reduced ? "none" : inset(card, at, radius)
  const tile = parts.travel.querySelector<HTMLElement>(".avatar")
  if (tile) {
    const k = reduced ? 1 : p
    place(tile, between(parts.tileFrom, parts.tileTo, k), at)
    Object.assign(tile.style, {
      position: "absolute",
      borderRadius: px(lerp(ROW_TILE_RADIUS, CHIP.tileRadius, k)),
      // Resolved favicons hide the fallback monogram with font-size: 0 (theme.css).
      fontSize: tile.classList.contains("resolved") ? "" : px(lerp(12, 9.5, k)),
      opacity: String(into),
    })
  }
  // The title and the name share one path, centre to centre: the title gives way early, while it still fits the card.
  const from = parts.titleFrom ?? parts.nameTo
  const left = lerp(from.left, parts.nameTo.left, p)
  const cy = lerp(from.top + from.height / 2, parts.nameTo.top + parts.nameTo.height / 2, p)
  if (parts.title) Object.assign(parts.title.style, { left: px(left - at.left), top: px(cy - from.height / 2 - at.top), opacity: String(reduced ? 0 : 1 - ease(0, 0.4, p)) })
  Object.assign(parts.name.style, { left: px(left - at.left), top: px(cy - parts.nameTo.height / 2 - at.top), opacity: String(reduced ? into : ease(0.2, 0.7, p)) })
}

/** Landed: the pill is laid out as one (placePill) on the surface's folded ground, and the frame holds only it. */
function finish(f: Folding) {
  if (f.done) return
  f.done = true
  cancelAnimationFrame(f.raf)
  removeEventListener("resize", onResize)
  const { surface } = f.host
  if (f.parts) {
    f.parts.ground.remove()
    f.parts.rest?.remove()
    f.parts.travel.remove()
  }
  for (const k of ["position", "left", "top", "width", "height", "borderRadius", "fontSize", "opacity"] as const) f.tile.style[k] = ""
  f.slot.replaceWith(f.tile)
  for (const el of Array.from(surface.children) as HTMLElement[]) {
    el.style.opacity = "0"
    el.setAttribute("aria-hidden", "true")
    el.style.pointerEvents = "none"
  }
  for (const k of ["position", "left", "top", "width", "height", "margin", "clipPath", "background", "boxShadow", "opacity"] as const) surface.style[k] = ""
  // Already the pill's corners where the fold drew them: the shell's own corner transition mustn't play them again.
  surface.style.transition = "none"
  surface.classList.add("folded")
  void surface.offsetWidth
  surface.style.transition = ""
  f.pill.classList.remove("waiting")
  placePill()
  if (folding === f) folding = null
  f.land()
}