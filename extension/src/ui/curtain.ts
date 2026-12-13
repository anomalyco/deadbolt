import { geometry } from "./geometry.generated"
import { MENU_MOTION } from "./motion.generated"

// The curtain tuck: a pick's one gesture from the account list to the chip on
// the field. The list slides back under the field's edge (its last 6px
// fading, never a box shrinking below the field) while the picked row's tile
// and title lift out onto the chip and glide into the end of the field.
//
// The host holds the union while the backing grows from the menu's
// origin. Only a field above or to the left needs the backing itself to
// travel. The host then clips it to the chip without another resize.

export interface Box {
  left: number
  top: number
  width: number
  height: number
}

/** Which side of its field the list was on. */
export type Side = "above" | "below"

/** What the content script hands the frame as the tuck starts (db:curtain), all in the page's viewport. */
export interface CurtainPlan {
  /** The list as it was at the pick. */
  menu: Box
  /** The field. */
  field: Box
  /** The chip's place at rest: the pill's frame. */
  chip: Box
  /** The host's box for the whole tuck (see union). */
  union: Box
  side: Side
  reduced: boolean
}

/**
 * What the content script hands the frame as a pick from the corner offer
 * folds (db:curtain, menu/fold-view.ts): the offer, the pill's place in
 * the same corner, and the still box round both the host holds meanwhile.
 */
export type FoldPlan = Pick<CurtainPlan, "menu" | "chip" | "union" | "reduced">

/** Travel and the tuck share one spring; the chip's width and height lead it (seconds, bounce 0). */
export const TRAVEL = MENU_MOTION.fieldTravel
export const LEAD = MENU_MOTION.fieldSize
/** Room around the list and the chip for their shadows. */
export const SHADOW_ROOM = geometry.shadowRoom
/** When the host jumps onto the chip: the travel spring is within a fraction of a pixel by then. */
export const CURTAIN_MS = MENU_MOTION.curtain
export const REDUCED_CURTAIN_MS = MENU_MOTION.fadeOut + MENU_MOTION.fadeIn
/**
 * The chip at rest in design pixels, before it is scaled to a short field.
 * Its corners are concentric with its tile's (5 + the 4px inset), and with
 * the ring between them (ui/ring.ts). Its right padding is 10px plus what
 * a 9px corner takes from the text's end, optically (r(1 − π/4)·r/13).
 */
export const CHIP = geometry.chip

/** How far a critically damped spring settling in `duration` seconds has gone after `ms`, 0 to 1. */
export function settled(ms: number, duration: number): number {
  if (ms <= 0) return 0
  const w = (2 * Math.PI) / duration
  const t = ms / 1000
  return 1 - (1 + w * t) * Math.exp(-w * t)
}

export const lerp = (a: number, b: number, k: number) => a + (b - a) * k
const clamp = (v: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v))
/** Smoothstep from a to b. */
export const ease = (a: number, b: number, v: number) => {
  const k = clamp((v - a) / (b - a))
  return k * k * (3 - 2 * k)
}

/** The chip's height on a field `height` tall: 26 where there's room, never over the field's border. */
export function chipHeight(height: number): number {
  return Math.min(CHIP.height, Math.max(height - 6, Math.min(height - 2, 16)))
}

/** The box around the list and the chip, with room for their shadows, inside the viewport. */
export function union(menu: Box, chip: Box, viewport: { width: number; height: number }): Box {
  const left = Math.max(0, Math.floor(Math.min(menu.left, chip.left) - SHADOW_ROOM))
  const top = Math.max(0, Math.floor(Math.min(menu.top, chip.top) - SHADOW_ROOM))
  const right = Math.min(viewport.width, Math.ceil(Math.max(menu.left + menu.width, chip.left + chip.width) + SHADOW_ROOM))
  const bottom = Math.min(viewport.height, Math.ceil(Math.max(menu.top + menu.height, chip.top + chip.height) + SHADOW_ROOM))
  return { left, top, width: Math.max(1, right - left), height: Math.max(1, bottom - top) }
}

/**
 * Grow down and right first: the compositor can still be displaying the
 * old menu pixels when its viewport grows. Only travel the minimum distance
 * needed to reach a chip above or left of the menu. A corner card never
 * needs to move its backing at all.
 */
export function foldBacking(menu: Box, chip: Box, viewport: { width: number; height: number }): Box {
  const box = union(menu, chip, viewport)
  const left = Math.min(menu.left, chip.left)
  const top = Math.min(menu.top, chip.top)
  return { left, top, width: box.width + box.left - left, height: box.height + box.top - top }
}

/** Parent and child evaluate the same origin on the same display timestamp. */
export function backingAt({ menu, union, reduced }: FoldPlan, ms: number): Box {
  const p = reduced ? Number(ms >= MENU_MOTION.fadeOut) : ms >= CURTAIN_MS ? 1 : settled(ms, TRAVEL)
  return { ...union, left: lerp(menu.left, union.left, p), top: lerp(menu.top, union.top, p) }
}

/**
 * At rest, clip the union to the chip without resizing its document. The
 * parent's negative insets and child's positive insets cancel even when
 * their commits miss each other by a frame. Anchor on the right so a label
 * can still grow leftward.
 */
export function landingInsets({ union, chip }: FoldPlan) {
  return { right: union.left + union.width - chip.left - chip.width, top: chip.top - union.top }
}

/** Where everything is `ms` into the tuck. */
export interface CurtainState {
  /** Travel (and the tuck), 0 to 1. */
  p: number
  /** The chip's width and height lead, 0 to 1. */
  lw: number
  /** The list's top, in the viewport. */
  menuTop: number
  /** The field's edge the list goes under, in the viewport. */
  edge: number
  menuOpacity: number
  /** The list's shadow, 1 at rest. */
  shadow: number
  /** The chip, in the viewport, from `row` (the picked row's box). */
  chip: Box
  chipOpacity: number
  /** The chip's scale toward a short field's (chip.height / 26). */
  scale: number
  done: boolean
}

export function curtainAt(plan: CurtainPlan, row: Box, ms: number, tileInset = 19): CurtainState {
  const { menu, field, chip, side } = plan
  const below = side === "below"
  const edge = below ? field.top + field.height : field.top
  const k = chip.height / CHIP.height
  if (plan.reduced) {
    // No travel: the list fades where it is, then the chip fades in at its place.
    const out = 1 - ease(0, 1, ms / MENU_MOTION.fadeOut)
    return { p: 1, lw: 1, menuTop: menu.top, edge, menuOpacity: out, shadow: out, chip, chipOpacity: ease(0, 1, (ms - MENU_MOTION.fadeOut) / MENU_MOTION.fadeIn), scale: k, done: ms >= REDUCED_CURTAIN_MS }
  }
  const p = ms >= CURTAIN_MS ? 1 : settled(ms, TRAVEL)
  const lw = ms >= CURTAIN_MS ? 1 : settled(ms, LEAD)
  // Far enough that the list's shadow is under the field too.
  const gap = below ? menu.top - edge : edge - menu.top - menu.height
  // The band stays on its baseline while readable. Let the last, faint
  // part of the shell slip under the field instead of dragging the type.
  const reach = (menu.height + Math.max(0, gap) + 40) * ease(0.46, 1, p)
  // Solve the plate around the tile. A leading width must never steer its centre.
  const scale = lerp(1, k, lw)
  const endInset = CHIP.padLeft + CHIP.tile / 2
  const cx = lerp(row.left + tileInset, chip.left + endInset * k, p)
  const left = cx - lerp(tileInset, endInset, lw) * scale
  const cy = lerp(row.top + row.height / 2, chip.top + chip.height / 2, p)
  const width = lerp(row.width, chip.width, lw)
  const height = lerp(row.height, chip.height, lw)
  return {
    p,
    lw,
    menuTop: below ? menu.top - reach : menu.top + reach,
    edge,
    menuOpacity: 1 - ease(0, 0.65, p),
    shadow: 1 - p,
    chip: { left, top: cy - height / 2, width, height },
    chipOpacity: 1,
    scale,
    done: ms >= CURTAIN_MS,
  }
}
