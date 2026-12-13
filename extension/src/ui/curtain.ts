import { geometry } from "./geometry.generated"
import { MENU_MOTION } from "./motion.generated"

// The host makes room for a single continuous gesture. The frame paints
// the opaque list and the picked row on the same clock until the chip lands.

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

/** List, plate, type and tile all use this spring (seconds, bounce 0). */
export const TRAVEL = MENU_MOTION.fieldTravel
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

/** Normalize the tail so clipping to the resting box never adds a final pixel step. */
export function springAt(ms: number, duration: number, end: number): number {
  return ms >= end ? 1 : settled(ms, duration) / settled(end, duration)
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
  const p = reduced ? Number(ms >= MENU_MOTION.fadeOut) : springAt(ms, TRAVEL, CURTAIN_MS)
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

/** Interpolate the two edges, then derive the size. A pinned edge must stay pinned. */
export function between(a: Box, b: Box, p: number): Box {
  const edge = (start: number, end: number) => Math.round(lerp(start, end, p) * 64) / 64
  const left = edge(a.left, b.left)
  const top = edge(a.top, b.top)
  return { left, top, width: edge(a.left + a.width, b.left + b.width) - left, height: edge(a.top + a.height, b.top + b.height) - top }
}

/** All positions are in the page viewport, including the moving field edge. */
export interface CurtainState {
  p: number
  menuTop: number
  edge: number
  menuInk: number
  shadow: number
  chip: Box
  chipInk: number
  scale: number
  done: boolean
}

export function curtainAt(plan: CurtainPlan, row: Box, ms: number): CurtainState {
  const { menu, field, chip, side } = plan
  const below = side === "below"
  const edge = below ? field.top + field.height : field.top
  const k = chip.height / CHIP.height
  if (plan.reduced) {
    // Fade only the ink. Exchange the plates in the frame between the two fades.
    const out = 1 - ease(0, MENU_MOTION.fadeOut, ms)
    const into = ease(MENU_MOTION.fadeOut, REDUCED_CURTAIN_MS, ms)
    return { p: 1, menuTop: menu.top, edge, menuInk: out, shadow: out, chip, chipInk: into, scale: k, done: ms >= REDUCED_CURTAIN_MS }
  }

  const p = springAt(ms, TRAVEL, CURTAIN_MS)
  // Start at the selected row's velocity. As the other rows clear, feed the
  // remaining length of the list under the field on the same stroke.
  const travel = chip.top + chip.height / 2 - (row.top + row.height / 2)
  const tuck = edge - (below ? menu.top + menu.height + SHADOW_ROOM : menu.top - SHADOW_ROOM)
  return {
    p,
    menuTop: menu.top + p * lerp(travel, tuck, ease(0.24, 0.82, p)),
    edge,
    menuInk: 1 - ease(0, MENU_MOTION.rowInk, ms),
    shadow: 1 - p,
    chip: between(row, chip, p),
    chipInk: 1,
    scale: lerp(1, k, p),
    done: ms >= CURTAIN_MS,
  }
}
