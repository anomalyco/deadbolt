// Coalesced top-layer hold for field-anchored pills: back-to-back visibility
// checks merge inside a short grace window so a pill never flashes visibly
// between consecutive measurements (see Autofill.measured / Forms.menuPick).

import type { SurfaceMode } from "../../messages"

/** How long a released hold waits before re-showing the pill, merging adjacent checks. */
export const UNHOLD_COALESCE_MS = 120

export interface HoldHost {
  host(): HTMLElement | null
  mode(): SurfaceMode
  closing(): boolean
  setRaising(on: boolean): void
  restore(target: HTMLElement): void
}

export function createHoldController(h: HoldHost) {
  let held = false
  let timer: ReturnType<typeof setTimeout> | undefined

  const clearTimer = () => {
    clearTimeout(timer)
    timer = undefined
  }

  /** Resets timer and held flag when a surface closes or leaves. */
  function reset(clearHeld = true) {
    clearTimer()
    if (clearHeld) held = false
  }

  /** Puts a settled pill away (`on = true`) or schedules its restoration (`on = false`). */
  function hold(on: boolean): boolean {
    const el = h.host()
    if (!el || h.mode() !== "pill" || h.closing()) return false
    clearTimer()
    if (!on) {
      if (!held) return true
      timer = setTimeout(() => {
        timer = undefined
        if (!held || h.host() !== el || h.mode() !== "pill" || h.closing()) return
        held = false
        h.restore(el)
      }, UNHOLD_COALESCE_MS)
      return true
    }
    if (held) return true
    held = true
    h.setRaising(true)
    try {
      el.hidePopover()
      el.style.setProperty("display", "none", "important")
    } catch {
      // Not shown: nothing to put away.
    } finally {
      h.setRaising(false)
    }
    return true
  }

  return {
    hold,
    reset,
    isHeld: () => held,
  }
}