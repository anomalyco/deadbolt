// Folding the save offer into its status pill, and settling pills and picks.

import type { PickReply, SurfaceMode } from "../messages"
import { h, icon } from "../ui/dom"
import { animateTo, endMorph, MENU_MOTION, morphLabel, reducedMotion, REDUCED_FADE, SHRINK_WAITS_MS, spring } from "../ui/motion"
import { folding, host, MARK_ROOM, pillBox, placePill, whenWide } from "../ui/pill-frame"
import { ringIfSlow } from "../ui/ring"
import { badge, pillSlot, type Chip } from "./curtain-view"
import { FILLED_STAYS_MS } from "./offer"

/** A pill's rim lighting as its fill lands, or fails: up quickly, then cooling. */
const PILL_FLASH_MS = 1100
/** A filled field chip rests this long with its check before it goes. */
const FILLED_RESTS_MS = 700
/** A pill that says a fill failed stays this long, to be read. */
export const FAILED_STAYS_MS = 1800

export interface PillHost {
  surface: HTMLElement
  setMode(mode: SurfaceMode): void
  report(grow?: number): void
  done(travel?: boolean): void
  relax(): void
  idle?(): void
  say?(text: string): void
  announce?(text: string): void
}

export function createPillController(p: PillHost) {
  /**
   * The pill's own answer as its fill lands, or doesn't: a thin green rim
   * inside its edge lights and cools. A failure's red rim stays (menu.css
   * .pill.failed), so this only lights it.
   */
  function land(ok: boolean) {
    const glow = h("span", { class: `pill-glow${ok ? "" : " failed"}`, "aria-hidden": "true" })
    p.surface.append(glow)
    glow
      .animate([{ opacity: 0, easing: "ease-out" }, { opacity: 1, offset: 0.18, easing: "cubic-bezier(.2,.7,.3,1)" }, { opacity: 0 }], PILL_FLASH_MS)
      .finished.then(() => glow.remove(), () => glow.remove())
  }

  /**
   * Folds the save offer into its status pill at the top right: `saveLabel`
   * and `lead` travel into it, everything else fades where it is, and the
   * frame contracts onto the pill, laid out at its final size from the start.
   */
  function fold(saveLabel: HTMLElement, lead: HTMLElement): HTMLElement {
    p.setMode("pill")
    endMorph(saveLabel)
    const text = saveLabel.dataset.text ?? saveLabel.textContent ?? ""
    const label = h("span", { class: "pill-label" }, ...Array.from(saveLabel.cloneNode(true).childNodes))
    label.dataset.text = text
    const leadSlot = pillSlot()
    const pill = h("div", { class: "pill waiting" }, leadSlot, label, h("span", { class: "pill-mark", "aria-hidden": "true" }, icon("check")))
    const fading = Array.from(p.surface.children) as HTMLElement[]
    for (const el of fading) el.style.width = `${el.getBoundingClientRect().width}px`
    Object.assign(folding, { fading, travellers: [], pin: null })
    p.surface.classList.add("folded")
    document.body.append(pill)
    for (const el of fading) {
      el.setAttribute("aria-hidden", "true")
      el.style.pointerEvents = "none"
      animateTo(el, reducedMotion() ? { opacity: "0" } : { opacity: "0", transform: "scale(0.96)" }, MENU_MOTION.foldOut)
    }
    p.report()

    whenWide(null, () => {
      pill.classList.remove("waiting")
      placePill()
      const moveIn = (el: HTMLElement, asLabel = false) => {
        if (!el.isConnected) return
        const from = el.getBoundingClientRect()
        const gap = h("span", { "aria-hidden": "true" })
        gap.style.cssText = `display:inline-block;flex-shrink:0;width:${from.width}px;height:${from.height}px`
        el.replaceWith(gap)
        if (asLabel) {
          label.replaceChildren(...Array.from(el.childNodes))
          el.remove()
        } else leadSlot.replaceWith(el)
        const dest = asLabel ? label : el
        if (reducedMotion()) return void dest.animate([{ opacity: 0 }, { opacity: 1 }], REDUCED_FADE)
        const to = dest.getBoundingClientRect()
        const dx = from.left + from.width / 2 - (to.left + to.width / 2)
        const dy = from.top + from.height / 2 - (to.top + to.height / 2)
        const scale = to.width && !asLabel ? from.width / to.width : 1
        if (host.springs) folding.travellers.push({ el: dest, dx, dy, scale })
        else dest.animate([{ transform: `translate(${dx}px, ${dy}px) scale(${scale})` }, { transform: "none" }], spring(MENU_MOTION.foldIn))
      }
      moveIn(lead)
      moveIn(saveLabel, true)
      placePill()
    })
    return label
  }

  /** The label's width with `text` in it, measured off to the side. */
  function widthOf(label: HTMLElement, text: string): number {
    const probe = h("span", { class: label.className, "aria-hidden": "true" }, text)
    probe.style.cssText = "position:absolute;visibility:hidden;left:0;top:0"
    probe.style.maxWidth = label.style.maxWidth
    label.parentElement?.append(probe)
    const w = probe.getBoundingClientRect().width
    probe.remove()
    return w
  }

  /**
   * The pill says how it went. Growing, its width leads; shrinking, the label
   * goes first and the frame follows on the same spring. A frame put away for
   * a moment (content/inline.ts hold, while a frame's fields are checked) has
   * no layout until its host is drawn again, and every width reads 0 there:
   * measured then, the frame would keep its old width round the new words and
   * cut off their start. So it waits until the pill is drawn.
   */
  function settle(label: HTMLElement, text: string, ok: boolean, onShown?: () => void, waited = false) {
    const pill = label.parentElement
    if (!pill?.isConnected) return
    if (!(pill.getBoundingClientRect().width > 0)) {
      if (!waited) return whenDrawn(pill, () => settle(label, text, ok, onShown, true))
      // Still hidden at timeout: start any dismissal timer so the pill can't stick, and wait to morph/report if it draws before closing.
      onShown?.()
      whenDrawn(pill, () => {
        if (pill.isConnected && pill.getBoundingClientRect().width > 0) settle(label, text, ok, undefined, true)
      }, FAILED_STAYS_MS)
      return
    }
    const mark = ok ? pill.querySelector<HTMLElement>(".pill-mark") : null
    const grow = widthOf(label, text) - label.getBoundingClientRect().width + (mark ? MARK_ROOM * pillBox.k : 0)
    const width = Math.ceil(pill.getBoundingClientRect().width + grow)
    const say = () => {
      if (!pill.isConnected) return
      const mark = pill.querySelector<HTMLElement>(".pill-mark")
      if (mark && !reducedMotion()) {
        const { easing, duration } = spring(MENU_MOTION.frameSize)
        mark.style.transition = `width ${duration}ms ${easing}, margin-left ${duration}ms ${easing}, opacity 200ms ease-out 120ms`
      }
      morphLabel(label, text)
      p.relax()
      pill.classList.toggle("ok", ok)
      pill.classList.toggle("failed", !ok)
      onShown?.()
    }
    if (grow < 0) {
      say()
      return void setTimeout(() => p.report(grow), SHRINK_WAITS_MS)
    }
    p.report(grow)
    whenWide(width, say)
  }

  /**
   * Settles a picked chip (on a field or in the corner): rings the tile if the
   * answer waits past landing, then lights/checks it or morphs to the error.
   */
  async function settlePick(
    chip: Chip,
    sendPick: () => Promise<PickReply | null>,
    { corner = false, fills = false, passkey = false, filled }: { corner?: boolean; fills?: boolean; passkey?: boolean; filled?: () => boolean } = {},
  ) {
    const answered = ringIfSlow(chip.tile, chip.landed, filled)
    const reply = await sendPick()
    const ringed = answered()
    p.idle?.()
    if (corner && (!reply || (!reply.ok && !reply.message))) {
      ringed?.stop()
      return p.done()
    }
    await chip.landed
    if (!chip.label.isConnected) return void ringed?.stop()
    if (reply?.ok) {
      if (passkey) return
      const ok = () => {
        chip.pill.classList.add("ok")
        badge(chip.tile)
        setTimeout(() => p.done(), corner ? FILLED_STAYS_MS + 450 : FILLED_RESTS_MS)
      }
      p.relax()
      p.announce?.((corner && !fills) || reply.submitted === true ? "Continuing sign-in" : "Filled")
      if (ringed) return ringed.close(ok)
      if (corner) land(true)
      return ok()
    }
    const message = reply?.message || "Couldn't fill. Try again."
    ringed?.stop()
    p.say?.(message)
    p.announce?.(`Couldn't fill. ${message}`)
    // The reason outlives the pill where someone debugging looks for it (no page data: the background's own words).
    console.info(`Deadbolt: couldn't fill. ${message}`)
    chip.label.title = message
    if (corner) land(false)
    let doneArmed = false
    const armDone = () => {
      if (doneArmed) return
      doneArmed = true
      setTimeout(() => p.done(), FAILED_STAYS_MS)
    }
    settle(chip.label, "Couldn't fill", false, armDone)
  }

  return { fold, settle, settlePick }
}

/** How long a pill waits to be drawn again before it says how it went anyway. */
const DRAWN_WAITS_MS = 1500

/** Runs `go` once `el` has a width (it's laid out again), or after DRAWN_WAITS_MS. */
export function whenDrawn(el: HTMLElement, go: () => void, ms = DRAWN_WAITS_MS) {
  let ran = false
  const finish = () => {
    if (ran) return
    ran = true
    observer?.disconnect()
    clearTimeout(timer)
    if (el.isConnected) go()
  }
  let observer: ResizeObserver | undefined
  try {
    observer = new ResizeObserver(() => el.getBoundingClientRect().width > 0 && finish())
    observer.observe(el)
  } catch {}
  const timer = setTimeout(finish, ms)
}
