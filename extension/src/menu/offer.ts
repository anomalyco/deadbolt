// The corner save/update offer surface: compact card, expanded choices, and tucked dot.

import { geometry } from "../ui/geometry.generated"
import type { ChooseReply, MenuLoadReply, OfferChoice, SurfaceMode, ToBackground } from "../messages"
import { h, icon, svg, type Dwell, type Entry } from "../ui/dom"
import { MENU_MOTION, morphLabel, reducedMotion } from "../ui/motion"
import { offerControls, offerTitle } from "../ui/offer"

/** How long the save offer stays in the page before it leaves the offer to the toolbar. */
const OFFER_STAYS_MS = 12_000
/** After a save that failed once the offer's time was up, it stays this much longer. */
const OFFER_REARM_MS = 6000
/** The dot the offer shrinks to stays this long before leaving the offer to the toolbar. */
const DOT_STAYS_MS = 20_000
/** Reopened from the dot, the card stays this long. */
const OFFER_REOPENED_MS = 8000
/** The band, tray and one row, before the secondary choices unfold. */
const COMPACT_HEIGHT = geometry.compact
const DOT = geometry.dot
/** The compact card and the expanded account picker share one shell. */
export const OFFER_RADIUS = geometry.shell
/** The dot uses the same corners as a row. */
const DOT_RADIUS = geometry.rowRadius
/** The pointer resting on the card this long opens it. */
const OPEN_AFTER_MS = MENU_MOTION.openAfter
/** Leaving the open offer closes it after this grace. */
const COLLAPSE_GRACE_MS = MENU_MOTION.grace
/** Reopened from the dot under the pointer, it waits this long before opening further. */
const REOPEN_SETTLES_MS = 500
/** Pointer events this soon after the frame changed size may be the browser replaying an old position. */
export const REPLAY_MS = MENU_MOTION.replay
/** The card and the dot cross-fade over this long (menu.css). */
const CROSSFADE_MS = 260
/** How long a pill says how it went before it goes. */
export const FILLED_STAYS_MS = MENU_MOTION.saved

/** Start at twelve o'clock, running anticlockwise so the gap grows clockwise. */
const RING_PATH = "M12 1A11 11 0 0 0 12 23A11 11 0 0 0 12 1Z"

const RING = `<svg class="offer-ring" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path class="track" d="${RING_PATH}"/><path class="left" pathLength="1" d="${RING_PATH}"/></svg>`

/** Deadbolt's mark in the ring of its time left: `tile` is the mark alone, and `drain` sets how much is left (1 to 0). */
export function timedMark() {
  const tile = h("span", { class: "offer-tile" }, icon("keyhole"))
  const el = h("span", { class: "offer-mark", "aria-hidden": "true" }, svg(RING), tile)
  const left = el.querySelector<SVGPathElement>(".left")!
  let drawn = 1
  const drain = (k: number) => {
    if (k === drawn) return
    drawn = k
    // Whole, it is the closed path, with no seam where its ends would meet.
    left.style.strokeDasharray = k < 1 ? "1" : ""
    left.style.strokeDashoffset = (1 - k).toFixed(4)
    // Nothing left is no ring at all, not the round end of one.
    left.style.visibility = k > 0 ? "" : "hidden"
  }
  return { el, tile, drain }
}

/**
 * The save offer's shape: a one-row card in the corner ("compact"), opened on
 * approach to show the other choices ("open"), or just Deadbolt's
 * mark ("dot") once it's not wanted for now.
 */
type OfferState = "compact" | "open" | "dot"

export interface OfferHost {
  surface: HTMLElement
  dwell: Dwell
  entry: Entry
  send<T>(message: ToBackground): Promise<T | null>
  token(): string
  port(): MessagePort | undefined
  report(grow?: number): void
  done(travel?: boolean): void
  leaveLikeSave(): void
  confirm(row: HTMLElement, mark: HTMLElement, result: string): Promise<void>
  press(el: HTMLElement): void
  relax(): void
  announce(text: string): void
  confirmScale(at: number): Promise<boolean>
  isBusy(): boolean
  setBusy(value: boolean): void
  getMode(): SurfaceMode
  setMode(mode: SurfaceMode): void
  isPressedScale(): boolean
  getPressedAt(): number
  isPointerAway(): boolean
  setPointerAway(value: boolean): void
  getResizedAt(): number
}

export interface OfferHandles {
  size: () => { width: number; height: number }
  tuck: () => void
  away: () => void
}

/**
 * "Save login?" after a confirmed sign-in, in the top right corner of the
 * page. It shows the username and site only; the password stays in the
 * background.
 *
 * The whole card is laid out once, at its open size, anchored to the top
 * right corner; the frame shows only as much of it as the shape needs, so
 * opening and closing are the frame's clip moving, with nothing inside
 * reflowing. Save keeps its position and the compact size never depends
 * on how many accounts are available. The parent moving the frame restarts
 * the dwell, so a button that just came into view takes no press until it
 * has sat still.
 */
export function renderOffer(o: OfferHost, offer: Extract<MenuLoadReply, { kind: "offer" }>): OfferHandles {
  let offerState = "compact" as OfferState
  let offerSize: () => { width: number; height: number } = () => ({ width: 0, height: 0 })
  let tuck = () => {}
  let away = () => {}

  o.setMode("save")
  const title = offerTitle(offer)
  document.body.classList.add("save")
  document.body.dataset.offer = offerState
  const status = h("p", { class: "offer-status" })
  const { primary, saveLabel, save, later, never, asNew, row, details, account } = offerControls(offer, status)
  const mark = timedMark()
  const band = h("header", { class: "band" },
    h("h1", { class: "brand offer-title" }, mark.el, h("span", { class: "question" }, title)),
    h("span", { class: "site", title: offer.site }, offer.site),
  )
  const section = h(
    "section",
    { class: "offer", "aria-label": title.slice(0, -1) },
    band,
    h("div", { class: "tray offer-more" }, row, details),
  )

  const dotMark = timedMark()
  const dot = h("button", { class: "dot", type: "button", "aria-label": title }, dotMark.el)
  o.surface.replaceChildren(section, dot)
  section.inert = offerState === "dot"
  dot.inert = offerState !== "dot"

  details.inert = true
  offerSize = () => {
    if (offerState === "dot") return { width: DOT, height: DOT }
    const width = section.offsetWidth || Math.ceil(section.getBoundingClientRect().width)
    const height = COMPACT_HEIGHT + (offerState === "open" ? details.offsetHeight : 0)
    return { width, height }
  }

  // ---- Shape ----
  let grace: ReturnType<typeof setTimeout> | undefined
  let reopenedAt = -Infinity
  const shape = (next: OfferState): void => {
    clearTimeout(grace)
    if (next === offerState || o.getMode() !== "save") return
    for (const a of o.surface.getAnimations()) a.cancel()
    const fromDot = offerState === "dot"
    offerState = next
    document.body.dataset.offer = next
    if (fromDot) reopenedAt = performance.now()
    // Only what shows takes focus: the dot or the card.
    section.inert = next === "dot"
    details.inert = next !== "open"
    dot.inert = next !== "dot"
    o.port()?.postMessage({ type: "db:radius", radius: next === "dot" ? DOT_RADIUS : OFFER_RADIUS })
    // The card and the dot cross-fade (inside the frame): the dwell counts
    // from when that's over, as after a move.
    if (fromDot || next === "dot") {
      o.dwell.moved(performance.now())
      setTimeout(() => o.dwell.moved(performance.now()), CROSSFADE_MS)
    }
    o.report()
  }
  // Where the pointer is, by real movement only. The browser's own idea
  // (:hover) goes stale once the pointer leaves for the page, and after the
  // frame changes size it replays the last position here as if the pointer
  // had moved; the content script says when the pointer is in the page
  // (db:away), and only movement after that counts.
  const pointer = { inside: false }
  const real = (e: PointerEvent) => e.isTrusted && (!o.isPointerAway() || e.movementX !== 0 || e.movementY !== 0 || e.timeStamp - o.getResizedAt() > REPLAY_MS)
  const wanted = () => pointer.inside || section.matches(":focus-within")
  // Approach opens it; leaving closes it again after a moment's grace.
  // Opening waits a moment under the pointer: a quick Save from the card
  // goes ahead without the card opening (which, being a move, would make
  // the press wait out the dwell again).
  let opening: ReturnType<typeof setTimeout> | undefined
  const approach = (e: PointerEvent) => {
    if (!real(e)) return
    o.setPointerAway(false)
    pointer.inside = true
    updateClock()
    if (offerState === "dot") return shape("compact")
    // Just reopened from the dot under the pointer: stay compact until the pointer moves on it.
    if (offerState !== "compact" || opening !== undefined || performance.now() - reopenedAt < REOPEN_SETTLES_MS) return
    opening = setTimeout(() => {
      opening = undefined
      if (pointer.inside && offerState === "compact" && !o.isBusy() && !document.body.classList.contains("held")) shape("open")
    }, OPEN_AFTER_MS)
  }
  const depart = () => {
    pointer.inside = false
    updateClock()
    clearTimeout(opening)
    opening = undefined
    clearTimeout(grace)
    grace = setTimeout(() => offerState === "open" && !wanted() && !o.isBusy() && shape("compact"), COLLAPSE_GRACE_MS)
  }
  section.addEventListener("pointerenter", approach)
  section.addEventListener("pointermove", approach)
  section.addEventListener("pointerleave", depart)
  // Keyboard focus opens it; the focus a click gives a button doesn't (that
  // would move the frame under the press, and the press would be refused).
  section.addEventListener("focusin", (e) => offerState !== "dot" && e.target instanceof Element && e.target.matches(":focus-visible") && shape("open"))
  section.addEventListener("focusout", () => !pointer.inside && depart())
  dot.addEventListener("pointerenter", approach)
  dot.addEventListener("pointermove", approach)
  dot.addEventListener("pointerleave", () => (pointer.inside = false))
  dot.addEventListener("click", (e) => e.isTrusted && shape("compact"))
  // Tabbed onto, the dot is the card again, and focus moves onto its Save (the dot leaves the tab order).
  dot.addEventListener("focus", () => {
    shape("compact")
    save.focus({ preventScroll: true })
  })
  away = () => {
    o.setPointerAway(true)
    if (pointer.inside || offerState === "open") depart()
  }

  // Debit only the interval that actually ran. A paused offer schedules no
  // frames; reduced motion needs only one wake-up at expiry.
  let total = OFFER_STAYS_MS
  let left = total
  let started: number | undefined
  let lastShape = offerState
  let timer: ReturnType<typeof setTimeout> | undefined
  function updateClock() {
    clearTimeout(timer)
    if (!section.isConnected || o.getMode() !== "save") return
    const now = performance.now()
    if (started !== undefined) left = Math.max(0, left - (now - started))
    started = undefined
    if (lastShape !== offerState) {
      if (offerState === "dot") left = total = DOT_STAYS_MS
      else if (lastShape === "dot") left = total = OFFER_REOPENED_MS
      lastShape = offerState
    }
    const paused = offerState === "open" || wanted() || dot.matches(":focus") || document.body.matches(".near, .held, .busy")
    const progress = !reducedMotion()
    const ring = offerState === "dot" ? dotMark : mark
    ring.drain(progress ? left / total : 1)
    if (paused) return
    if (left <= 0) return offerState === "dot" ? o.leaveLikeSave() : shape("dot")
    started = now
    timer = setTimeout(updateClock, progress ? Math.min(left, 40) : left)
  }
  const changes = new MutationObserver(updateClock)
  changes.observe(document.body, { attributes: true, attributeFilter: ["class", "data-offer"] })
  for (const event of ["focusin", "focusout", "pointerenter", "pointerleave"]) {
    section.addEventListener(event, updateClock)
    dot.addEventListener(event, updateClock)
  }
  updateClock()
  // A click elsewhere in the page (the content script says so): the dot.
  tuck = () => !o.isBusy() && shape("dot")

  const say = (text: string) => {
    status.hidden = !text
    if (text) morphLabel(status, text)
    o.announce(text)
  }
  say("")
  // It shows in the corner, away from where the user is: a screen reader hears it came.
  // An update names what it changes: "Update phone for Alex Mercer?".
  o.announce(`${title.slice(0, -1)} for ${offer.what && offer.update ? offer.username : offer.site}? Deadbolt's offer is at the end of the page, and in the toolbar button.`)
  const answer = async (choice: OfferChoice, e: MouseEvent) => {
    // Real presses only.
    if (!e.isTrusted || o.isBusy() || offerState === "dot") return
    // Enter or Space count only once the user came into the surface themselves (see Entry): say where else to answer.
    if (e.detail === 0 && !o.entry.entered) return say("Click to answer here, or answer in Deadbolt's toolbar button.")
    if (!o.isPressedScale() || !o.dwell.settled(o.getPressedAt())) {
      o.relax()
      shape("open")
      return say(o.isPressedScale() && o.dwell.visible ? "Press again in a moment." : "This offer is covered. Nothing was saved.")
    }
    o.setBusy(true)
    if (e.currentTarget instanceof HTMLElement) o.press(e.currentTarget)
    if (!(await o.confirmScale(o.getPressedAt()))) {
      o.setBusy(false)
      o.relax()
      shape("open")
      return say("This offer is covered. Nothing was saved.")
    }
    document.body.classList.remove("held")
    const saving = choice === "save" || choice === "new"
    if (saving) document.body.classList.add("busy")
    const pending = setTimeout(() => {
      if (saving) morphLabel(saveLabel, offer.update && choice === "save" ? "Updating…" : "Saving…")
    }, MENU_MOTION.replay)
    const reply = await o.send<ChooseReply>({ type: "db:surface-choose", token: o.token(), choice, ...account() })
    clearTimeout(pending)
    if (!saving) return o.leaveLikeSave()
    if (reply?.ok) {
      const result = choice === "new" || !offer.update ? "Saved" : offer.what ? "Updated" : "Password updated"
      o.announce(result)
      o.relax()
      changes.disconnect()
      clearTimeout(timer)
      await o.confirm(band, mark.tile, result)
      return void setTimeout(() => o.done(true), FILLED_STAYS_MS)
    }
    if (!reply || ("gone" in reply && reply.gone)) return o.leaveLikeSave()
    // Locked or busy: open, say so in place, and let Save be pressed again, for a while.
    o.setBusy(false)
    o.relax()
    document.body.classList.remove("busy")
    morphLabel(saveLabel, primary)
    shape("open")
    say(reply.message)
    left = Math.max(left, OFFER_REARM_MS)
    updateClock()
  }
  // The press shows at once; what it does waits for the checks.
  for (const b of [save, later, never, ...(asNew ? [asNew] : [])]) b.addEventListener("pointerdown", (e) => e.isTrusted && e.button === 0 && !o.isBusy() && o.press(b))
  save.addEventListener("click", (e) => void answer("save", e))
  asNew?.addEventListener("click", (e) => void answer("new", e))
  later.addEventListener("click", (e) => void answer("later", e))
  never.addEventListener("click", (e) => void answer("never", e))
  o.report()

  return { size: offerSize, tuck, away }
}
