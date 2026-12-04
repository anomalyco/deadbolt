// The corner sign-in offer's own parts. The offer is the account list's
// shell in the top right corner (menu.ts showUniversal); what it adds is
// "Not now" at the end of its band, which the band itself captions while the
// pointer is on it, and a pick that folds the offer into a pill
// (menu/pill.ts) instead of tucking under a field.

import type { PickReply } from "../messages"
import { h, svg } from "../ui/dom"
import { rollLabel } from "../ui/motion"
import { FILLED_STAYS_MS } from "./offer"
import { FAILED_STAYS_MS } from "./pill"

/** The offer's width (content/inline/dom.ts SIGNIN_GUESS guesses the same before the frame says it). */
export const CORNER_WIDTH = 300
/**
 * The listed accounts' height, whatever their count (three rows and the
 * list's padding, menu.css .universal.expanded .list): it scrolls inside, so
 * the frame's size says nothing of how many accounts there are.
 */
export const LISTED_HEIGHT = 3 * 46 + 2 * 3
/** What the band says with the pointer on "Not now": what it does, and for how long. */
export const NOT_NOW = "Not now · 30 min"
/** The chevron's own stroke (menu/rows.ts CHEVRON), crossed. */
const CLOSE = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`

export interface DismissHost {
  /** The band's right end: the site's name at rest. */
  caption: HTMLElement
  /** The site the band names. */
  site(): string
  busy(): boolean
  /** The person's own pointer moving, not the browser replaying where it was (menu.ts moving). */
  real(e: PointerEvent): boolean
  /** Shows the press and stills the frame for its check (menu.ts press). */
  press(el: HTMLElement): void
  /** The click's checks, then the dismissal: whether the offer was put away. */
  dismiss(e: MouseEvent): Promise<boolean>
}

export interface Dismiss {
  el: HTMLButtonElement
  /** The pointer is in the page (db:away): it isn't on the button, whatever the frame last saw. */
  away(): void
}

/**
 * "Not now for this site": a × at the end of the band, on the chevron's
 * centre line. With the pointer on it the band's caption rolls from the
 * site's name to what it does, and back as the pointer leaves. Its click
 * waits for every check a pick does (`dismiss`).
 *
 * Where the pointer is, by real movement only: the frame hears nothing when
 * the pointer leaves it for the page, so `:hover` goes stale there, and the
 * content script says so instead (`away`; see menu/offer.ts).
 */
export function dismissButton(o: DismissHost): Dismiss {
  const el = h("button", { class: "signin-dismiss", type: "button", tabindex: "-1", "aria-label": "Not now for this site (30 minutes)" }, svg(CLOSE))
  let inside = false
  /** A click's check is under way: nothing rolls until it's over. */
  let checking = false
  const show = () => {
    el.classList.toggle("over", inside)
    // Right-aligned: the caption ends where the × begins, whichever words it says.
    if (!o.busy() && !checking) rollLabel(o.caption, inside ? NOT_NOW : o.site(), { align: "right" })
  }
  const over = (on: boolean) => {
    if (inside === on) return
    inside = on
    show()
  }
  const enter = (e: PointerEvent) => void (o.real(e) && over(true))
  el.addEventListener("pointerenter", enter)
  el.addEventListener("pointermove", enter)
  el.addEventListener("pointerleave", () => over(false))
  el.addEventListener("pointerdown", (e) => {
    if (!e.isTrusted || e.button !== 0 || o.busy()) return
    o.press(el)
  })
  el.addEventListener("click", async (e) => {
    if (checking) return
    checking = true
    const gone = await o.dismiss(e).catch(() => false)
    checking = false
    // Refused: the band says where the pointer is now, which may have gone meanwhile.
    if (!gone) show()
  })
  return { el, away: () => over(false) }
}

export interface FoldHost {
  /** Folds the offer into its pill: the pill's label, and when the fold has landed (menu/fold-view.ts). */
  fold(tile: HTMLElement | null, name: string): { label: HTMLElement; landed: Promise<void> }
  land(ok: boolean): void
  settle(label: HTMLElement, text: string, ok: boolean): void
  /** The pick is answered: the list may load again (menu.ts idle). */
  idle(): void
  relax(): void
  announce(text: string): void
  say(text: string): void
  done(): void
}

/**
 * A pick from the corner offer: it folds into its pill, the picked row's
 * tile and its name, and waits there. The answer is the pill's own: its rim
 * lights and its check draws in, or it says "Couldn't fill" in red.
 */
export async function foldPick(o: FoldHost, tile: HTMLElement | null, name: string, sendPick: () => Promise<PickReply | null>) {
  const { label, landed } = o.fold(tile, name)
  // After the fold: its size is the content script's to hear before anything else.
  const reply = await sendPick()
  o.idle()
  // Gone under the pick (its page no longer qualifies): it leaves without a word.
  if (!reply || (!reply.ok && !reply.message)) return o.done()
  // Wait out the fold so the rim lights on the landed pill, never round the shell on the way.
  await landed
  if (!label.isConnected) return
  if (reply.ok) {
    o.land(true)
    o.settle(label, name, true)
    o.relax()
    o.announce("Continuing sign-in")
    return void setTimeout(() => o.done(), FILLED_STAYS_MS + 450)
  }
  o.say(reply.message)
  o.announce(`Couldn't fill. ${reply.message}`)
  label.title = reply.message
  o.land(false)
  o.settle(label, "Couldn't fill", false)
  setTimeout(() => o.done(), FAILED_STAYS_MS)
}
