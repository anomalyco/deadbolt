// The corner sign-in offer's own parts. The offer is the account list's
// shell in the top right corner (menu.ts showUniversal); what it adds is a ×
// at the end of its band that puts it away for this page load, and a pick
// that folds the offer into a pill (menu/fold-view.ts) instead of tucking
// under a field.

import type { PickReply } from "../messages"
import { h, svg } from "../ui/dom"
import type { Ring } from "../ui/ring"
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
/** The chevron's own stroke (menu/rows.ts CHEVRON), crossed. */
const CLOSE = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`

export interface DismissHost {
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
 * A × at the end of the band, on the chevron's centre line: it lights with
 * the pointer on it, and its click puts the offer away for this page load,
 * after every check a pick does (`dismiss`). The band's caption stays the
 * site's name throughout.
 *
 * Where the pointer is, by real movement only: the frame hears nothing when
 * the pointer leaves it for the page, so `:hover` goes stale there, and the
 * content script says so instead (`away`; see menu/offer.ts).
 */
export function dismissButton(o: DismissHost): Dismiss {
  const el = h("button", { class: "signin-dismiss", type: "button", tabindex: "-1", "aria-label": "Dismiss" }, svg(CLOSE))
  let inside = false
  /** A click's check is under way: a second click waits for it. */
  let checking = false
  const over = (on: boolean) => {
    if (inside === on) return
    inside = on
    el.classList.toggle("over", on)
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
    await o.dismiss(e).catch(() => false)
    checking = false
  })
  return { el, away: () => over(false) }
}

export interface FoldHost {
  /** Folds the offer into its pill: the pill, its label and tile, and when the fold has landed (menu/fold-view.ts). */
  fold(tile: HTMLElement | null, name: string): Folded
  land(ok: boolean): void
  /** Only a failure: the label morphs to what went wrong. */
  settle(label: HTMLElement, text: string, ok: boolean): void
  /** The green check onto the tile's corner (menu/curtain-view.ts). */
  badge(tile: HTMLElement): void
  /** Rings the tile once it has landed if the answer is slow; call the result as it comes (ui/ring.ts ringIfSlow). */
  ringIfSlow(tile: HTMLElement, landed: Promise<void>): () => Ring | null
  /** The pick is answered: the list may load again (menu.ts idle). */
  idle(): void
  relax(): void
  announce(text: string): void
  say(text: string): void
  done(): void
}

/** The pill a pick folded into. Its tile is always there: a row without one gets the login's letter, for the check to sit on. */
export interface Folded {
  pill: HTMLElement
  label: HTMLElement
  tile: HTMLElement
  landed: Promise<void>
}

/**
 * A pick from the corner offer: it folds into its pill, the picked row's
 * tile and its name, and waits there, its tile ringed as a field's chip's
 * is when the answer is slow. The answer is the pill's own, as a field's
 * chip says it: its rim lights (or its ring closes) and a check pops onto
 * the tile, the pill keeping its size; or it says "Couldn't fill" in red.
 */
export async function foldPick(o: FoldHost, tile: HTMLElement | null, name: string, sendPick: () => Promise<PickReply | null>) {
  const { pill, label, tile: landedTile, landed } = o.fold(tile, name)
  const answered = o.ringIfSlow(landedTile, landed)
  // After the fold: its size is the content script's to hear before anything else.
  const reply = await sendPick()
  const ringed = answered()
  o.idle()
  // Gone under the pick (its page no longer qualifies): it leaves without a word.
  if (!reply || (!reply.ok && !reply.message)) {
    ringed?.stop()
    return o.done()
  }
  // Wait out the fold so the rim lights on the landed pill, never round the shell on the way.
  await landed
  if (!label.isConnected) return void ringed?.stop()
  if (reply.ok) {
    const ok = () => {
      pill.classList.add("ok")
      o.badge(landedTile)
      setTimeout(() => o.done(), FILLED_STAYS_MS + 450)
    }
    o.relax()
    o.announce("Continuing sign-in")
    // A ring closing green is the tile's own rim: the pill's would be a second line just outside it.
    if (ringed) return ringed.close(ok)
    o.land(true)
    return ok()
  }
  ringed?.stop()
  o.say(reply.message)
  o.announce(`Couldn't fill. ${reply.message}`)
  label.title = reply.message
  o.land(false)
  o.settle(label, "Couldn't fill", false)
  setTimeout(() => o.done(), FAILED_STAYS_MS)
}
