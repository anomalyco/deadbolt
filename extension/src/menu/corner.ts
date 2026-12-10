// The corner sign-in offer's own parts. The offer is the account list's
// shell in the top right corner (menu.ts showUniversal); what it adds is a ×
// at the end of its band that puts it away for this page load, and its rows'
// words, while a pick folds the offer into a pill (menu/fold-view.ts).

import type { Account } from "../protocol"
import { h, svg } from "../ui/dom"

/** The offer's width (content/inline/dom.ts SIGNIN_GUESS guesses the same before the frame says it). */
export const CORNER_WIDTH = 300
/** The card's corners (menu.css .surface.universal; content/inline/dom.ts CORNER_RADIUS rounds the frame the same): its rows' 8px plus its 6px inset. */
export const CORNER_RADIUS = 14
/** A row, and the gap between two (menu.css .universal .row, .rows): flush, with no dead zone between rows. */
export const CORNER_ROW = 44
export const ROW_GAP = 0
/**
 * Two logins or more: the list's height whatever their count, two rows tall,
 * scrolling inside past the second. The page can measure the frame: sized to
 * the count, it would tell the page how many logins the person keeps for its
 * site. This way it tells only whether there's more than one.
 */
export const LISTED_HEIGHT = 2 * CORNER_ROW + ROW_GAP

/**
 * A login's row in the corner offer: who it signs in as, over the login's
 * own name, after its vault when the list spans several. A row that only
 * fills where the others sign in says so first.
 */
export function cornerWords(account: Account, o: { fillsOnly?: boolean; vault?: boolean } = {}): [title: string, sub: string] {
  const name = account.username?.trim()
  const title = account.title.trim()
  const sub = [o.fillsOnly ? "Fill only" : "", o.vault ? account.vault : "", name ? title : "No username"]
  return [name || title || "Login", sub.filter(Boolean).join(" · ")]
}

/** Where a click on a row goes: a right arrow, in the list's line-icon stroke. */
export const ARROW = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M3 8h9.5M8.75 4.25 12.5 8l-3.75 3.75" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`

/** A crossed stroke, 1.5 wide with round caps, as the list's other line icons. */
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
