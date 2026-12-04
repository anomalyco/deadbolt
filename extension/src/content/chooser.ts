import { pageAccountOf } from "../signin"
import { controlText, isVisible, signInWithText, WIDGETS, type Field } from "./detect"
import { deepQueryAll, openRoots } from "./shadow"

const BUTTONS = 'button, a[href], [role=button], [role=link], input[type=submit], input[type=button]'

/**
 * The site's own button for signing in with the provider, if one shows: a
 * provider widget, or a control whose text, label or data attributes say
 * "sign in with <provider>" and little else (see signInWithText). Deadbolt
 * points at it for the user to click. With `unique`, the one such control
 * (innermost, so a wrapper and its button are one), or null when there are
 * several: something Deadbolt clicks itself must not be a guess.
 */
export function findProviderButton(p: { id: string; words: string[] }, unique = false): Element | null {
  const roots = openRoots()
  const widget = WIDGETS[p.id]
  const found: Element[] = []
  if (widget) for (const el of deepQueryAll(widget, roots)) if (isVisible(el)) { if (!unique) return el; found.push(el) }
  const candidates = deepQueryAll(BUTTONS, roots).slice(0, 600)
  let best: Element | null = null
  for (const el of candidates) {
    if (!isVisible(el)) continue
    const img = el.querySelector("img[alt]")?.getAttribute("alt") ?? ""
    const data = [el.getAttribute("data-provider"), el.getAttribute("data-testid"), el.getAttribute("data-test")].filter(Boolean).join(" ").toLowerCase()
    const named = signInWithText(controlText(el), p) || signInWithText(img, p)
    const tagged = !!data && p.words.some((w) => data.split(/[\s_-]+/).includes(w)) && /(sign|log)\s?in|login|signin|sso|oauth|social|continue/.test(data)
    const providerOnly = el.getAttribute("data-provider")?.toLowerCase() === p.id
    if (!named && !tagged && !providerOnly) continue
    found.push(el)
    // The innermost match: the button itself, not a wrapper around it.
    if (!best || best.contains(el)) best = el
  }
  return unique ? sole(found) : best
}

/** The one element left once wrappers of another candidate are dropped, or null for none or several. */
export function sole(found: Element[]): Element | null {
  const inner = [...new Set(found)].filter((el, _, all) => !all.some((other) => other !== el && el.contains(other)))
  return inner.length === 1 ? inner[0] : null
}

/**
 * On the provider's account chooser, the tile for `account` (an email or
 * username), by the attribute Google's tiles carry it in. Never by text: a
 * page's own text could name anyone. With `unique`, null unless exactly one
 * tile carries it.
 */
export function findAccountTile(account: string, unique = false): Element | null {
  const want = account.trim().toLowerCase()
  if (!want) return null
  const roots = openRoots()
  const found: Element[] = []
  for (const el of deepQueryAll('[data-identifier], [data-email], [data-test-id*="@"]', roots)) {
    const id = emailTileId(el).toLowerCase()
    if (id !== want || !isVisible(el)) continue
    const tile = el.closest('[role=link], [role=button], li, a, button') ?? el
    if (!unique) return tile
    found.push(tile)
  }
  const tiles = [...new Set(found)]
  return tiles.length === 1 ? tiles[0] : null
}

/**
 * Whether a code step's prompt describes a code delivered by SMS, email,
 * a call or a push approval, or is too long to judge: a remembered or
 * automatic code step never sends an authenticator code into such a prompt.
 * Each specific hint is checked before the surrounding copy; oversized
 * context is unknown, not permission to truncate away a delivery warning.
 */
export function deliveredCode(fields: Field[], within: Element | null | undefined, chipAccount?: string): boolean {
  if (!fields.some((f) => f.role === "otp")) return false
  // The step's form or region, read out to the dialog or main region around it.
  const context = within?.closest<HTMLElement>("dialog, [role=dialog], main, [role=main]") ?? document.body
  // `chipAccount`: on a provider's own account page whose account chip shows
  // exactly the linked account (see provider-chain.ts chipAccount), a line of
  // the surrounding copy that is that account and nothing else is its chip,
  // not a delivery address. Labels, the title and headings stay strict.
  const chip = chipAccount?.trim().toLowerCase()
  const copy = (context?.innerText ?? "").split("\n").filter((line) => !chip || line.trim().toLowerCase() !== chip).join("\n")
  const prompts = [
    ...fields.flatMap((f) => [f.el.getAttribute("aria-label") ?? "", f.el.placeholder, ...Array.from(f.el.labels ?? []).map((label) => label.innerText)]),
    document.title, ...Array.from(document.querySelectorAll<HTMLElement>("h1, h2, h3, [role=heading]")).map((el) => el.innerText),
    copy,
  ]
  return prompts.some((text) => text.length > 12000 || /\b(?:sms|text(?:ed| message)?|e-?mail|phone|mobile|inbox|sent|messages?|deliver(?:ed|y)?|call|voice|whatsapp|push|notifications?|approve)\b|@|[•*]{2,}|\+\d/i.test(text))
}

/** Only attributes that actually name an account, never page text. */
export function emailTileId(el: Element): string {
  const raw = el.getAttribute("data-identifier") ?? el.getAttribute("data-email")
  if (raw !== null) return pageAccountOf(raw) ?? ""
  const test = el.getAttribute("data-test-id") ?? ""
  return test.includes("@") ? pageAccountOf(test) ?? "" : ""
}

export function hasChooserTile(roots: Array<Document | ShadowRoot>, visible: (el: Element) => boolean): boolean {
  return deepQueryAll('[data-identifier], [data-email], [data-test-id*="@"]', roots).some((el) => !!emailTileId(el) && visible(el))
}

/** An actionable element wholly in view, not covered by another element. */
export function chooserHit(el: Element): el is HTMLElement {
  if (!(el instanceof HTMLElement) || !isVisible(el) || el.matches(":disabled, [aria-disabled=true]")) return false
  const r = el.getBoundingClientRect()
  if (r.width <= 0 || r.height <= 0 || r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth) return false
  const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
  return !!hit && (el === hit || el.contains(hit))
}

export function findAnotherAccountControl(roots = openRoots()): HTMLElement | null {
  const found = deepQueryAll('#otherTile, [data-test-id="otherTile"], li, button, a, [role=button], [role=link]', roots)
    .filter((el) => /^(?:use|sign in with|add) another account$/i.test(controlText(el).trim()) && chooserHit(el))
  const el = sole(found)
  return el instanceof HTMLElement ? el : null
}
