import type { PageFacts } from "../messages"

/**
 * What a settled page says about the sign-in:
 * - failed: an error without the account or Sign out showing, or the form
 *   back (with an error, or its password emptied). No offer, and from then on
 *   only a confirmed sign-in offers this capture.
 * - pending: a code step or a captcha. No offer yet; the capture is held.
 * - undecided: nothing either way yet. Looked at again, then no offer.
 * - confirmed: no form, error or challenge, and the account or Sign out shows. Offer; the popup may open.
 * - likely: no form, error or challenge and nothing more, on the second look. Badge only.
 */
export type Outcome = "failed" | "pending" | "undecided" | "confirmed" | "likely"

/**
 * `second`: the page was looked at once already. `created`: a sign-up or
 * new password, whose next page is often "verify your email" on a sign-in
 * looking URL.
 */
export function judge(f: PageFacts, second: boolean, created: boolean): Outcome {
  // An error on a page that signed in (a stale banner, a widget's notice) doesn't undo it.
  if (f.error && (f.loginForm || !(f.account || f.signOut))) return "failed"
  if (f.mfa || f.challenge) return "pending"
  if (f.loginForm) return f.passwordEmpty ? "failed" : "undecided"
  if (f.account || f.signOut) return "confirmed"
  // A sign-in URL without evidence (/login?error=1, /session) isn't enough.
  if (f.loginish && !created) return "undecided"
  return second ? "likely" : "undecided"
}

const FACTS: Array<keyof PageFacts> = ["loginForm", "passwordEmpty", "mfa", "error", "challenge", "account", "signOut", "loginish"]

/** A content script's PageFacts, if it answered with exactly those booleans. */
export function cleanFacts(reply: unknown): PageFacts | null {
  if (!reply || typeof reply !== "object") return null
  const r = reply as Record<string, unknown>
  if (!FACTS.every((k) => typeof r[k] === "boolean")) return null
  return Object.fromEntries(FACTS.map((k) => [k, r[k]])) as unknown as PageFacts
}
