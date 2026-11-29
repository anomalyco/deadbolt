// When the top page tells the background it settled (db:settled, see
// content.ts): a page that has shown no login form for a moment, or a code
// step, once per sign-in.
//
// A single-page app may sign out and open its Sign in modal over the same URL
// (`/`), so the URL alone doesn't identify the sign-in: the login form's own
// snapshot (content.ts formId) is part of it, and a form that appeared again
// on that URL is a new sign-in to tell about.

/** What the background was last told settled here: the step, and the login form snapshot it was about. */
export interface Settle {
  step: string
  form: number
}

/** The step a settle names: a code step, or the page's URL. */
export function settleStep(mfa: boolean, url: string): string {
  return mfa ? `mfa ${url}` : url
}

/**
 * Whether a page settling at `step` is news: it wasn't told of this step, or
 * it was told of it for another login form (an app's sign-out and its Sign in
 * modal share `/`, and each is a sign-in of its own).
 */
export function settleDue(told: Settle | null, step: string, form: number): boolean {
  return told === null || told.step !== step || told.form !== form
}
