// Page text never leaves this isolated world and is never compared with vault
// data. Only boolean evidence and an opaque action handle go back to the
// background. No cookies are inspected.
import { authState, type AuthReport, type AuthSignals } from "../auth-state"
import { IDENTIFIER_ROLES } from "../messages"
import { isChooserPage, isSignInPage, provider as providerOf, providerForPage } from "../signin"
import { asksNewPassword, controlText, isVisible, LOGIN_URL, providerForControl } from "./detect"
import { chooserHit, findAccountTile, findAnotherAccountControl, hasChooserTile } from "./chooser"
import { newId } from "./id"
import { pageFacts } from "./outcome"
import { formNotSignIn } from "./signin-submit"
import { deepQueryAll, openRoots } from "./shadow"
import type { PageState } from "./inline"

const CRED_WORDS = "(?:(?:your|work)\\s+|an?\\s+)?(?:e-?mail(?:\\s+address)?|username|password)(?:\\s+(?:and|&|or)\\s+(?:e-?mail|username|password))?"
const SIGNIN_ENTRY = new RegExp(`^(?:sign\\s?in|log\\s?in|login)(?:\\s+to\\s+.{1,60}|\\s+(?:with|using)\\s+${CRED_WORDS}(?:\\s+instead)?)?$`, "i")
const CONTINUE_CRED_ENTRY = new RegExp(`^continue\\s+with\\s+${CRED_WORDS}$`, "i")
const SIGNUP_URL = /sign-?up|sign_up|register|registration|join|create-account|onboard/i
const NEWSLETTER_TEXT = /\b(newsletter|subscribe|subscription|mailing list)\b/i
const SIGNUP_HEADING = /\b(sign\s?up|create (?:an? |your )?account|register|get started|join\b|start (?:your |a )?free)\b/i
const SIGNIN_HEADING = /\b(sign\s?in|log\s?in|login|welcome back)\b/i
const FORM_INPUTS = "input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=image]):not([type=reset]), textarea, select"
export const SIGN_OUT = /^(sign\s?out|log\s?out|logout|signout|sign off|log off|se déconnecter|déconnexion|abmelden|ausloggen|cerrar sesión)\b/i
const ACCOUNT = /^(my account|your account|account menu|profile menu|user menu|avatar)$/i
/** Of those, the labels a site's own navigation wears signed out too (a bank's header menu). */
const ACCOUNT_NAV = /^(my|your) account$/i
/** How long a page's scan answers repeat checks while its URL and form stay put. */
const REPORT_MS = 2000
type SignInAction = ({ kind: "form"; form: number } | { kind: "chooser"; chooser: string } | { kind: "entry"; element: HTMLElement }) & { url: string; at: number }
const actions = new Map<string, SignInAction>()
let last: { key: string; at: number; signals: AuthSignals; shellMenu: boolean; entry?: HTMLElement; chooser?: string; providers: string[] } | undefined

function shown(el: Element): boolean {
  if (!isVisible(el)) return false
  const r = el.getBoundingClientRect()
  return r.width > 0 && r.height > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth
}

const normPath = (p: string) => p.replace(/\/+$/, "") || "/"

function samePageLink(url: URL, rawHref: string): boolean {
  const here = new URL(location.href)
  if (url.origin !== here.origin || normPath(url.pathname) !== normPath(here.pathname) || url.search !== here.search) return false
  return url.hash.length <= 1 || rawHref === "#"
}

function entryTextAllowed(el: HTMLElement, text: string, hasLoginForm: boolean): boolean {
  const explicitSignIn = SIGNIN_ENTRY.test(text)
  const continueCred = !explicitSignIn && CONTINUE_CRED_ENTRY.test(text)
  if (!explicitSignIn && !continueCred) return false
  const form = (el as HTMLButtonElement).form ?? el.closest("form")
  if (!hasLoginForm && form && Array.from(form.querySelectorAll(FORM_INPUTS)).some(isVisible)) return false
  if (!continueCred) return true
  if (SIGNUP_URL.test(location.pathname) || el.closest("footer, [role=contentinfo]")) return false
  for (let n: Element | null = el; n && n !== document.body; n = n.parentElement) {
    if (/newsletter|subscri(?:be|ption)/i.test(`${n.id} ${n.getAttribute("class") ?? ""}`)) return false
  }
  const box = el.closest("dialog, [role=dialog], form, aside, [role=complementary], section, article, main, [role=main]") ?? document.body
  const headings = [
    ...Array.from(box.querySelectorAll("h1, h2, h3, [role=heading]"), (h) => controlText(h) || h.textContent || ""),
    ...(box === document.body ? [document.title] : []),
  ].join(" ")
  const sample = headings || ((box.textContent?.length ?? 0) <= 400 ? box.textContent ?? "" : "")
  if (NEWSLETTER_TEXT.test(sample)) return false
  if (SIGNUP_HEADING.test(headings) && !SIGNIN_HEADING.test(headings)) return false
  return true
}

function safeEntry(el: Element, hasLoginForm = false, pretrimmedText?: string): el is HTMLElement {
  if (!(el instanceof HTMLElement) || el.matches(":disabled, [aria-disabled=true]")) return false
  const text = pretrimmedText ?? controlText(el).trim()
  if (!entryTextAllowed(el, text, hasLoginForm) || !shown(el)) return false
  if (el instanceof HTMLAnchorElement) {
    if (!el.hasAttribute("href")) return el.getAttribute("role") === "button"
    const raw = el.getAttribute("href")!.trim()
    if (!raw) return false
    try {
      const url = new URL(el.href)
      if (url.origin !== location.origin || !!el.target || !!el.download || el.hasAttribute("download")) return false
      if (!hasLoginForm && samePageLink(url, raw)) return false
      if (CONTINUE_CRED_ENTRY.test(text) && SIGNUP_URL.test(url.pathname) && !LOGIN_URL.test(url.pathname)) return false
      return true
    } catch {
      return false
    }
  }
  return el instanceof HTMLButtonElement || el.getAttribute("role") === "button"
}

function scan(state: PageState): { signals: AuthSignals; shellMenu: boolean; entry?: HTMLElement; chooser?: string; providers: string[] } {
  // A Sign out control only: an account menu is uncertainty here, not a sign-in (see signals.accountMenu).
  const facts = pageFacts(state.kind(), state.targets())
  const signals: AuthSignals = {
    loginForm: state.kind() === "login" && state.targets().some((f) => shown(f.el)),
    loginRoute: LOGIN_URL.test(location.pathname), entry: false,
    signOut: facts.signOut, accountMenu: false,
    appShell: location.hostname === "mail.google.com", challenge: facts.challenge,
    uncertain: document.hidden || window !== window.top || facts.error || !!state.kind() && state.kind() !== "login",
  }
  const deadline = performance.now() + 25
  const controls = deepQueryAll("a, button, [role=button], [role=menuitem], [aria-label], img[alt]", openRoots())
  let entry: HTMLElement | undefined
  /** An account control that only a signed-in app shell shows (a profile or user menu, an avatar). */
  let shellMenu = false
  /** A visible "Continue with <known provider>" button: an entry, though not one the opaque go action clicks. */
  let providerEntry = false
  /** Which known providers' buttons show (the corner offer lists their saved accounts, see bg/universal.ts). */
  const providers = new Set<string>()
  for (const el of controls.slice(0, 800)) {
    if (performance.now() > deadline) { signals.uncertain = true; break }
    const text = controlText(el).trim()
    if ((!signals.accountMenu || !shellMenu) && ACCOUNT.test(text) && shown(el)) {
      signals.accountMenu = true
      shellMenu ||= !ACCOUNT_NAV.test(text)
    }
    if (!entry && safeEntry(el, signals.loginForm, text)) entry = el
    if (el.matches("a, button, [role=button]")) {
      const p = providerForControl(el, controlText(el))
      if (p && p !== "sso" && shown(el)) {
        providerEntry = true
        if (providerOf(p).hosts.length) providers.add(p)
      }
    }
  }
  if (controls.length > 800) signals.uncertain = true
  // A known provider's own account chooser, by its tiles' attributes only: no username is read or compared.
  const chooserPage = providerForPage(location.href)
  const chooser = !!chooserPage && isChooserPage(chooserPage, location.href) && isSignInPage(chooserPage, location.href) && hasChooserTile(openRoots(), shown)
  // A dashboard's stray provider button is not a sign-in entry.
  signals.entry = !!entry || (!signals.signOut && !signals.accountMenu && (providerEntry || chooser))
  const shownProviders = signals.signOut || signals.accountMenu ? [] : [...providers].sort()
  // "My Account" in a site's navigation, signed out as well (a bank's
  // header), is outweighed by its login page's own form: an empty, editable
  // username box and a password box on a login route. Not a profile menu or
  // an avatar, a locked or filled username (a signed-in "confirm it's you"),
  // or a password box alone; and provider buttons and entries stay unheard.
  if (signals.accountMenu && !shellMenu && signals.loginForm && signals.loginRoute && freshLogin(state)) signals.accountMenu = false
  return { signals, shellMenu, entry, chooser: chooser ? chooserPage.id : undefined, providers: shownProviders }
}

/** The login form shows an empty username box it may write and a password box. */
function freshLogin(state: PageState): boolean {
  const targets = state.targets()
  return targets.some((f) => f.role === "password" && shown(f.el)) &&
    targets.some((f) => IDENTIFIER_ROLES.includes(f.role) && shown(f.el) && !f.el.disabled && !f.el.readOnly && !f.el.value)
}

/**
 * Human-approved `browser-fill` (`agent: true`): a visible login form with an
 * editable username box (even when remembered by the site, or on `/`) and an
 * empty editable password box, with no `notSignIn` cues.
 */
function agentLoginForm(state: PageState): boolean {
  if (state.kind() !== "login") return false
  const targets = state.targets()
  if (asksNewPassword(targets)) return false
  const passwords = targets.filter((f) => f.role === "password" && shown(f.el))
  if (!passwords.length || passwords.some((f) => f.el.disabled || f.el.readOnly || !!f.el.value)) return false
  if (!targets.some((f) => IDENTIFIER_ROLES.includes(f.role) && shown(f.el) && !f.el.disabled && !f.el.readOnly)) return false
  return !formNotSignIn(targets)
}

/**
 * What of a sign-in the page shows, cheaply, for whether to ask the
 * background about an offer at all (see content.ts): its login or code
 * form (by snapshot), a sign-in path, a provider button, or else a visible
 * "Sign in" or "Sign out" control, plus transient challenge/uncertainty state
 * so a clearing Turnstile or error re-triggers the offer check.
 */
export function signInSignal(state: PageState, provider: boolean, roots: Array<Document | ShadowRoot>): string {
  const parts: string[] = []
  if (state.kind()) parts.push(`${state.kind()}:${state.form()}`)
  if (LOGIN_URL.test(location.pathname)) parts.push("path")
  if (provider) parts.push("provider")
  const cp = providerForPage(location.href)
  const onChooser = !!cp && isChooserPage(cp, location.href) && isSignInPage(cp, location.href)
  if (!parts.length && onChooser && hasChooserTile(roots, shown)) parts.push("chooser")
  if (!state.kind() && !onChooser) {
    const deadline = performance.now() + 10
    for (const el of deepQueryAll("a, button, [role=button]", roots).slice(0, 800)) {
      if (performance.now() > deadline) break
      const text = controlText(el).trim()
      if (safeEntry(el, false, text)) {
        parts.push("entry")
        break
      }
      // A visible Sign out: the background remembers the origin as signed in, so a later sign-in page there stays quiet.
      if (!parts.length && SIGN_OUT.test(text) && shown(el)) {
        parts.push("signout")
        break
      }
    }
  }
  if (!parts.length) return ""
  const facts = pageFacts(state.kind(), state.targets())
  if (facts.challenge) parts.push("challenge")
  if (document.hidden || window !== window.top || facts.error || (!!state.kind() && state.kind() !== "login")) parts.push("uncertain")
  return `${location.href}|${parts.join(",")}`
}

/**
 * Positive signed-in evidence (a visible sign-out control) with no login
 * form, challenge or uncertainty, from a fresh scan. An account menu is
 * uncertainty, not success.
 */
export function signedInHint(state: PageState): boolean {
  state.rescan()
  const { signals } = scan(state)
  return authState(signals) === "signed-in" && !signals.loginForm && !signals.challenge && !signals.uncertain
}

/**
 * Repeat checks on the same URL and form reuse the last scan for a moment;
 * `fresh` (the guarded pick) always scans. Each call mints its own action.
 */
export function authReport(state: PageState, fresh = false, agent = false): AuthReport {
  state.rescan()
  const key = `${location.href}\n${state.form()}\n${state.kind() ?? ""}\n${document.hidden}`
  const reuse =
    !fresh &&
    last &&
    last.key === key &&
    Date.now() - last.at < REPORT_MS &&
    !last.signals.challenge &&
    !last.signals.uncertain &&
    (last.signals.loginForm || !!last.entry || !!last.chooser || last.signals.signOut) &&
    (!last.entry || (last.entry.isConnected && safeEntry(last.entry, last.signals.loginForm)))
  if (!reuse) last = { key, at: Date.now(), ...scan(state) }
  const { signals, shellMenu, entry, chooser, providers } = last!
  const agentNavOverride =
    agent &&
    signals.accountMenu &&
    !shellMenu &&
    !signals.signOut &&
    signals.loginForm &&
    agentLoginForm(state)
  const result: AuthReport = {
    ...signals,
    ...(agentNavOverride ? { accountMenu: false } : {}),
    ...(providers.length ? { providers } : {}),
  }
  if (signals.loginForm || entry || chooser) {
    const id = newId()
    if (actions.size >= 8) actions.delete(actions.keys().next().value!)
    const target = signals.loginForm
      ? { kind: "form" as const, form: state.form() }
      : chooser
        ? { kind: "chooser" as const, chooser }
        : { kind: "entry" as const, element: entry! }
    actions.set(id, { ...target, url: location.href, at: Date.now() })
    result.action = id
  } else if (signals.entry) {
    // A provider button alone has no password form or entry element for
    // takeSignInAction: never store a dead handle in `actions`, and mark the
    // report `providerOnly` so password-only offers and agent preflight stay quiet.
    result.action = newId()
    result.providerOnly = true
  }
  return result
}

/** Consumes a fresh probe once, after the extension frame's guarded pick. */
export function takeSignInAction(id: string, state: PageState, account?: string): { kind: "form" } | { kind: "entry" | "tile"; element: HTMLElement } | null {
  const a = actions.get(id)
  actions.delete(id)
  if (!a || Date.now() - a.at > 5000 || a.url !== location.href || document.hidden || window !== window.top) return null
  state.rescan()
  if (a.kind === "entry") return a.element.isConnected && safeEntry(a.element, false) ? { kind: "entry", element: a.element } : null
  if (a.kind === "chooser") {
    const p = providerForPage(location.href)
    if (p?.id !== a.chooser || !isChooserPage(p, location.href) || !isSignInPage(p, location.href)) return null
    const tile = account ? findAccountTile(account, true) : null
    if (tile && shown(tile) && chooserHit(tile)) return { kind: "tile", element: tile }
    const other = findAnotherAccountControl()
    return other ? { kind: "entry", element: other } : null
  }
  return a.form === state.form() && state.kind() === "login" ? { kind: "form" } : null
}
