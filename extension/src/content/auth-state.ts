// Page text never leaves this isolated world and is never compared with vault
// data. Only boolean evidence and an opaque action handle go back to the
// background. No cookies are inspected.
import { authState, type AuthReport, type AuthSignals } from "../auth-state"
import { IDENTIFIER_ROLES } from "../messages"
import { isChooserPage, isSignInPage, provider as providerOf, providerForPage } from "../signin"
import { controlText, isVisible, LOGIN_URL, providerForControl } from "./detect"
import { chooserHit, findAccountTile, findAnotherAccountControl, hasChooserTile } from "./chooser"
import { newId } from "./id"
import { pageFacts } from "./outcome"
import { deepQueryAll, openRoots } from "./shadow"
import type { PageState } from "./inline"

const ENTRY = /^(sign\s?in|log\s?in|login)(?:\s+to\s+.{1,60})?$/i
export const SIGN_OUT = /^(sign\s?out|log\s?out|logout|signout|sign off|log off|se déconnecter|déconnexion|abmelden|ausloggen|cerrar sesión)\b/i
const ACCOUNT = /^(my account|your account|account menu|profile menu|user menu|avatar)$/i
/** Of those, the labels a site's own navigation wears signed out too (a bank's header menu). */
const ACCOUNT_NAV = /^(my|your) account$/i
/** How long a page's scan answers repeat checks while its URL and form stay put. */
const REPORT_MS = 2000
const actions = new Map<string, { element?: HTMLElement; chooser?: string; form: number; url: string; at: number }>()
let last: { key: string; at: number; signals: AuthSignals; entry?: HTMLElement; chooser?: string; providers: string[] } | undefined

function shown(el: Element): boolean {
  if (!isVisible(el)) return false
  const r = el.getBoundingClientRect()
  return r.width > 0 && r.height > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth
}

function safeEntry(el: Element): el is HTMLElement {
  if (!(el instanceof HTMLElement) || !shown(el) || !ENTRY.test(controlText(el).trim()) || el.matches(":disabled, [aria-disabled=true]")) return false
  if (el instanceof HTMLAnchorElement) {
    try { return new URL(el.href).origin === location.origin && !el.target && !el.download } catch { return false }
  }
  return el instanceof HTMLButtonElement || el.getAttribute("role") === "button"
}

function scan(state: PageState): { signals: AuthSignals; entry?: HTMLElement; chooser?: string; providers: string[] } {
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
    if (!entry && safeEntry(el)) entry = el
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
  return { signals, entry, chooser: chooser ? chooserPage.id : undefined, providers: shownProviders }
}

/** The login form shows an empty username box it may write and a password box. */
function freshLogin(state: PageState): boolean {
  const targets = state.targets()
  return targets.some((f) => f.role === "password" && shown(f.el)) &&
    targets.some((f) => IDENTIFIER_ROLES.includes(f.role) && shown(f.el) && !f.el.disabled && !f.el.readOnly && !f.el.value)
}

/**
 * What of a sign-in the page shows, cheaply, for whether to ask the
 * background about an offer at all (see content.ts): its login or code
 * form (by snapshot), a sign-in path, a provider button, or else a visible
 * "Sign in" or "Sign out" control. Empty when it shows none of them.
 */
export function signInSignal(state: PageState, provider: boolean, roots: Array<Document | ShadowRoot>): string {
  const parts: string[] = []
  if (state.kind()) parts.push(`${state.kind()}:${state.form()}`)
  if (LOGIN_URL.test(location.pathname)) parts.push("path")
  if (provider) parts.push("provider")
  const cp = providerForPage(location.href)
  if (!parts.length && cp && isChooserPage(cp, location.href) && isSignInPage(cp, location.href) && hasChooserTile(roots, shown)) parts.push("chooser")
  if (!parts.length) {
    const deadline = performance.now() + 10
    for (const el of deepQueryAll("a, button, [role=button]", roots).slice(0, 800)) {
      if (performance.now() > deadline) break
      const text = controlText(el).trim()
      if (ENTRY.test(text) && safeEntry(el)) {
        parts.push("entry")
        break
      }
      // A visible Sign out: the background remembers the origin as signed in, so a later sign-in page there stays quiet.
      if (SIGN_OUT.test(text) && shown(el)) {
        parts.push("signout")
        break
      }
    }
  }
  return parts.length ? `${location.href}|${parts.join(",")}` : ""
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
export function authReport(state: PageState, fresh = false): AuthReport {
  state.rescan()
  const key = `${location.href}\n${state.form()}\n${state.kind() ?? ""}\n${document.hidden}`
  const reuse = !fresh && last && last.key === key && Date.now() - last.at < REPORT_MS && (!last.entry || last.entry.isConnected && safeEntry(last.entry))
  if (!reuse) last = { key, at: Date.now(), ...scan(state) }
  const { signals, entry, chooser, providers } = last!
  const result: AuthReport = { ...signals, ...(providers.length ? { providers } : {}) }
  // A provider button or chooser counts too: the offer's pick needs an
  // action, and takeSignInAction still finds nothing to do with one that has
  // neither a login form nor a sign-in entry element.
  if (signals.loginForm || entry || signals.entry) {
    const id = newId()
    if (actions.size >= 8) actions.delete(actions.keys().next().value!)
    actions.set(id, { ...(signals.loginForm ? {} : chooser ? { chooser } : { element: entry }), form: state.form(), url: location.href, at: Date.now() })
    result.action = id
  }
  return result
}

/** Consumes a fresh probe once, after the extension frame's guarded pick. */
export function takeSignInAction(id: string, state: PageState, account?: string): { kind: "form" } | { kind: "entry" | "tile"; element: HTMLElement } | null {
  const a = actions.get(id)
  actions.delete(id)
  if (!a || Date.now() - a.at > 5000 || a.url !== location.href || document.hidden || window !== window.top) return null
  state.rescan()
  if (a.element) return a.element.isConnected && safeEntry(a.element) ? { kind: "entry", element: a.element } : null
  if (a.chooser) {
    const p = providerForPage(location.href)
    if (p?.id !== a.chooser || !isChooserPage(p, location.href) || !isSignInPage(p, location.href)) return null
    const tile = account ? findAccountTile(account, true) : null
    if (tile && shown(tile) && chooserHit(tile)) return { kind: "tile", element: tile }
    const other = findAnotherAccountControl()
    return other ? { kind: "entry", element: other } : null
  }
  return a.form === state.form() && state.kind() === "login" ? { kind: "form" } : null
}
