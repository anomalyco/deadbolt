// Pure helpers of the background's filling (bg/autofill.ts): which logins a
// menu offers and what a pick asks the host for, the menu's site icons, and
// how a host error reads. Nothing here holds state of its own.

import { IDENTIFIER_ROLES, phoneLike, type FieldRole, type ToContent } from "../../messages"
import type { Account, FieldRules, Want } from "../../protocol"
import { exactSignInOrigin } from "../../auth-state"
import { isProviderPage, provider as providerOf } from "../../signin"
import { iconKey, storedIcon, type StoredIcon } from "../../ui/icon-store"
import { HostError } from "../backend"
import { hostHash } from "../site-icons"

export function wantFor(roles: FieldRole[], account: Pick<Account, "hasPassword" | "hasTotp">): Want[] {
  const want: Want[] = []
  if (roles.some((r) => IDENTIFIER_ROLES.includes(r))) want.push("username")
  if (roles.includes("password") && account.hasPassword) want.push("password")
  if (roles.includes("otp") && account.hasTotp) want.push("totp")
  return want
}

/**
 * What the menu offers under a field: on a code field, only logins with a
 * one-time password; on a phone field, only logins whose username is a
 * phone number; on a password field, logins with a password or a
 * "Sign in with …" (which shows as that, never as a fill).
 *
 * A login with no username (a key or a PIN saved as a login, say) can't
 * sign in to a form that asks for one: on a form with a username box
 * (`roles`), it's left out while another login has a username, and
 * anywhere else it comes last.
 */
export function menuAccounts(accounts: Account[], focused: FieldRole, roles: FieldRole[] = []): Account[] {
  if (focused === "otp") return accounts.filter((a) => a.hasTotp)
  // A phone box takes only a phone number: a login saved under an email or a name can't go in it.
  if (focused === "phone") return accounts.filter((a) => phoneLike(a.username))
  const offered = focused === "password" ? accounts.filter((a) => a.hasPassword || a.signIn) : accounts
  // A "Sign in with …" has no username of its own, and isn't one of these.
  const nameless = (a: Account) => !a.signIn && !a.username?.trim()
  const named = offered.filter((a) => !nameless(a))
  if (named.length === offered.length) return offered
  if (named.length && roles.some((r) => IDENTIFIER_ROLES.includes(r))) return named
  return [...named, ...offered.filter(nameless)]
}

/**
 * One row per person: a login of the site whose username is the account a
 * "Sign in with …" login saved for this exact origin signs in with (Ramp's
 * "ryan@" beside "Sign in with Google · ryan@") shows only as that provider
 * row. Not on that provider's own pages, where its own login is the one to
 * fill. The site's logins only: a provider account the site isn't linked
 * to never hides one (see UniversalSignIn).
 */
export function oneRowEach(accounts: Account[], origin: string): Account[] {
  const via = new Map<string, string[]>()
  for (const a of accounts) {
    const id = a.signIn?.account?.trim().toLowerCase()
    if (id && a.signIn && !isProviderPage(providerOf(a.signIn.provider), origin) && a.urls.some((u) => exactSignInOrigin(u, origin))) via.set(id, [...(via.get(id) ?? []), a.signIn.provider])
  }
  return accounts.filter((a) => a.signIn || !a.username || !via.has(a.username.trim().toLowerCase()))
}

/** How many rows the menu shows for these logins: a login with both a password and a sign-in-with has two. */
export const menuRowCount = (accounts: Account[], focused: FieldRole) =>
  accounts.reduce((n, a) => n + (a.signIn ? (a.hasPassword && focused !== "otp" ? 2 : 1) : 1), 0)

/** Logins whose username is exactly `identifier`, ignoring case. */
export function namedBy(accounts: Account[], identifier: string): Account[] {
  const id = identifier.trim().toLowerCase()
  return id ? accounts.filter((a) => a.username?.trim().toLowerCase() === id) : []
}

export const NO_FIT = "No password fits this site's rules."

export function generateError(err: unknown): string {
  if (err instanceof HostError && err.code === "failed") return NO_FIT
  if (err instanceof HostError && err.code === "weak") return "This site allows only weak passwords. Deadbolt won't make one."
  return fillError(err)
}

/**
 * What a surface frame asked for, within bounds: a height of 28 to 400 px,
 * a width of 28 (the save offer's dot) to 420, and the one mode a surface
 * may fold into (a pill).
 */
export function resizeMessage(token: string, height: number, width?: unknown, mode?: unknown, lift?: unknown): ToContent {
  const h = Number.isFinite(height) ? Math.min(Math.max(height, 28), 400) : 40
  const w = typeof width === "number" && Number.isFinite(width) ? Math.min(Math.max(width, 28), 420) : undefined
  return { type: "db:resize-menu", token, height: h, ...(w !== undefined ? { width: w } : {}), ...(mode === "pill" ? { mode: "pill" as const } : {}), ...(mode === "pill" && typeof lift === "number" && Number.isSafeInteger(lift) && lift > 0 ? { lift } : {}) }
}

/** The kept site icons for the hosts of `accounts`' first URLs, for the menu (see MenuLoadReply). */
export async function menuIcons(accounts: Account[]): Promise<Record<string, StoredIcon | null>> {
  const hosts = new Set<string>()
  for (const a of accounts) {
    try {
      const u = a.urls.find(Boolean)
      if (u) hosts.add(iconKey(new URL(u.includes("://") ? u : `https://${u}`).hostname))
    } catch {}
  }
  const icons: Record<string, StoredIcon | null> = {}
  for (const h of hosts) icons[h] = (await storedIcon(h)) ?? null
  return icons
}

/** chrome.storage.session: salted hashes of hosts whose icon a menu already dithered in this browser session. */
const REVEALED_KEY = "siteIconsRevealed"

/** Which of `hosts` no menu has revealed this browser session; they count as revealed from now. */
export async function firstReveals(hosts: string[]): Promise<string[]> {
  if (!hosts.length) return []
  const got = (await chrome.storage.session.get(REVEALED_KEY).catch(() => ({}))) as Record<string, unknown>
  const seen = Array.isArray(got[REVEALED_KEY]) ? (got[REVEALED_KEY] as string[]) : []
  // Kept as salted hashes (see hostHash): the session store names no sites.
  const hashes = await Promise.all(hosts.map(hostHash))
  const fresh = hosts.filter((_, i) => !seen.includes(hashes[i]))
  const added = hashes.filter((h) => !seen.includes(h))
  if (added.length) await chrome.storage.session.set({ [REVEALED_KEY]: [...added, ...seen].slice(0, 300) }).catch(() => {})
  return fresh
}

/** Rate limiting is the host pacing fills, not a fault: say so calmly. */
export function fillError(err: unknown): string {
  if (err instanceof HostError && err.code === "rate_limited") return "Filling too quickly. Try again in a moment."
  return (err as Error)?.message || "Couldn't fill."
}

/** A content script's field rules, kept to the documented fields. */
export function fieldRules(raw: unknown): FieldRules {
  const r = (typeof raw === "object" && raw !== null ? raw : {}) as Record<string, unknown>
  const text = (v: unknown) => (typeof v === "string" && v.length > 0 && v.length <= 1024 ? v : undefined)
  const length = (v: unknown) => (Number.isSafeInteger(v) && (v as number) > 0 && (v as number) < 1000 ? (v as number) : undefined)
  const required = Array.isArray(r.required) ? r.required.filter((set): set is string => typeof set === "string" && set.length > 0 && set.length <= 128).slice(0, 12) : []
  const rules: FieldRules = { rules: text(r.rules), confirmRules: text(r.confirmRules), minLength: length(r.minLength), maxLength: length(r.maxLength), allowed: text(r.allowed), ...(required.length ? { required } : {}) }
  return Object.fromEntries(Object.entries(rules).filter(([, v]) => v !== undefined)) as FieldRules
}

/** Validated, non-secret warning when a field's `maxlength` attribute refused a saved value. */
export function tooLongWarning(raw: unknown): string | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const { role, maxLength } = raw as { role?: unknown; maxLength?: unknown }
  if (!Number.isSafeInteger(maxLength) || (maxLength as number) < 1 || (maxLength as number) >= 1000) return undefined
  const what =
    role === "password" || role === "new-password"
      ? "Password"
      : role === "otp"
        ? "Verification code"
        : IDENTIFIER_ROLES.includes(role as FieldRole)
          ? role === "email"
            ? "Email"
            : "Username"
          : null
  return what ? `${what} is longer than this site's ${maxLength}-character limit.` : undefined
}
