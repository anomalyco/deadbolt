// Messages between the iOS Safari Web Extension (popup, background, content)
// and DeadboltSafari's native SFSafariWebExtensionHandler.
//
// Secrets (password, totp) flow only from the native handler to the background
// service worker and from there to the verified target frame's content script.
// They never return to the popup and never touch extension storage.

import type { FieldRole, FillValues } from "../messages"

export const SAFARI_NATIVE_APP = "anomaly.deadbolt.ios"

export type SafariErrorCode =
  | "cancelled"
  | "biometry_unavailable"
  | "expired"
  | "no_vaults"
  | "domain_mismatch"
  | "not_found"
  | "bad_request"
  | "failed"

export type SafariWantField = "username" | "password" | "totp"

/** Non-secret login metadata returned by lookup_site. */
export interface SafariAccount {
  /** "<64-hex vaultId>:<32-hex itemId>" */
  ref: string
  vault: string
  title: string
  username?: string
  hasPassword: boolean
  hasTotp: boolean
  urls: string[]
}

export type SafariNativeRequest =
  | { type: "lookup_site"; origin: string }
  | { type: "fill"; origin: string; ref: string; want: SafariWantField[] }

export type SafariNativeReply =
  | { type: "lookup_site"; site: string; accounts: SafariAccount[] }
  | { type: "fill"; username?: string; password?: string; totp?: string }
  | { type: "error"; code: SafariErrorCode; message: string }

export type SafariToBackground =
  | { type: "db-safari:popup-load"; tabId: number }
  | { type: "db-safari:popup-fill"; tabId: number; ref: string; expectedOrigin: string }

export type SafariPopupLoadReply =
  | {
      state: "ready"
      origin: string
      site: string
      accounts: SafariAccount[]
      hasForm: boolean
      reachable: boolean
    }
  | { state: "unfillable"; site?: string; reason: string }
  | { state: "error"; origin?: string; site?: string; code: SafariErrorCode; message: string }

export type SafariPopupFillReply =
  | { ok: true; filled: FieldRole[] }
  | { ok: false; code?: SafariErrorCode; message: string }

export type SafariToContent =
  | { type: "db-safari:probe"; expectedOrigin: string }
  | { type: "db-safari:fill"; expectedOrigin: string; values: FillValues }

/**
 * Verifies that the content script runs in the top-level document with a
 * non-opaque origin matching the browser-derived expectedOrigin. Refuses
 * subframes, sandboxed documents (origin "null"), and origin mismatches.
 */
export function isExpectedTopOrigin(
  actualOrigin: string,
  expectedOrigin: unknown,
  isTopFrame: boolean,
): boolean {
  if (!isTopFrame) return false
  if (typeof expectedOrigin !== "string" || !expectedOrigin || expectedOrigin === "null") return false
  return actualOrigin !== "null" && actualOrigin === expectedOrigin
}

export interface SafariProbeReply {
  hasForm: boolean
  roles: FieldRole[]
}

export interface SafariContentFillReply {
  ok: boolean
  filled: FieldRole[]
  reason?: string
}

const REF = /^[0-9a-f]{64}:[0-9a-f]{32}$/

const ERROR_CODES: Record<SafariErrorCode, true> = {
  cancelled: true,
  biometry_unavailable: true,
  expired: true,
  no_vaults: true,
  domain_mismatch: true,
  not_found: true,
  bad_request: true,
  failed: true,
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

const str = (v: unknown, max = 4096): string | undefined =>
  typeof v === "string" && v.length <= max ? v : undefined

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((s): s is string => typeof s === "string" && s.length <= 2048) : []

export const isSafariRef = (v: unknown): v is string => typeof v === "string" && REF.test(v)

const isErrorCode = (v: unknown): v is SafariErrorCode =>
  typeof v === "string" && Object.hasOwn(ERROR_CODES, v)

function parseAccount(v: unknown): SafariAccount | null {
  if (!isObject(v) || !isSafariRef(v.ref)) return null
  const title = str(v.title, 500)
  if (title === undefined) return null
  return {
    ref: v.ref,
    vault: str(v.vault, 500) ?? "",
    title,
    username: str(v.username, 500),
    hasPassword: v.hasPassword === true,
    hasTotp: v.hasTotp === true,
    urls: strings(v.urls),
  }
}

/** Validates a dictionary returned by SafariWebExtensionHandler. */
export function parseNativeReply(raw: unknown): SafariNativeReply | null {
  if (!isObject(raw) || typeof raw.type !== "string") return null
  switch (raw.type) {
    case "lookup_site": {
      const site = str(raw.site, 512)
      if (site === undefined || !Array.isArray(raw.accounts)) return null
      const accounts = raw.accounts.map(parseAccount).filter((a): a is SafariAccount => a !== null)
      return { type: "lookup_site", site, accounts }
    }
    case "fill":
      return {
        type: "fill",
        ...(str(raw.username, 1024) !== undefined ? { username: raw.username as string } : {}),
        ...(str(raw.password, 8192) !== undefined ? { password: raw.password as string } : {}),
        ...(str(raw.totp, 32) !== undefined ? { totp: raw.totp as string } : {}),
      }
    case "error": {
      const code = isErrorCode(raw.code) ? raw.code : "failed"
      const message = str(raw.message, 1024) ?? "Deadbolt couldn't finish that request."
      return { type: "error", code, message }
    }
    default:
      return null
  }
}
