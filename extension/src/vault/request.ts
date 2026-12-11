// The vault page's requests to the extension's own vault (crates/ext-core's
// `Page`), through the background (`db:vault`, bg/local.ts).

import type { AutoLock } from "../bg/auto-lock"
import { send } from "../ui/dom"

type PageReply<T> = { ok: T } | { error: { code: string | null; message: string } }

/** Why the vault refused: its code (`wrong_passphrase`, `locked`, …) and words. */
export class VaultError extends Error {
  constructor(
    readonly code: string | null,
    message: string,
  ) {
    super(message)
  }
}

export async function ask<T = null>(type: string, fields: Record<string, unknown> = {}): Promise<T> {
  const reply = await send<PageReply<T>>({ type: "db:vault", request: { type, ...fields } })
  if (!reply) throw new VaultError(null, "Deadbolt didn’t answer. Reload the page and try again.")
  if ("error" in reply) throw new VaultError(reply.error.code, reply.error.message)
  return reply.ok
}

export type Strength = "too-short" | "weak" | "fair" | "strong"

export interface DeviceStatus {
  state: "ready" | "locked" | "not-set-up" | "unavailable"
  /** A join's vault, waiting for this device's passphrase. */
  joined?: { vault: string; inviter: string }
  device?: string
  vault?: string
}

export interface Field {
  name: string
  kind: string
  value: string
}

export interface Item {
  id: string
  short: string
  kind: string
  label: string
  detail: string | null
  fields: Field[]
  favorite: boolean
  tags: string[]
}

export interface Device {
  id: string
  name: string | null
  this: boolean
  online: boolean
  lastSeen: number | null
}

export interface KindSchema {
  kind: string
  singular: string
  plural: string
  primary: string | null
  fields: Array<{ name: string; kind: string; required: boolean; multiline: boolean }>
}

export const status = () => ask<DeviceStatus>("status")
export const strength = async (passphrase: string) => (await ask<{ strength: Strength }>("strength", { passphrase })).strength

export async function autoLock(set?: AutoLock): Promise<AutoLock | null> {
  return send<AutoLock>({ type: "db:auto-lock", ...(set ? { set } : {}) })
}

/** What this browser calls itself to the vault's other devices: "Chrome on macOS". */
export function deviceName(): string {
  const data = (navigator as Navigator & { userAgentData?: { brands?: Array<{ brand: string }>; platform?: string } }).userAgentData
  const brand = data?.brands?.map((b) => b.brand).find((b) => !/not.?a.?brand|chromium/i.test(b)) ?? "Chrome"
  const platform = data?.platform || (/Mac/.test(navigator.userAgent) ? "macOS" : /Win/.test(navigator.userAgent) ? "Windows" : /Linux/.test(navigator.userAgent) ? "Linux" : "")
  const name = brand.replace(/^Google /, "")
  return platform ? `${name} on ${platform}` : name
}
