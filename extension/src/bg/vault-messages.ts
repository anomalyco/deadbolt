// Messages between the service worker (bg/local.ts), the offscreen document
// (offscreen.ts) and its vault worker (vault-worker.ts). They start with
// `db-vault:`, which the background's `db:` listener and the extension's
// pages ignore; each side checks the sender's exact URL.

export const VAULT_REQUEST = "db-vault:request"
export const VAULT_LOCK = "db-vault:lock"
export const VAULT_EVENT = "db-vault:event"

/** What the vault says on its own. `stopped`: its worker failed, and with it the unlocked vault. */
export type VaultEvent = "locked" | "unlocked" | "items" | "devices" | "stopped"

/**
 * Service worker to offscreen: one request. `browser`: a page's request
 * (`deadbolt_proto::browser`); `page`: one of the extension's own pages'
 * (crates/ext-core's `Page`). Both are JSON text, answered as JSON text.
 */
export interface VaultRequest {
  type: typeof VAULT_REQUEST
  kind: "browser" | "page"
  json: string
}
/** Service worker to offscreen: lock now, and end the worker holding the keys. Answered with true. */
export interface VaultLock {
  type: typeof VAULT_LOCK
}
/** Offscreen to service worker. */
export interface VaultEventMessage {
  type: typeof VAULT_EVENT
  event: VaultEvent
}

/** The vault's answer, or why there is none. */
export type VaultResponse = { json: string } | { error: string }

/** Offscreen document to its worker. */
export type WorkerRequest = { id: number; kind: "browser" | "page"; json: string } | { id: number; kind: "lock" }
/**
 * Worker to offscreen. `fatal`: the engine itself failed (a WebAssembly
 * trap, such as a Rust panic), so its memory can't be trusted: the worker is
 * ended, and the next request starts a fresh, locked one.
 */
export type WorkerResponse = { id: number; json: string } | { id?: number; error: string; fatal?: true } | { event: VaultEvent }
