// The extension as a Deadbolt device of its own: no CLI, app or native host.
// The Rust device (crates/ext-core, compiled to wasm) runs in a worker that
// an offscreen document owns, because the service worker sleeps after ~30 s
// and the unlocked vault, its sync and its pairing have to outlive that. This
// class is the service worker's side: it keeps the offscreen document open,
// sends it the background's requests and the extension pages', follows the
// device's status, and locks it on the lock setting's rules (bg/auto-lock.ts).
//
// Record's logs (`learn`) never reach the vault: they're kept here, in
// IndexedDB (bg/learn-log.ts), locked or not, as the native host keeps them
// outside the daemon.

import type { Status } from "../messages"
import { parseHostMessage, PROTOCOL, REPLY_TYPE, type Capability, type Change, type ErrorCode, type ReplyFor, type RequestBody, type UnlockPromptReply } from "../protocol"
import { cancelled, HostError, type Listener, type SendOptions, type VaultBackend } from "./backend"
import { appendLearnLine, deleteLearnLog, learnLog, learnSession } from "./learn-log"
import { VAULT_EVENT, VAULT_LOCK, VAULT_REQUEST, type VaultEventMessage, type VaultRequest, type VaultResponse } from "./vault-messages"

export const OFFSCREEN_PAGE = "offscreen.html"
export const VAULT_PAGE = "vault.html"
const TIMEOUT_MS = 30_000
/** Page requests that run the passphrase KDF, or wait on another device. */
const SLOW_MS: Partial<Record<string, number>> = {
  create: 120_000,
  unlock: 120_000,
  "join-start": 120_000,
  "join-finish": 120_000,
  "change-passphrase": 120_000,
  forget: 120_000,
  "device-add": 60_000,
  "device-add-wait": 6 * 60_000,
}
/** Requests whose passkey ceremony may check the passphrase. */
const CEREMONY_MS = 120_000

/** What the vault answers a page: its value, or why not. */
export type PageReply<T = unknown> = { ok: T } | { error: { code: ErrorCode | null; message: string } }

/**
 * Wrong passphrases in a row, and until when another try is refused: after
 * three, 1 s, then 2, 4, … up to a minute. In chrome.storage.session so a
 * restarted service worker keeps counting.
 */
const TRIES_KEY = "deadbolt.passphraseTries"
const FREE_TRIES = 3
const MAX_WAIT_MS = 60_000
export const backoff = (fails: number) => (fails < FREE_TRIES ? 0 : Math.min(MAX_WAIT_MS, 1000 * 2 ** (fails - FREE_TRIES)))

/** The offscreen document's side, as the service worker reaches it (a fake in tests). */
export interface Offscreen {
  request(message: VaultRequest): Promise<VaultResponse>
  lock(): Promise<void>
}

let creating: Promise<void> | null = null

async function ensureDocument() {
  const url = chrome.runtime.getURL(OFFSCREEN_PAGE)
  const found = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] })
  if (found.length) return
  creating ??= chrome.offscreen
    .createDocument({ url: OFFSCREEN_PAGE, reasons: [chrome.offscreen.Reason.WORKERS], justification: "Deadbolt's vault runs in a worker that outlives the service worker." })
    .catch((err: Error) => {
      // Another call made it first.
      if (!/single offscreen/i.test(err.message)) throw err
    })
    .finally(() => (creating = null))
  await creating
}

export const chromeOffscreen: Offscreen = {
  async request(message) {
    await ensureDocument()
    return chrome.runtime.sendMessage(message) as Promise<VaultResponse>
  },
  async lock() {
    const url = chrome.runtime.getURL(OFFSCREEN_PAGE)
    const found = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] })
    if (found.length) await chrome.runtime.sendMessage({ type: VAULT_LOCK })
  },
}

/** A page's request that counts as using Deadbolt, for the idle lock. */
const USES = new Set<string>(["fill", "save", "fill-form", "save-form", "generate", "passkey-create", "passkey-get"])

export class LocalVault implements VaultBackend {
  status: Status = { state: "connecting" }
  capabilities: Capability[] = []
  /** Bumped by every status change: an answer older than the newest word says nothing when it lands. */
  private seq = 0
  private statusAt = 0
  private listeners = new Set<Listener>()
  private ready: Promise<void> | null = null
  private nextId = 1
  /** Hears each use, for the idle lock. */
  used: () => void = () => {}

  constructor(
    private offscreen: Offscreen = chromeOffscreen,
    private openUnlock: () => Promise<void> = openUnlockPage,
  ) {}

  /** Follows the offscreen document's events. Call once, in the service worker. */
  listen() {
    const OFFSCREEN = chrome.runtime.getURL(OFFSCREEN_PAGE)
    chrome.runtime.onMessage.addListener((message: { type?: unknown }, sender) => {
      if (message?.type !== VAULT_EVENT || sender.id !== chrome.runtime.id || sender.url !== OFFSCREEN) return
      this.heard((message as VaultEventMessage).event)
    })
  }

  /** What the device said on its own. */
  heard(event: VaultEventMessage["event"]) {
    switch (event) {
      case "locked":
        this.setStatus({ state: "locked", detail: "Unlock Deadbolt to fill passwords", device: true }, "locked")
        break
      case "unlocked":
      case "stopped":
        void this.hello(event === "unlocked" ? "unlocked" : undefined)
        break
      case "items":
      case "devices":
        this.notify(this.status, "items")
        break
    }
  }

  onChange(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  private setStatus(status: Status, change?: Change, at = ++this.seq) {
    this.statusAt = at
    // A popup load asks for a fresh hello. Echoing it as a change would
    // make the popup load again, even when the vault hasn't changed.
    if (!change && JSON.stringify(this.status) === JSON.stringify(status)) return
    this.status = status
    this.notify(status, change)
  }

  private notify(status: Status, change?: Change) {
    for (const listener of this.listeners) listener(status, change)
  }

  connect(): Promise<void> {
    this.ready ??= this.hello()
    return this.ready
  }

  reconnectNow(): Promise<void> {
    return this.ready ? this.ready.then(() => this.hello()) : this.connect()
  }

  async hello(change?: Change): Promise<void> {
    const at = ++this.seq
    try {
      const reply = await this.send({ type: "hello" })
      if (at < this.statusAt) return
      this.capabilities = [...reply.capabilities, "learn", "learn-files"]
      if (reply.protocol !== PROTOCOL) this.setStatus({ state: "unavailable", detail: "Deadbolt's vault speaks another protocol. Reload the extension.", device: true }, change, at)
      else if (reply.status === "ready") this.setStatus({ state: "ready", version: reply.version, device: true }, change, at)
      else if (reply.status === "locked") this.setStatus({ state: "locked", detail: "Unlock Deadbolt to fill passwords", device: true }, change, at)
      else this.setStatus({ state: reply.status, ...(reply.detail ? { detail: reply.detail } : {}), device: true }, change, at)
    } catch (err) {
      if (at < this.statusAt) return
      this.setStatus({ state: "unavailable", detail: (err as Error).message, device: true }, change, at)
    }
  }

  private async ask(kind: "browser" | "page", body: Record<string, unknown>, timeout: number, signal?: AbortSignal): Promise<string> {
    if (signal?.aborted) throw cancelled()
    let timer: ReturnType<typeof setTimeout> | undefined
    const answer = this.offscreen.request({ type: VAULT_REQUEST, kind, json: JSON.stringify(body) })
    const waited = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new HostError("timeout", "Deadbolt didn't answer in time.")), timeout)
      signal?.addEventListener("abort", () => reject(cancelled()), { once: true })
    })
    try {
      const response = await Promise.race([answer, waited])
      if (!response) throw new HostError("failed", "Deadbolt's vault isn't running.")
      if ("error" in response) throw new HostError("failed", response.error)
      return response.json
    } finally {
      clearTimeout(timer)
    }
  }

  async send<T extends keyof ReplyFor>(body: Extract<RequestBody, { type: T }>, { timeout, onId, signal }: SendOptions = {}): Promise<ReplyFor[T]> {
    const id = this.nextId++
    onId?.(id)
    const request = body as RequestBody
    if (request.type === "learn" || request.type === "learn-read" || request.type === "learn-delete") return (await this.learn(request)) as ReplyFor[T]
    const ceremony = body.type === "passkey-create" || body.type === "passkey-get"
    const json = await this.ask("browser", body, timeout ?? (ceremony ? CEREMONY_MS : TIMEOUT_MS), signal)
    let raw: unknown
    try {
      raw = JSON.parse(json)
    } catch {
      throw new HostError("failed", "Deadbolt's vault gave an answer it couldn't read.")
    }
    const message = parseHostMessage({ ...(raw as object), id })
    if (!message || message.kind !== "reply") throw new HostError("failed", "Deadbolt's vault gave an answer it couldn't read.")
    const reply = message.reply
    if (reply.type === "error") {
      // The vault locked under us: follow it.
      if (reply.code === "locked" && this.status.state === "ready") void this.hello()
      throw new HostError(reply.code, reply.message)
    }
    const expected = REPLY_TYPE[body.type as T]
    if (reply.type !== expected) throw new HostError("failed", `Expected a ${expected} reply, got ${reply.type}.`)
    if (USES.has(body.type)) this.used()
    return reply as ReplyFor[T]
  }

  /** Record's logs, kept here rather than in the vault. */
  private async learn(body: Extract<RequestBody, { type: "learn" | "learn-read" | "learn-delete" }>): Promise<unknown> {
    if (!learnSession(body.session)) throw new HostError("bad_request", "session is a lowercase UUID")
    if (body.type === "learn") {
      const why = await appendLearnLine(body.session, body.line)
      if (why) throw new HostError("bad_request", why)
      return { type: "learned" }
    }
    if (body.type === "learn-delete") return { type: "learn-deleted", found: await deleteLearnLog(body.session) }
    const log = await learnLog(body.session)
    if (!log) throw new HostError("not_found", "no such recording")
    const text = log.lines.map((line) => line + "\n").join("")
    return { type: "learn-text", text: text.slice(body.offset ?? 0), next: null }
  }

  /**
   * "Unlock Deadbolt" in a page's menu: the passphrase is typed in the
   * extension's own popup (or, where that can't open, its vault page), never
   * beside a page's fields. `app`: the unlock happens there, and the status
   * says when it has.
   */
  async unlockPrompt(): Promise<UnlockPromptReply> {
    if (this.status.state === "ready") return { type: "unlock-prompt", app: false }
    await this.openUnlock()
    return { type: "unlock-prompt", app: true }
  }

  /** One of the extension's own pages' requests (crates/ext-core's `Page`). */
  async page<T = unknown>(body: { type: string; [key: string]: unknown }): Promise<PageReply<T>> {
    const checks = body.type === "unlock"
    if (checks) {
      const wait = await this.waitBeforeTry()
      if (wait > 0) return { error: { code: "rate_limited", message: `Too many wrong passphrases. Try again in ${Math.ceil(wait / 1000)} s.` } }
    }
    let reply: PageReply<T>
    try {
      reply = JSON.parse(await this.ask("page", body, SLOW_MS[body.type] ?? TIMEOUT_MS)) as PageReply<T>
    } catch (err) {
      return { error: { code: null, message: (err as Error).message } }
    }
    if (checks) await this.counted("error" in reply && reply.error.code === "wrong_passphrase")
    if (!("error" in reply)) this.used()
    if (["create", "unlock", "join-finish", "lock", "forget"].includes(body.type)) await this.hello()
    return reply
  }

  /** Locks now: the vault's worker ends, and its keys with it. */
  async lock(): Promise<void> {
    await this.offscreen.lock().catch(() => {})
    if (this.status.state === "ready") this.setStatus({ state: "locked", detail: "Unlock Deadbolt to fill passwords", device: true }, "locked")
  }

  private async waitBeforeTry(): Promise<number> {
    const tries = ((await chrome.storage.session.get(TRIES_KEY))[TRIES_KEY] as { fails: number; at: number } | undefined) ?? { fails: 0, at: 0 }
    return Math.max(0, tries.at + backoff(tries.fails) - Date.now())
  }

  private async counted(wrong: boolean) {
    const tries = ((await chrome.storage.session.get(TRIES_KEY))[TRIES_KEY] as { fails: number; at: number } | undefined) ?? { fails: 0, at: 0 }
    await chrome.storage.session.set({ [TRIES_KEY]: wrong ? { fails: tries.fails + 1, at: Date.now() } : { fails: 0, at: 0 } })
  }
}

/** The popup, where the passphrase is typed; the vault page where it can't open. */
async function openUnlockPage() {
  try {
    await chrome.action.openPopup()
  } catch {
    await chrome.tabs.create({ url: chrome.runtime.getURL(`${VAULT_PAGE}#unlock`) })
  }
}
