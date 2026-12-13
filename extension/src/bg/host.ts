// The one connection to `deadbolt browser-host`. The service worker keeps a
// single native port open (an open port also keeps the worker alive), sends
// hello on every connect, reconnects with backoff when the host goes away,
// and turns `changed` pushes into a status that the popup and menus follow.

import { diag } from "./diag"
import type { Notice } from "../protocol"
import type { Status } from "../messages"
import { NATIVE_HOST, parseHostMessage, PROTOCOL, REPLY_TYPE, type BrowserLogin, type Capability, type Change, type ErrorReply, type HelloReply, type Reply, type ReplyFor, type RequestBody, type UnlockPromptReply } from "../protocol"
import { cancelled, HostError, type Listener, type SendOptions, type VaultBackend } from "./backend"
import { installSecret } from "./profile"

const TIMEOUT_MS = 30_000
/**
 * `unlock-prompt` waits on the user at Touch ID, which the daemon gives 60 s
 * (biometric::PROMPT_TIMEOUT), then, for a profile not yet connected, at
 * Touch ID or Deadbolt's approval card again (60 s), then on the host.
 */
export const UNLOCK_TIMEOUT_MS = 150_000
/** `open-app` starts Deadbolt when it isn't running, as `deadbolt app` does. */
export const OPEN_APP_TIMEOUT_MS = 30_000
const BACKOFF_MS = [1_000, 2_000, 5_000, 10_000, 30_000, 60_000]

interface Pending {
  resolve: (reply: Reply) => void
  reject: (error: HostError) => void
  timer: ReturnType<typeof setTimeout>
}

/**
 * What the host answers a request that found no daemon at the socket
 * (crates/cli's browser/host/protocol.rs NOT_RUNNING): `locked` by code,
 * since the protocol has no nearer one, and these words.
 */
const NOT_RUNNING = /^Deadbolt isn't running/

/** The browser's message when no manifest for the host is installed. */
const NOT_FOUND = /native messaging host not found/i

export class Host implements VaultBackend {
  private port: chrome.runtime.Port | null = null
  private nextId = 1
  private pending = new Map<number, Pending>()
  private attempt = 0
  private retry: ReturnType<typeof setTimeout> | undefined
  private listeners = new Set<Listener>()
  private hellos = new Set<(hello: HelloReply) => void>()
  private logins = new Set<(login: BrowserLogin) => void>()
  private ready: Promise<void> | null = null
  status: Status = { state: "connecting" }
  /** What the host said it can do in its last hello. */
  capabilities: Capability[] = []
  /** Bumped by every hello sent and every status change: an answer older than the newest word says nothing when it lands. */
  private seq = 0
  /** The `seq` of the newest status: a hello that went out before it is the older word, and says nothing. */
  private statusAt = 0
  /**
   * Settles once the hello under way has been written. The host pins this
   * profile from it, so every other request waits for it: one written first
   * (while hello reads the profile from storage, on a cold start) would
   * name no profile, and get nothing.
   */
  private helloWritten: Promise<void> | null = null

  constructor(
    private connectNative: (name: string) => chrome.runtime.Port = (name) => chrome.runtime.connectNative(name),
    private profile: () => string | Promise<string> = installSecret,
  ) {}

  onChange(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  /** Hears every hello the host answers, whether or not the status changed (bg/reload.ts reads its `extensionVersion`). */
  onHello(listener: (hello: HelloReply) => void): () => void {
    this.hellos.add(listener)
    return () => this.hellos.delete(listener)
  }

  /** Hears agent sign-in steps (`preflight`, `go`, `cancel`) pushed by `browser-host`. */
  onLogin(listener: (login: BrowserLogin) => void): () => void {
    this.logins.add(listener)
    return () => this.logins.delete(listener)
  }

  private setStatus(status: Status, change?: Change, at = ++this.seq) {
    this.statusAt = at
    // A missing helper stays missing across popup retries. Don't trigger
    // another retry by announcing the same failure as a change.
    if (!change && JSON.stringify(this.status) === JSON.stringify(status)) return
    this.status = status
    this.notify(status, change)
  }

  /** Tells listeners the status, which hasn't changed (the vault's items did): no word on a hello already out. */
  private notify(status: Status, change?: Change) {
    for (const listener of this.listeners) listener(status, change)
  }

  /** Connects if needed and resolves once hello has been answered (or failed). */
  connect(): Promise<void> {
    if (this.ready) return this.ready
    clearTimeout(this.retry)
    const ready = new Promise<void>((resolve) => {
      let port: chrome.runtime.Port
      try {
        port = this.connectNative(NATIVE_HOST)
      } catch (err) {
        this.disconnected(String((err as Error)?.message ?? err))
        return resolve()
      }
      this.port = port
      port.onMessage.addListener((raw) => this.received(raw))
      port.onDisconnect.addListener(() => {
        if (this.port !== port) return
        this.disconnected(chrome.runtime.lastError?.message ?? "Deadbolt's browser helper stopped.")
        resolve()
      })
      void this.hello().finally(resolve)
    })
    // A connectNative that threw has already disconnected: its retry timer
    // and reconnectNow must find `ready` clear, not a promise that resolved
    // with no port (see disconnected).
    if (this.port) this.ready = ready
    return ready
  }

  /** Asks the host how Deadbolt is doing. Hello also starts the daemon. */
  async hello(change?: Change): Promise<void> {
    // Each hello takes a place when it goes out, and another once it is
    // written: two hellos overlapping (a `started` and an `unlocked`) are
    // answered in whatever order, and only the newer hello's word counts.
    let at = ++this.seq
    let written!: () => void
    const writing = new Promise<void>((resolve) => (written = resolve))
    this.helloWritten = writing
    try {
      // Which browser profile this is: the host sends it with every daemon request.
      const known = this.profile()
      const profile = typeof known === "string" ? known : await known
      const reply = await this.send({ type: "hello", profile }, {
        onId: () => {
          at = ++this.seq
          // Posted in the same turn as onId: what waits on it is written after.
          queueMicrotask(written)
        },
      })
      this.attempt = 0
      this.capabilities = reply.capabilities
      for (const listener of this.hellos) listener(reply)
      // A newer hello or `changed` push arrived while this one was out, and it
      // is the newer word: a slow answer must never undo it (a `locked` after
      // an edit, or after the vault unlocked, say).
      if (at < this.statusAt) return
      if (reply.protocol !== PROTOCOL) {
        const detail = `This extension speaks protocol ${PROTOCOL}, but Deadbolt speaks ${reply.protocol}. Update both.`
        this.setStatus({ state: "unavailable", detail }, change, at)
      } else if (reply.status === "ready") this.setStatus({ state: "ready", version: reply.version }, change, at)
      else this.setStatus({ state: reply.status, detail: reply.detail, ...(reply.touchIdReady ? { touchId: true } : {}), ...(reply.enroll ? { enroll: true as const } : {}) }, change, at)
    } catch (err) {
      if (err instanceof HostError && err.code === "disconnected") return
      // So must a failure that a newer hello, or the port's own going away, has already answered.
      if (at < this.statusAt) return
      this.setStatus({ state: "unavailable", detail: (err as Error).message }, change, at)
    } finally {
      written()
      if (this.helloWritten === writing) this.helloWritten = null
    }
  }

  /**
   * `onId` hears the request's id, which `passkey-cancel` names. A request
   * whose `signal` aborts before it's written, while the port reconnects
   * say, is never written.
   */
  async send<T extends keyof ReplyFor>(body: Extract<RequestBody, { type: T }>, { timeout = TIMEOUT_MS, onId, signal }: SendOptions = {}): Promise<ReplyFor[T]> {
    if (signal?.aborted) throw cancelled()
    if (body.type !== "hello" && this.helloWritten) await this.helloWritten
    if (!this.port) await this.connect()
    const port = this.port
    if (!port) throw new HostError("disconnected", disconnectedMessage(this.status))
    // Nothing is awaited from here to postMessage.
    if (signal?.aborted) throw cancelled()
    const id = this.nextId++
    onId?.(id)
    const reply = await new Promise<Reply>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new HostError("timeout", "Deadbolt didn't answer in time."))
      }, timeout)
      this.pending.set(id, { resolve, reject, timer })
      try {
        port.postMessage({ ...body, id })
      } catch (err) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(new HostError("disconnected", String((err as Error)?.message ?? err)))
      }
    })
    if (reply.type === "error") {
      const error = reply as ErrorReply
      if (error.code === "locked" && this.status.state === "ready") {
        // No daemon: the request beat the host's `stopped` here. Hello would
        // start again one that was stopped on purpose (an update's, a quit),
        // so this is that `stopped`, and the host says `started` for the next.
        if (NOT_RUNNING.test(error.message)) this.changed("stopped")
        // Else the vault locked under us; follow it.
        else void this.hello()
      }
      // This profile isn't connected (forgotten, say): hello says so, and the menu offers to connect it.
      // Once: a status that already offers that needs no second hello.
      const offered = this.status.state === "locked" && this.status.enroll === true
      if (error.code === "not_enrolled" && body.type !== "hello" && !offered) void this.hello()
      throw new HostError(error.code, error.message)
    }
    const expected = REPLY_TYPE[body.type as T]
    if (reply.type !== expected) throw new HostError("failed", `Expected a ${expected} reply, got ${reply.type}.`)
    return reply as ReplyFor[T]
  }

  /** No connection, pending request, retry or status change for diagnostics. */
  postDiagnostic(notice: Notice) {
    try { this.port?.postMessage(notice) } catch { /* disconnected */ }
  }

  private received(raw: unknown) {
    const message = parseHostMessage(raw)
    if (!message) return
    if (message.kind === "changed") return this.changed(message.change, message.touchIdReady === true)
    if (message.kind === "login") {
      for (const listener of this.logins) listener(message.login)
      return
    }
    if (typeof message.id !== "number") return
    const pending = this.pending.get(message.id)
    if (!pending) return
    this.pending.delete(message.id)
    clearTimeout(pending.timer)
    pending.resolve(message.reply)
  }

  /**
   * Asks the host to unlock (see bg/unlock.ts). Touch ID that unlocked, or a
   * vault that already was, may come with no `unlocked` push this port
   * hears (a daemon started just now): hello says where it stands then.
   */
  async unlockPrompt(): Promise<UnlockPromptReply> {
    const reply = await this.send({ type: "unlock-prompt" }, { timeout: UNLOCK_TIMEOUT_MS })
    if (!reply.app && this.status.state !== "ready") void this.hello("unlocked")
    return reply
  }

  /** Brings Deadbolt's window forward ("Open Deadbolt"), starting it if needed. */
  async openApp(): Promise<void> {
    // Capabilities arrive with hello: a popup that just opened has none yet.
    if (!this.port) await this.reconnectNow()
    else await this.connect()
    if (!this.capabilities.includes("open-app")) throw new HostError("failed", "This Deadbolt can't open the app.")
    await this.send({ type: "open-app" }, { timeout: OPEN_APP_TIMEOUT_MS })
  }

  /** `touchId`: on `locked`, the host says Touch ID can unlock it now, as hello does. */
  private changed(change: Change, touchId = false) {
    switch (change) {
      case "locked":
        this.setStatus({ state: "locked", detail: "Unlock Deadbolt to fill passwords", ...(touchId ? { touchId: true } : {}) }, change)
        break
      case "stopped":
        // Hello would start the daemon again; wait for `started`, which the
        // host sends once a daemon runs again. A host that couldn't watch the
        // daemon never says `stopped`; a request's answer does then (send).
        // Never `locked`: no vault is waiting on a passphrase, and a menu
        // offering to unlock one would be lying through a one-second update.
        this.setStatus({ state: "stopped" }, change)
        break
      case "unlocked":
      case "started":
        void this.hello(change)
        break
      case "items":
        this.notify(this.status, change)
        break
    }
  }

  private disconnected(message: string) {
    this.port = null
    diag("host_disconnected", "bg", "disconnected")
    this.ready = null
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer)
      p.reject(new HostError("disconnected", message))
      this.pending.delete(id)
    }
    this.setStatus(NOT_FOUND.test(message) ? { state: "not-installed" } : { state: "disconnected", message })
    const delay = BACKOFF_MS[Math.min(this.attempt++, BACKOFF_MS.length - 1)]
    clearTimeout(this.retry)
    this.retry = setTimeout(() => void this.connect(), delay)
  }

  /** Try again now, e.g. when the popup opens after `deadbolt browser install`. */
  reconnectNow(): Promise<void> {
    if (this.port) return this.ready ?? Promise.resolve()
    this.attempt = 0
    return this.connect()
  }
}

export function disconnectedMessage(status: Status): string {
  if (status.state === "not-installed") return "Deadbolt's browser helper isn't installed."
  if (status.state === "disconnected") return status.message
  return "Deadbolt isn't connected."
}
