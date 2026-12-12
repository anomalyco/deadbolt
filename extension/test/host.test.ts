import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { fillError, wantFor, menuAccounts } from "../src/bg/autofill"
import { HostError } from "../src/bg/backend"
import { Host } from "../src/bg/host"
import type { Status } from "../src/messages"
import { PROTOCOL, type Account } from "../src/protocol"

type Listener<T extends unknown[]> = (...args: T) => void

/** A native messaging port the test plays the host on. */
class FakePort {
  sent: Array<Record<string, unknown>> = []
  private messageListeners: Listener<[unknown]>[] = []
  private disconnectListeners: Listener<[]>[] = []
  onMessage = { addListener: (l: Listener<[unknown]>) => this.messageListeners.push(l) }
  onDisconnect = { addListener: (l: Listener<[]>) => this.disconnectListeners.push(l) }
  postMessage(message: Record<string, unknown>) {
    this.sent.push(structuredClone(message))
  }
  /** The host writes a message. */
  push(message: unknown) {
    for (const l of this.messageListeners) l(message)
  }
  /** The host exits, with the browser's reason in lastError. */
  exit(lastError?: string) {
    chromeStub.runtime.lastError = lastError ? { message: lastError } : undefined
    for (const l of this.disconnectListeners) l()
    chromeStub.runtime.lastError = undefined
  }
  last() {
    return this.sent[this.sent.length - 1]
  }
}

/** This profile's install secret, as hello sends it (bg/profile.ts). */
const PROFILE = "ab".repeat(32)

const chromeStub = { runtime: { lastError: undefined as { message: string } | undefined } }
;(globalThis as unknown as { chrome: unknown }).chrome = chromeStub

const tick = () => new Promise((r) => setTimeout(r, 0))
const hello = (id: unknown, status = "ready", extra: Record<string, unknown> = {}) => ({
  id,
  type: "hello",
  protocol: PROTOCOL,
  version: "0.4.0",
  status,
  capabilities: ["list", "fill", "check", "save", "generate"],
  ...extra,
})

let ports: FakePort[]
let host: Host
let statuses: Status[]

beforeEach(() => {
  ports = []
  host = new Host((name) => {
    expect(name).toBe("anomaly.deadbolt.browser")
    const port = new FakePort()
    ports.push(port)
    return port as unknown as chrome.runtime.Port
  }, () => PROFILE)
  statuses = []
  host.onChange((s) => statuses.push(s))
})

afterEach(() => {
  // Stop any reconnect timer.
  ports.at(-1)?.exit()
})

describe("Host", () => {
  test("a locked connection takes one-way diagnostics without consuming a request id", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "locked", { detail: "Locked" }))
    await ready
    host.postDiagnostic({ type: "diag", data: { event: "fill_refused", reason: "locked", surface: "agent", roles: [] } })
    expect(ports[0].last()).not.toHaveProperty("id")
    expect(ports[0].last().type).toBe("diag")
    expect(host.status.state).toBe("locked")
    const next = host.hello()
    expect(ports[0].last().id).toBe(2)
    ports[0].push(hello(2))
    await next
  })

  test("unlocked but not enrolled reads as locked with enroll, and a not_enrolled answer while ready asks hello once", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "locked", { enroll: true, touchIdReady: true, detail: "Connect this browser to Deadbolt to fill passwords" }))
    await ready
    expect(host.status).toEqual({ state: "locked", detail: "Connect this browser to Deadbolt to fill passwords", touchId: true, enroll: true })
    // Already offering to connect: no second hello.
    const early = host.send({ type: "list", origin: "https://github.com" }).catch((e: HostError) => e.code)
    ports[0].push({ id: 2, type: "error", code: "not_enrolled", message: "this browser isn't connected" })
    expect(await early).toBe("not_enrolled")
    expect(ports[0].sent.length).toBe(2)
    // Forgotten while ready: hello says so.
    const again = host.hello()
    ports[0].push(hello(3))
    await again
    const list = host.send({ type: "list", origin: "https://github.com" }).catch((e: HostError) => e.code)
    ports[0].push({ id: 4, type: "error", code: "not_enrolled", message: "this browser isn't connected" })
    expect(await list).toBe("not_enrolled")
    expect(ports[0].last()).toEqual({ type: "hello", profile: PROFILE, id: 5 })
  })

  test("a request made while hello reads the profile from storage is written after hello, never before", async () => {
    const port = new FakePort()
    let give!: (profile: string) => void
    const h = new Host(() => port as unknown as chrome.runtime.Port, () => new Promise<string>((resolve) => (give = resolve)))
    const ready = h.connect()
    const list = h.send({ type: "list", origin: "https://github.com" }).catch((e: HostError) => e.code)
    await tick()
    expect(port.sent).toEqual([])
    give(PROFILE)
    await tick()
    expect(port.sent.map((m) => m.type)).toEqual(["hello", "list"])
    expect(port.sent[0]).toEqual({ type: "hello", profile: PROFILE, id: 1 })
    port.push(hello(1))
    await ready
    port.push({ id: 2, type: "list", site: "github.com", accounts: [] })
    expect(await list).not.toBe("not_enrolled")
  })

  test("connect sends hello with a numeric id and follows its status", async () => {
    const ready = host.connect()
    expect(ports).toHaveLength(1)
    expect(ports[0].sent).toEqual([{ type: "hello", profile: PROFILE, id: 1 }])
    ports[0].push(hello(1))
    await ready
    expect(host.status).toEqual({ state: "ready", version: "0.4.0" })
  })

  test("every hello is heard, with the extension version Deadbolt put in its directory", async () => {
    const heard: Array<string | undefined> = []
    const stop = host.onHello((reply) => heard.push(reply.extensionVersion))
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    // A changed push asks hello again: each answer is heard, not only a status change.
    ports[0].push({ type: "changed", change: "unlocked" })
    ports[0].push(hello(2, "ready", { extensionVersion: "0.0.0.253" }))
    await tick()
    expect(heard).toEqual([undefined, "0.0.0.253"])
    stop()
    ports[0].push({ type: "changed", change: "locked" })
    void host.hello()
    await tick()
    ports[0].push(hello(3))
    await tick()
    expect(heard).toHaveLength(2)
  })

  test("locked, not set up and unavailable come straight from hello", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "locked", { detail: "Unlock Deadbolt" }))
    await ready
    expect(host.status).toEqual({ state: "locked", detail: "Unlock Deadbolt" })
  })

  test("a locked hello that says Touch ID is ready marks the status, for the menu's unlock row", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "locked", { detail: "Unlock Deadbolt", touchIdReady: true }))
    await ready
    expect(host.status).toEqual({ state: "locked", detail: "Unlock Deadbolt", touchId: true })
  })

  test("a locked push says whether Touch ID can unlock now, and sends no hello (which would start a stopping daemon)", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    ports[0].push({ type: "changed", change: "locked", touchIdReady: true })
    expect(host.status).toEqual({ state: "locked", detail: "Unlock Deadbolt to fill passwords", touchId: true })
    ports[0].push({ type: "changed", change: "unlocked" })
    ports[0].push(hello(2))
    await tick()
    ports[0].push({ type: "changed", change: "locked" })
    expect(host.status).toEqual({ state: "locked", detail: "Unlock Deadbolt to fill passwords" })
    expect(ports[0].sent.map((m) => m.type)).toEqual(["hello", "hello"])
  })

  test("a slow hello never undoes a newer locked push", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    // A hello goes out (a locked error asked for one) and, before it answers,
    // the vault locks: the push is the newer word.
    void host.hello()
    ports[0].push({ type: "changed", change: "locked", touchIdReady: true })
    ports[0].push(hello(2))
    await tick()
    expect(host.status).toEqual({ state: "locked", detail: "Unlock Deadbolt to fill passwords", touchId: true })
    // A push that only says the vault's items changed speaks for no status: the hello answers as usual.
    ports[0].push({ type: "changed", change: "unlocked" })
    ports[0].push({ type: "changed", change: "items" })
    ports[0].push(hello(3))
    await tick()
    expect(host.status).toEqual({ state: "ready", version: "0.4.0" })
  })

  test("overlapping started and unlocked hellos settle at ready, whatever order they answer in", async () => {
    // The vault starts and unlocks before either hello is answered: two hellos
    // are out at once, and only the newer one's status counts.
    const overlapping = async (order: [number, number]) => {
      const port = new FakePort()
      const h = new Host(() => port as unknown as chrome.runtime.Port, () => PROFILE)
      const ready = h.connect()
      port.push(hello(1))
      await ready
      port.push({ type: "changed", change: "started" })
      port.push({ type: "changed", change: "unlocked" })
      expect(port.sent.map((m) => m.type)).toEqual(["hello", "hello", "hello"])
      for (const id of order) port.push(id === 2 ? hello(2, "locked", { detail: "Unlock Deadbolt" }) : hello(3))
      await tick()
      return h.status
    }
    // The older hello (started, locked) answers first, then the newer.
    expect(await overlapping([2, 3])).toEqual({ state: "ready", version: "0.4.0" })
    // The newer answers first: the older one landing after must not undo it.
    expect(await overlapping([3, 2])).toEqual({ state: "ready", version: "0.4.0" })
  })

  test("unlock-prompt that unlocked with no push asks hello, so a waiting menu sees ready", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "locked", { touchIdReady: true }))
    await ready
    const asked = host.unlockPrompt()
    await tick()
    expect(ports[0].last()).toEqual({ type: "unlock-prompt", id: 2 })
    ports[0].push({ id: 2, type: "unlock-prompt", app: false })
    expect(await asked).toEqual({ type: "unlock-prompt", app: false })
    expect(ports[0].last()).toEqual({ type: "hello", profile: PROFILE, id: 3 })
    ports[0].push(hello(3))
    await tick()
    expect(host.status).toEqual({ state: "ready", version: "0.4.0" })
    // Deadbolt's window came forward instead: the passphrase's `unlocked` push will say.
    const app = host.unlockPrompt()
    await tick()
    ports[0].push({ id: 4, type: "unlock-prompt", app: true })
    await app
    expect(ports[0].sent).toHaveLength(4)
  })

  test("a different protocol version is unavailable, not ready", async () => {
    const ready = host.connect()
    ports[0].push(hello(1, "ready", { protocol: PROTOCOL + 1 }))
    await ready
    expect(host.status.state).toBe("unavailable")
  })

  test("requests are matched to replies by id, in any order", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const a = host.send({ type: "list", origin: "https://github.com" })
    const b = host.send({ type: "list", origin: "https://gitlab.com" })
    expect(ports[0].sent.slice(1)).toEqual([
      { type: "list", origin: "https://github.com", id: 2 },
      { type: "list", origin: "https://gitlab.com", id: 3 },
    ])
    ports[0].push({ id: 3, type: "list", site: "gitlab.com", accounts: [] })
    ports[0].push({ id: 2, type: "list", site: "github.com", accounts: [] })
    expect((await a).site).toBe("github.com")
    expect((await b).site).toBe("gitlab.com")
  })

  test("a passkey ceremony names its id for a cancel and takes its own reply type", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    let named = 0
    const get = host.send({ type: "passkey-get", origin: "https://example.com", ref: "r", challenge: "AA", userVerification: "preferred" }, { timeout: 1000, onId: (id) => (named = id) })
    expect(named).toBe(2)
    const cancel = host.send({ type: "passkey-cancel", request: named })
    ports[0].push({ id: 3, type: "passkey-cancelled", found: true })
    ports[0].push({ id: 2, type: "error", code: "cancelled", message: "the passkey request was cancelled" })
    expect(await cancel).toEqual({ type: "passkey-cancelled", found: true })
    expect(await get.catch((e: HostError) => e.code)).toBe("cancelled")
    const list = host.send({ type: "passkey-list", origin: "https://example.com" })
    ports[0].push({ id: 4, type: "list", site: "example.com", accounts: [] })
    expect(await list.catch((e: HostError) => e.message)).toBe("Expected a passkeys reply, got list.")
  })

  test("error replies reject with the host's code", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const fill = host.send({ type: "fill", origin: "https://github.com", ref: "x", want: ["password"] })
    ports[0].push({ id: 2, type: "error", code: "domain_mismatch", message: "That login is for another site." })
    const err = await fill.catch((e) => e)
    expect(err).toBeInstanceOf(HostError)
    expect(err.code).toBe("domain_mismatch")
  })

  test("rate_limited is its own code, and reads calmly when filling", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const fill = host.send({ type: "fill", origin: "https://github.com", ref: "x", want: ["password"] })
    ports[0].push({ id: 2, type: "error", code: "rate_limited", message: "too many fills" })
    const err = await fill.catch((e) => e)
    expect(err.code).toBe("rate_limited")
    expect(fillError(err)).toBe("Filling too quickly. Try again in a moment.")
    expect(host.status.state).toBe("ready")
    expect(ports[0].sent).toHaveLength(2)
  })

  test("a locked error while ready asks hello again", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const list = host.send({ type: "list", origin: "https://github.com" })
    ports[0].push({ id: 2, type: "error", code: "locked", message: "Deadbolt is locked." })
    await list.catch(() => {})
    expect(ports[0].last()).toEqual({ type: "hello", profile: PROFILE, id: 3 })
    ports[0].push(hello(3, "locked"))
    await tick()
    expect(host.status.state).toBe("locked")
  })

  test("a request aborted while the port reconnects is never written", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    ports[0].exit("gone")
    const stop = new AbortController()
    let named: number | undefined
    const get = host.send({ type: "passkey-get", origin: "https://example.com", ref: "r", challenge: "AA", userVerification: "preferred" }, { onId: (id) => (named = id), signal: stop.signal })
    expect(ports).toHaveLength(2)
    expect(ports[1].sent.map((m) => m.type)).toEqual(["hello"])
    stop.abort()
    ports[1].push(hello(ports[1].sent[0].id))
    expect(await get.catch((e: HostError) => e.code)).toBe("cancelled")
    expect(ports[1].sent.map((m) => m.type)).toEqual(["hello"])
    expect(named).toBeUndefined()
    // Already aborted: not even a connect.
    expect(await host.send({ type: "passkey-cancel", request: 1 }, { signal: stop.signal }).catch((e: HostError) => e.code)).toBe("cancelled")
    expect(ports[1].sent.map((m) => m.type)).toEqual(["hello"])
  })

  test("requests time out", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const err = await host.send({ type: "list", origin: "https://github.com" }, { timeout: 5 }).catch((e) => e)
    expect(err.code).toBe("timeout")
  })

  test("a request that finds no daemon is the daemon stopping: no hello, which would start it again", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    expect(host.status.state).toBe("ready")
    const changes: Array<string | undefined> = []
    host.onChange((_s, change) => changes.push(change))
    // The request beat the host's `stopped` push here.
    const list = host.send({ type: "list", origin: "https://github.com" }).catch((e: HostError) => e.code)
    ports[0].push({ id: ports[0].sent[1].id, type: "error", code: "locked", message: "Deadbolt isn't running" })
    expect(await list).toBe("locked")
    expect(host.status).toEqual({ state: "stopped" })
    expect(changes).toEqual(["stopped"])
    expect(ports[0].sent.map((m) => m.type)).toEqual(["hello", "list"])
    // The daemon is back: the host says so, and only then is it asked.
    ports[0].push({ type: "changed", change: "started" })
    expect(ports[0].sent.map((m) => m.type)).toEqual(["hello", "list", "hello"])
  })

  test("a locked answer from a daemon that is there is followed with a hello", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const list = host.send({ type: "list", origin: "https://github.com" }).catch((e: HostError) => e.code)
    ports[0].push({ id: ports[0].sent[1].id, type: "error", code: "locked", message: "the vault is locked" })
    expect(await list).toBe("locked")
    expect(ports[0].sent.map((m) => m.type)).toEqual(["hello", "list", "hello"])
  })

  test("changed pushes: locked, items, stopped, unlocked", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const changes: Array<string | undefined> = []
    host.onChange((_s, change) => changes.push(change))

    ports[0].push({ type: "changed", change: "locked" })
    expect(host.status.state).toBe("locked")

    // A daemon that went away isn't a locked vault: nothing offers to unlock it.
    ports[0].push({ type: "changed", change: "stopped" })
    expect(host.status).toEqual({ state: "stopped" })
    // Stopped must not send hello: hello would start the daemon again.
    expect(ports[0].sent).toHaveLength(1)

    ports[0].push({ type: "changed", change: "unlocked" })
    expect(ports[0].last()).toEqual({ type: "hello", profile: PROFILE, id: 2 })
    ports[0].push(hello(2))
    await tick()
    expect(host.status.state).toBe("ready")

    ports[0].push({ type: "changed", change: "items" })
    expect(changes).toEqual(["locked", "stopped", "unlocked", "items"])
  })

  test("a missing host manifest is not-installed, and reconnects back off", async () => {
    const ready = host.connect()
    ports[0].exit("Specified native messaging host not found.")
    await ready
    expect(host.status).toEqual({ state: "not-installed" })
    // Opening the popup tries again right away.
    void host.reconnectNow()
    expect(ports).toHaveLength(2)
    ports[1].push(hello(2))
    await tick()
    expect(host.status.state).toBe("ready")
  })

  test("a connectNative that throws on its first try doesn't wedge the next connect", async () => {
    let tries = 0
    host = new Host((name) => {
      expect(name).toBe("anomaly.deadbolt.browser")
      if (++tries === 1) throw new Error("No such native application anomaly.deadbolt.browser")
      const port = new FakePort()
      ports.push(port)
      return port as unknown as chrome.runtime.Port
    }, () => PROFILE)
    await host.connect()
    expect(host.status.state).toBe("disconnected")
    // After installing Deadbolt, opening the popup connects at once: the failed promise is never left as `ready`.
    const again = host.reconnectNow()
    expect(ports).toHaveLength(1)
    expect(ports[0].sent).toEqual([{ type: "hello", profile: PROFILE, id: 1 }])
    ports[0].push(hello(1))
    await again
    expect(host.status).toEqual({ state: "ready", version: "0.4.0" })
  })

  test("the host exiting rejects pending requests and reports why", async () => {
    const ready = host.connect()
    ports[0].push(hello(1))
    await ready
    const list = host.send({ type: "list", origin: "https://github.com" })
    ports[0].exit("Native host has exited.")
    const err = await list.catch((e) => e)
    expect(err.code).toBe("disconnected")
    expect(host.status).toEqual({ state: "disconnected", message: "Native host has exited." })
    expect(statuses.map((s) => s.state)).toEqual(["ready", "disconnected"])
  })

  test("replies with ids nobody asked for, and junk, are ignored", async () => {
    const ready = host.connect()
    ports[0].push({ id: 99, type: "list", site: "x", accounts: [] })
    ports[0].push("garbage")
    ports[0].push(hello(1))
    await ready
    expect(host.status.state).toBe("ready")
  })
})

const account = (over: Partial<Account> = {}): Account => ({
  ref: "r",
  vault: "Personal",
  title: "GitHub",
  username: "octocat",
  hasPassword: true,
  hasTotp: false,
  urls: [],
  ...over,
})

describe("what a fill asks for", () => {
  test("only values the page has fields for", () => {
    expect(wantFor(["email"], account())).toEqual(["username"])
    expect(wantFor(["username", "password"], account())).toEqual(["username", "password"])
    expect(wantFor(["password"], account())).toEqual(["password"])
  })

  test("a code only when the login has one", () => {
    expect(wantFor(["otp"], account())).toEqual([])
    expect(wantFor(["otp"], account({ hasTotp: true }))).toEqual(["totp"])
  })

  test("new-password fields never get a saved password", () => {
    expect(wantFor(["email", "new-password"], account())).toEqual(["username"])
  })

  test("the menu on a code field lists only logins with codes", () => {
    const list = [account({ ref: "a" }), account({ ref: "b", hasTotp: true })]
    expect(menuAccounts(list, "otp").map((a) => a.ref)).toEqual(["b"])
    expect(menuAccounts(list, "email").map((a) => a.ref)).toEqual(["a", "b"])
    expect(menuAccounts([account({ hasPassword: false })], "password")).toEqual([])
  })
})
