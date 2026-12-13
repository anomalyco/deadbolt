// The extension's own vault, as the background sees it (bg/local.ts), over a
// fake offscreen document; and the auto-lock rules (bg/auto-lock.ts).

import { beforeEach, describe, expect, test } from "bun:test"
import { cleanAutoLock, DEFAULT_AUTO_LOCK, idleOver } from "../src/bg/auto-lock"
import { HostError } from "../src/bg/backend"
import { backoff, LocalVault, type Offscreen } from "../src/bg/local"
import type { VaultRequest, VaultResponse } from "../src/bg/vault-messages"
import type { Status } from "../src/messages"
import { PROTOCOL } from "../src/protocol"
import { installChrome, type FakeChrome } from "./chrome"

let fake: FakeChrome

/** A vault that answers browser requests with `browser` and page requests with `page`. */
function offscreen(browser: (body: Record<string, unknown>) => unknown, page: (body: Record<string, unknown>) => unknown = () => ({ ok: null })) {
  const asked: VaultRequest[] = []
  let locks = 0
  const off: Offscreen = {
    async request(message): Promise<VaultResponse> {
      asked.push(message)
      const body = JSON.parse(message.json) as Record<string, unknown>
      return { json: JSON.stringify(message.kind === "browser" ? browser(body) : page(body)) }
    },
    async lock() {
      locks++
    },
  }
  return { off, asked, locks: () => locks }
}

const hello = (status: string) => ({ type: "hello", protocol: PROTOCOL, version: "0.1.0", status, capabilities: ["list", "fill", "unlock-prompt"] })

beforeEach(() => {
  fake = installChrome()
})

describe("LocalVault", () => {
  test("hello says where the device stands, as its own", async () => {
    for (const [said, state] of [
      ["ready", "ready"],
      ["locked", "locked"],
      ["not-set-up", "not-set-up"],
    ] as const) {
      const { off } = offscreen(() => hello(said))
      const vault = new LocalVault(off, async () => {})
      await vault.connect()
      expect(vault.status.state).toBe(state)
      expect((vault.status as Status & { device?: true }).device).toBe(true)
      expect(vault.capabilities).toContain("learn")
    }
  })

  test("popup status checks don't feed back into more loads, but real changes still notify", async () => {
    let state = "ready"
    const { off } = offscreen(() => hello(state))
    const vault = new LocalVault(off)
    await vault.connect()
    const events: string[] = []
    vault.onChange((status, change) => events.push(change ?? status.state))
    await vault.reconnectNow()
    expect(events).toEqual([])
    vault.heard("items")
    state = "locked"
    await vault.reconnectNow()
    await vault.reconnectNow()
    expect(events).toEqual(["items", "locked"])
  })

  test("a vault that doesn't answer is unavailable, never ready", async () => {
    const off: Offscreen = { request: async () => ({ error: "Deadbolt's vault didn't start." }), lock: async () => {} }
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    expect(vault.status).toMatchObject({ state: "unavailable", device: true })
  })

  test("replies are checked, and errors keep their codes", async () => {
    const { off } = offscreen((body) => {
      if (body.type === "hello") return hello("ready")
      if (body.type === "list") return { type: "list", site: "example.com", accounts: [] }
      if (body.type === "fill") return { type: "error", code: "domain_mismatch", message: "not this site's" }
      return { type: "fill", values: {} }
    })
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    expect(await vault.send({ type: "list", origin: "https://example.com" })).toEqual({ type: "list", site: "example.com", accounts: [] })
    const err = await vault.send({ type: "fill", origin: "https://example.com", ref: "a".repeat(64) + ":" + "b".repeat(32), want: ["password"] }).catch((e) => e)
    expect(err).toBeInstanceOf(HostError)
    expect((err as HostError).code).toBe("domain_mismatch")
    const wrong = await vault.send({ type: "check", origin: "https://example.com", password: "x" }).catch((e) => e)
    expect((wrong as HostError).message).toContain("Expected a check reply")
  })

  test("a vault that locked under a request is followed", async () => {
    let status = "ready"
    const { off } = offscreen((body) => (body.type === "hello" ? hello(status) : { type: "error", code: "locked", message: "Deadbolt is locked" }))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    status = "locked"
    await vault.send({ type: "list", origin: "https://example.com" }).catch(() => {})
    await new Promise((r) => setTimeout(r, 0))
    expect(vault.status.state).toBe("locked")
  })

  test("its events move the status, and tell listeners the items changed", async () => {
    const { off } = offscreen(() => hello("ready"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    const heard: Array<[string, string | undefined]> = []
    vault.onChange((s, change) => heard.push([s.state, change]))
    vault.heard("items")
    vault.heard("locked")
    expect(heard).toEqual([
      ["ready", "items"],
      ["locked", "locked"],
    ])
  })

  test("Unlock from a page's menu opens the extension's own unlock, never a field in the page", async () => {
    let opened = 0
    const { off } = offscreen(() => hello("locked"))
    const vault = new LocalVault(off, async () => {
      opened++
    })
    await vault.connect()
    expect(await vault.unlockPrompt()).toEqual({ type: "unlock-prompt", app: true })
    expect(opened).toBe(1)
  })

  test("Record's logs never reach the vault", async () => {
    const { off, asked } = offscreen(() => hello("locked"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    const err = await vault.send({ type: "learn-delete", session: "not a session" }).catch((e) => e)
    expect((err as HostError).code).toBe("bad_request")
    expect(asked.map((a) => JSON.parse(a.json).type)).toEqual(["hello"])
  })

  test("wrong passphrases back off after three", async () => {
    let checks = 0
    const { off } = offscreen(
      () => hello("locked"),
      () => {
        checks++
        return { error: { code: "wrong_passphrase", message: "wrong passphrase" } }
      },
    )
    const vault = new LocalVault(off, async () => {})
    for (let i = 0; i < 3; i++) await vault.page({ type: "unlock", passphrase: "nope" })
    const fourth = await vault.page({ type: "unlock", passphrase: "nope" })
    expect(checks).toBe(3)
    expect("error" in fourth && fourth.error.code).toBe("rate_limited")
    expect(backoff(2)).toBe(0)
    expect(backoff(3)).toBe(1000)
    expect(backoff(20)).toBe(60_000)
  })

  test("Lock ends the vault's worker", async () => {
    const { off, locks } = offscreen(() => hello("ready"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    await vault.lock()
    expect(locks()).toBe(1)
    expect(vault.status.state).toBe("locked")
  })
})

describe("auto-lock", () => {
  test("locks once the chosen minutes have gone unused, never with none chosen", () => {
    const now = 10 * 60 * 60_000
    expect(idleOver({ idleMinutes: 15, withSystem: true }, now - 14 * 60_000, now)).toBe(false)
    expect(idleOver({ idleMinutes: 15, withSystem: true }, now - 15 * 60_000, now)).toBe(true)
    expect(idleOver({ idleMinutes: 0, withSystem: true }, 0, now)).toBe(false)
    expect(idleOver({ idleMinutes: 5, withSystem: true }, undefined, now)).toBe(false)
  })

  test("a setting it doesn't know falls back to the default", () => {
    expect(cleanAutoLock({ idleMinutes: 7, withSystem: "yes" })).toEqual(DEFAULT_AUTO_LOCK)
    expect(cleanAutoLock({ idleMinutes: 60, withSystem: false })).toEqual({ idleMinutes: 60, withSystem: false })
    expect(cleanAutoLock(null)).toEqual(DEFAULT_AUTO_LOCK)
    void fake
  })
})
