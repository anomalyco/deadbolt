import { afterEach, beforeEach, describe, expect, jest, test } from "bun:test"
import { Autofill } from "../src/bg/autofill"
import { HostError } from "../src/bg/backend"
import { TOLD_MS, unlockFailure } from "../src/bg/unlock"
import type { RequestBody } from "../src/protocol"
import { ACCOUNTS, fakeHost, installChrome, menuSender, pageSender, settle, SITE, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome
let host: FakeHost
let autofill: Autofill
/** What the host answers `unlock-prompt` with, or throws. */
let prompted: () => unknown

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  host.host.capabilities.push("unlock-prompt")
  const send = host.host.send.bind(host.host)
  prompted = () => ({ type: "unlock-prompt", app: false })
  host.host.send = (async (req: RequestBody, options?: unknown) => {
    if (req.type !== "unlock-prompt") return send(req as never, options as never)
    host.requests.push(req)
    return prompted()
  }) as typeof host.host.send
  autofill = new Autofill(host.host)
  host.setStatus({ state: "locked", touchId: true })
})

afterEach(() => {
  autofill.unlocker.clear()
})

const prompts = () => host.requests.filter((r) => r.type === "unlock-prompt")
const lists = () => host.requests.filter((r) => r.type === "list")
const delivered = (type: string) => fake.delivered.filter((d) => d.message.type === type)

/** A locked login field's menu, open in the top page. */
async function lockedMenu(): Promise<string> {
  const { token, rows } = await autofill.query(pageSender(), ["email", "password"], "email", 1, true)
  expect(rows).toBe(1)
  return token!
}

describe("unlocking from the locked menu", () => {
  test("the locked menu offers to unlock with Touch ID; picking it asks the host and keeps the menu waiting", async () => {
    const token = await lockedMenu()
    expect(await autofill.menuLoad(token, menuSender(), SITE)).toEqual({ kind: "status", status: { state: "locked", touchId: true }, unlock: true })
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: true, app: false })
    expect(prompts()).toEqual([{ type: "unlock-prompt" }])
    expect(autofill.unlocker.pending).toMatchObject({ tabId: 1, token })
  })

  test("once the vault is ready, the open menu lists the site's logins in place, with focus in it", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    // Deadbolt's window came forward; the passphrase is typed there, later.
    prompted = () => ({ type: "unlock-prompt", app: true })
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: true, app: true })
    expect(fake.sent).toEqual([])
    host.setStatus({ state: "ready", version: "0" })
    await settle()
    expect(autofill.unlocker.pending).toBeNull()
    expect(lists().map((r) => r.origin)).toEqual([SITE])
    expect(fake.sent).toContainEqual({ type: "db:menu-refresh", token })
    expect(delivered("db:menu-resumed").map((d) => d.message)).toEqual([{ type: "db:menu-resumed", token }])
    // The same menu, its token unchanged, now loads the logins.
    expect(await autofill.menuLoad(token, menuSender(), SITE)).toMatchObject({ kind: "accounts", site: "example.com", accounts: ACCOUNTS })
  })

  test("a site with nothing saved lists that in place, and keeps focus in its field", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req: RequestBody, options?: unknown) =>
      req.type === "list" ? (host.requests.push(req), { type: "list", site: "example.com", accounts: [] }) : send(req as never, options as never)) as typeof host.host.send
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: true, app: false })
    host.setStatus({ state: "ready", version: "0" })
    await settle()
    expect(fake.sent).toContainEqual({ type: "db:menu-refresh", token })
    expect(delivered("db:menu-resumed")).toEqual([])
  })

  test("without Touch ID the row says Unlock Deadbolt, and the vault's later unlock still resumes it", async () => {
    host.setStatus({ state: "locked" })
    const token = await lockedMenu()
    const load = await autofill.menuLoad(token, menuSender(), SITE)
    expect(load).toEqual({ kind: "status", status: { state: "locked" }, unlock: true })
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: true, app: false })
    host.setStatus({ state: "ready", version: "0" })
    await settle()
    expect(fake.sent).toContainEqual({ type: "db:menu-refresh", token })
  })

  test("Touch ID cancelled: the menu says so, and a later unlock elsewhere doesn't take it over", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    prompted = () => {
      throw new HostError("cancelled", "Touch ID was cancelled")
    }
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: false, message: "Touch ID was cancelled." })
    expect(autofill.unlocker.pending).toBeNull()
    host.setStatus({ state: "ready", version: "0" })
    await settle()
    expect(fake.sent).toEqual([])
    expect(delivered("db:menu-resumed")).toEqual([])
  })

  test("another document's menu can't unlock, and a host that can't unlock from here is never asked", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    // Another document's menu can't use the token.
    expect(await autofill.menuUnlock(token, menuSender({ documentId: "other-menu" }))).toEqual({ ok: false, message: "This menu has expired." })
    expect(prompts()).toEqual([])
    // An older host: no row that unlocks, and nothing asked of it.
    host.host.capabilities = host.host.capabilities.filter((c) => c !== "unlock-prompt")
    expect(await autofill.menuLoad(token, menuSender(), SITE)).toEqual({ kind: "status", status: { state: "locked", touchId: true } })
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: false, message: "Unlock Deadbolt in its app, then come back." })
    expect(prompts()).toEqual([])
  })
})

describe("an unlock that didn't happen says why, and asks how Deadbolt stands", () => {
  const failed = (code: string, message: string) => new HostError(code as HostError["code"], message)

  test.each([
    [failed("cancelled", "Touch ID was cancelled"), "Touch ID was cancelled."],
    [failed("rate_limited", "slow down"), "Too many tries. Wait a moment, then try again."],
    [failed("disconnected", "Deadbolt's browser helper stopped."), "Deadbolt's browser helper isn't connected. Reconnecting…"],
    [failed("timeout", "no answer"), "Deadbolt didn't answer in time. Try again."],
    [failed("locked", "Set up Deadbolt first, in its app"), "Deadbolt isn't set up yet. Open Deadbolt to set it up."],
    [failed("failed", "a newer Deadbolt daemon is running (protocol 9, this is 8)"), "A newer Deadbolt is running than this browser helper. Update Deadbolt, then try again."],
    [failed("failed", "a daemon of another build is running"), "Another build of Deadbolt is running. Quit it, then try again."],
    [failed("failed", "couldn't open Deadbolt: no such app"), "Couldn't open Deadbolt. Open it yourself, then unlock it there."],
    [failed("locked", "Deadbolt isn't running"), "Deadbolt isn't running. Open Deadbolt, then unlock it there."],
    [failed("failed", "not talking to the daemon: the daemon (pid 7) runs another program"), "Another copy of Deadbolt is running. Quit it, then try again."],
    [failed("failed", "the Deadbolt daemon running here (pid 7) serves another store: a, not b"), "Deadbolt is running for another vault here. Quit it, then try again."],
    [failed("failed", "the daemon did not start; see the log"), "Deadbolt couldn't start. Open Deadbolt, then try again."],
    [failed("failed", "starting the daemon from a path: no such file"), "Deadbolt couldn't start. Open Deadbolt, then try again."],
    [failed("failed", "something else"), "Couldn't unlock here. Open Deadbolt to unlock it."],
    [new Error("not the host's"), "Couldn't unlock here. Open Deadbolt to unlock it."],
  ])("%p", (err, message) => {
    expect(unlockFailure(err)).toBe(message)
  })

  test("a daemon the helper can't talk to: the menu says so, and the status is asked for again", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    prompted = () => {
      throw failed("failed", "a newer Deadbolt daemon is running (protocol 9, this is 8)")
    }
    expect(await autofill.menuUnlock(token, menuSender())).toEqual({ ok: false, message: "A newer Deadbolt is running than this browser helper. Update Deadbolt, then try again." })
    expect(host.asked).toEqual(["hello"])
    expect(autofill.unlocker.pending).toBeNull()
    // The menu that heard why is the one kept through the status that follows.
    expect(autofill.unlocker.told(token)).toBe(true)
    expect(autofill.unlocker.told("another")).toBe(false)
  })

  test("a port that has gone is connected to again; the user's own cancel asks nothing", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    prompted = () => {
      throw failed("disconnected", "Deadbolt's browser helper stopped.")
    }
    expect(await autofill.menuUnlock(token, menuSender())).toMatchObject({ ok: false, message: "Deadbolt's browser helper isn't connected. Reconnecting…" })
    expect(host.asked).toEqual(["reconnect"])
    prompted = () => {
      throw failed("cancelled", "Touch ID was cancelled")
    }
    await autofill.menuUnlock(token, menuSender())
    expect(host.asked).toEqual(["reconnect"])
  })
})

describe("a menu over a vault that went away", () => {
  const closed = () => delivered("db:close-menu").map((d) => (d.message as { token?: string }).token)
  /** Lets what was sent land, with the clock held still. */
  const ticks = async () => {
    for (let i = 0; i < 50; i++) await Promise.resolve()
  }

  test("an open list closes when Deadbolt locks or stops, and holds no reload", async () => {
    for (const status of [{ state: "locked", touchId: true }, { state: "stopped" }, { state: "unavailable", detail: "gone" }, { state: "disconnected", message: "gone" }] as const) {
      host.setStatus({ state: "ready", version: "0.0.0" })
      const { token } = await autofill.query(pageSender(), ["email", "password"], "email", 1, true)
      expect(autofill.busy()).toBe(true)
      host.setStatus(status)
      await settle()
      expect(closed()).toContain(token)
      expect(autofill.busy()).toBe(false)
      expect(autofill.menuOpen()).toBe(false)
    }
  })

  test("a locked menu stays through another locked, and goes when Deadbolt stops", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    // Hello answered again, or Touch ID became ready: still locked, still its menu.
    host.setStatus({ state: "locked" })
    await settle()
    expect(closed()).toEqual([])
    expect(autofill.busy()).toBe(true)
    host.setStatus({ state: "stopped" })
    await settle()
    expect(closed()).toEqual([token])
    expect(autofill.busy()).toBe(false)
  })

  test("the menu waiting on its own unlock stays while locked, and goes with the helper", async () => {
    const token = await lockedMenu()
    await autofill.menuLoad(token, menuSender(), SITE)
    prompted = () => ({ type: "unlock-prompt", app: true })
    await autofill.menuUnlock(token, menuSender())
    expect(autofill.unlocker.waiting(token)).toBe(true)
    host.setStatus({ state: "locked" })
    await settle()
    expect(closed()).toEqual([])
    host.setStatus({ state: "disconnected", message: "restarting" })
    await settle()
    expect(closed()).toEqual([token])
  })

  test("a menu told why its unlock failed is read, then goes: it never sits open holding a reload", async () => {
    jest.useFakeTimers()
    try {
      const token = await lockedMenu()
      await autofill.menuLoad(token, menuSender(), SITE)
      prompted = () => {
        throw new HostError("failed", "a newer Deadbolt daemon is running (protocol 9, this is 8)")
      }
      await autofill.menuUnlock(token, menuSender())
      // Hello's answer: this helper can't use the daemon that is there.
      host.setStatus({ state: "unavailable", detail: "a newer Deadbolt daemon is running" })
      expect(closed()).toEqual([])
      expect(autofill.busy()).toBe(true)
      jest.advanceTimersByTime(TOLD_MS - 100)
      await ticks()
      expect(closed()).toEqual([])
      jest.advanceTimersByTime(200)
      await ticks()
      expect(closed()).toEqual([token])
      expect(autofill.unlocker.told(token)).toBe(false)
      expect(autofill.busy()).toBe(false)
    } finally {
      jest.useRealTimers()
    }
  })

  test("read, and Deadbolt is locked again: the menu still offers to unlock, so it stays", async () => {
    jest.useFakeTimers()
    try {
      const token = await lockedMenu()
      await autofill.menuLoad(token, menuSender(), SITE)
      prompted = () => {
        throw new HostError("rate_limited", "slow down")
      }
      await autofill.menuUnlock(token, menuSender())
      host.setStatus({ state: "locked", touchId: true })
      jest.advanceTimersByTime(TOLD_MS + 100)
      await ticks()
      expect(closed()).toEqual([])
      expect(autofill.unlocker.told(token)).toBe(false)
      // A second ask starts the reading time afresh: the first one's timer says nothing.
      await autofill.menuUnlock(token, menuSender())
      expect(autofill.unlocker.told(token)).toBe(true)
    } finally {
      jest.useRealTimers()
    }
  })
})
