import { beforeEach, describe, expect, test } from "bun:test"
import { Reloader } from "../src/bg/reload"
import { installChrome, settle, type FakeChrome } from "./chrome"

let fake: FakeChrome
let busy: boolean
let reloader: Reloader

beforeEach(() => {
  fake = installChrome()
  busy = false
  reloader = new Reloader({ busy: () => busy, retryMs: 5 })
  reloader.listen()
})

/** Waits for the reloader's own retry (any of them) to reload. */
const reloaded = async () => {
  for (let i = 0; i < 40 && fake.reloads === 0; i++) await new Promise((r) => setTimeout(r, 5))
  return fake.reloads
}

describe("reloading after an update", () => {
  test("an unpacked copy whose files Deadbolt replaced reloads once, when idle", async () => {
    fake.version = "0.0.0.252"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    // Kept in local storage before the reload, for the next worker: session
    // storage is wiped by the very reload it guards against.
    expect(await reloader.reloadedTo()).toBe("0.0.0.253")
    expect(fake.session).toEqual({})
  })

  test("the same version is already loaded: nothing to do", async () => {
    fake.version = "0.0.0.253"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(0)
  })

  test("a host that names no version changes nothing", async () => {
    await reloader.hello(undefined)
    expect(fake.reloads).toBe(0)
  })

  test("a wait from before is called off once the build is what the host names", async () => {
    fake.version = "0.0.0.252"
    busy = true
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(0)
    // Loaded by hand meanwhile, or another tab of the same update: nothing left to do.
    fake.version = "0.0.0.253"
    busy = false
    await reloader.hello("0.0.0.253")
    await reloader.idle()
    expect(fake.reloads).toBe(0)
  })

  test("a reload that didn't change the manifest is never tried twice for that version", async () => {
    fake.version = "0.0.0.252"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    // The reload loaded a different folder, say: hello says the same target again.
    const again = new Reloader({ busy: () => false })
    await again.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
  })

  test("the guard survives the reload that wipes session storage", async () => {
    fake.version = "0.0.0.252"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    // What chrome.runtime.reload does to the extension's session storage.
    expect(fake.session).toEqual({})
    const next = new Reloader({ busy: () => false })
    await next.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    expect(await next.reloadedTo()).toBe("0.0.0.253")
  })

  test("a build that is already the named one clears the guard, so a re-update reloads again", async () => {
    // Updated to 253 and reloaded.
    fake.version = "0.0.0.252"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    expect(await reloader.reloadedTo()).toBe("0.0.0.253")
    // The new files loaded: hello names what this build already is. The guard
    // goes rather than staying to block that version later.
    fake.version = "0.0.0.253"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(1)
    expect(await reloader.reloadedTo()).toBeUndefined()
    // Rolled back, then updated to 253 again: reloads for it, where a guard
    // left from the first reload would have called that off.
    fake.version = "0.0.0.252"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(2)
  })

  test("a ceremony that starts while the guard is read holds the reload", async () => {
    fake.version = "0.0.0.252"
    // The guard read is held: the ceremony starts before it answers.
    let release = () => {}
    const held = new Promise<void>((r) => (release = r))
    const store = {
      get: async (_key: string) => {
        await held
        return { ...fake.local }
      },
      set: async (items: Record<string, unknown>) => void Object.assign(fake.local, items),
      remove: async (key: string) => void delete fake.local[key],
    }
    const waiting = new Reloader({ busy: () => busy, store, retryMs: 5 })
    const hello = waiting.hello("0.0.0.253")
    await settle()
    busy = true
    release()
    await hello
    expect(fake.reloads).toBe(0)
    // Its retry finds the ceremony closed and reloads.
    busy = false
    expect(await reloaded()).toBe(1)
    expect(await waiting.reloadedTo()).toBe("0.0.0.253")
  })

  test("a ceremony that starts while the guard is written holds the reload, guard and all", async () => {
    fake.version = "0.0.0.252"
    let release = () => {}
    const held = new Promise<void>((r) => (release = r))
    const store = {
      get: async (key: string) => Object.fromEntries(Object.entries(fake.local).filter(([k]) => k === key)),
      set: async (items: Record<string, unknown>) => {
        await held
        Object.assign(fake.local, items)
      },
      remove: async (key: string) => void delete fake.local[key],
    }
    const waiting = new Reloader({ busy: () => busy, store, retryMs: 5 })
    const hello = waiting.hello("0.0.0.253")
    await settle()
    busy = true
    release()
    await hello
    expect(fake.reloads).toBe(0)
    // The guard is written; the retry still reloads for it rather than calling it off.
    expect(await waiting.reloadedTo()).toBe("0.0.0.253")
    busy = false
    expect(await reloaded()).toBe(1)
  })

  test("a Chrome Web Store install ignores hello's directory and takes onUpdateAvailable", async () => {
    fake.version = "0.0.0.252"
    fake.updateUrl = "https://clients2.google.com/service/update2/crx"
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(0)
    for (const listener of fake.updateListeners) listener({ version: "0.0.0.260" })
    await settle()
    expect(fake.reloads).toBe(1)
    expect(await reloader.reloadedTo()).toBe("0.0.0.260")
    // It's reloading for it: a second event for the same build is no second reload.
    for (const listener of fake.updateListeners) listener({ version: "0.0.0.260" })
    await settle()
    expect(fake.reloads).toBe(1)
  })

  test("a busy ceremony holds the reload until it closes", async () => {
    fake.version = "0.0.0.252"
    busy = true
    await reloader.hello("0.0.0.253")
    expect(fake.reloads).toBe(0)
    // idle while it still runs: still held.
    await reloader.idle()
    expect(fake.reloads).toBe(0)
    // Closed: the retry finds it idle and reloads.
    busy = false
    expect(await reloaded()).toBe(1)
    expect(await reloader.reloadedTo()).toBe("0.0.0.253")
  })

  test("a busy store update also waits, then reloads on idle", async () => {
    fake.version = "0.0.0.252"
    fake.updateUrl = "https://clients2.google.com/service/update2/crx"
    busy = true
    for (const listener of fake.updateListeners) listener({ version: "0.0.0.260" })
    await settle()
    expect(fake.reloads).toBe(0)
    busy = false
    await reloader.idle()
    expect(fake.reloads).toBe(1)
  })
})

test("reload closes passive surfaces first, even when teardown rejects or never settles", async () => {
  for (const kind of ["ok", "reject", "hang"]) {
    fake = installChrome()
    let closed = false
    const r = new Reloader({
      busy: () => false,
      beforeReload: async () => {
        closed = true
        expect(fake.reloads).toBe(0)
        if (kind === "reject") throw new Error("gone")
        if (kind === "hang") await new Promise(() => {})
      },
    })
    await r.hello("2.0.0")
    expect(closed).toBe(true)
    expect(fake.reloads).toBe(1)
  }
})
