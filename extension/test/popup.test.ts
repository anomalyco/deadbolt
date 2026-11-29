// The toolbar popup's own page: what it shows for the tab in front, and what
// a repaint is owed to.
import { describe, expect, test } from "bun:test"
import type { PopupReply } from "../src/messages"
import { installChrome, settle, type FakeChrome } from "./chrome"

// happy-dom's own animations reject their `finished` promise when the next
// paint cancels them, which a browser's popup ignores: land them at once.
Element.prototype.animate = (() => ({ finished: Promise.resolve(), cancel() {}, commitStyles() {}, play() {}, pause() {} })) as unknown as Element["animate"]

const root = document.createElement("div")
root.id = "app"
document.body.append(root)

let fake: FakeChrome
let reply: PopupReply | null = null
/** Every time the popup rebuilt #app: its own word that it repainted. */
let paints = 0
const replace = root.replaceChildren.bind(root)
root.replaceChildren = (...nodes: (Node | string)[]) => {
  paints++
  return replace(...nodes)
}

fake = installChrome()
fake.runtimeAnswer = (message) => ((message as { type?: string }).type === "db:popup-load" ? reply : undefined)
// The popup reads #app and paints as it loads.
await import("../src/popup")
await settle()

/** The background's status push, which repaints the popup. */
async function push() {
  for (const listener of fake.listeners) listener({ type: "db:status", status: { state: "connecting" } }, {} as chrome.runtime.MessageSender, () => {})
  await settle()
}

const loaded = (over: Partial<PopupReply> = {}): PopupReply => ({ status: { state: "ready", version: "0.4.0+7" }, accounts: [], ...over })
/** The footer's "Open Deadbolt": only where the host can be asked to open it. */
const openLink = () => root.querySelector(".bottom .link")

describe("what repaints the popup", () => {
  test("another tab, with the same reply, is another popup's worth of rows", async () => {
    reply = loaded({ site: "example.com" })
    fake.tabs = { 1: { active: true, windowId: 7 }, 2: { active: false, windowId: 7 } }
    await push()
    const first = paints
    expect(first).toBeGreaterThan(0)
    // The same tab and the same reply: nothing to paint.
    await push()
    expect(paints).toBe(first)
    // Another tab in front: its popup, even with a reply that looks the same.
    fake.tabs = { 1: { active: false, windowId: 7 }, 2: { active: true, windowId: 7 } }
    await push()
    expect(paints).toBe(first + 1)
    expect(fake.sent.at(-1)).toMatchObject({ type: "db:popup-load", tabId: 2 })
  })

  test("a host-only page's host is part of it", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded({ unfillable: "insecure", host: "192.168.1.10", accounts: [] })
    await push()
    expect(root.textContent).toContain("192.168.1.10")
    const before = paints
    // Another host, the same reply's shape: the popup says the new one.
    reply = loaded({ unfillable: "insecure", host: "example.com", accounts: [] })
    await push()
    expect(paints).toBe(before + 1)
    expect(root.textContent).toContain("example.com")
    expect(root.textContent).not.toContain("192.168.1.10")
  })
})

describe("Open Deadbolt", () => {
  test("shows where the host answers, and never where it can't", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded()
    await push()
    expect(openLink()).not.toBeNull()
    // Deadbolt says it couldn't start: the helper is there to ask.
    reply = loaded({ status: { state: "unavailable", detail: "The daemon didn't answer." } })
    await push()
    expect(openLink()).not.toBeNull()
    // No helper installed, or none answering: nothing to ask.
    for (const status of [{ state: "not-installed" }, { state: "disconnected", message: "Deadbolt's browser helper stopped." }] as const) {
      reply = loaded({ status })
      await push()
      expect(openLink()).toBeNull()
      // Neither state is without its own way out: the install command.
      expect(root.textContent).toContain("deadbolt browser install")
    }
    // Locked and not set up have their own button in the body, not the footer.
    for (const status of [{ state: "locked", detail: "Unlock Deadbolt" }, { state: "not-set-up" }] as const) {
      reply = loaded({ status })
      await push()
      expect(openLink()).toBeNull()
      expect(root.querySelector(".state .btn")).not.toBeNull()
    }
  })
})
