import { beforeEach, describe, expect, test } from "bun:test"
import { claim, reinject, reinjectOnce } from "../src/bg/reinject"
import { RETIRE } from "../src/messages"
import { installChrome, type FakeChrome } from "./chrome"

let fake: FakeChrome

beforeEach(() => {
  fake = installChrome()
  delete (globalThis as { __deadbolt?: unknown }).__deadbolt
})

describe("injecting into the tabs open before this build", () => {
  test("content.js goes into exactly the documents with no live script, by document id", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 }, 2: { active: false, windowId: 7 }, 3: { active: false, windowId: 7 } }
    // Tab 1: its page and one frame need a script; tab 2 has live ones; tab 3 can't be scripted.
    fake.needsScript = (tabId) => {
      if (tabId === 3) throw new Error("Cannot access contents of the page")
      return tabId === 1 ? ["top-doc", "frame-doc"] : []
    }
    expect(await reinject()).toBe(2)
    expect(fake.queries).toEqual([{ url: ["http://*/*", "https://*/*"] }])
    expect(fake.injected).toEqual([
      { tabId: 1, allFrames: true, probe: [RETIRE] },
      { tabId: 2, allFrames: true, probe: [RETIRE] },
      { tabId: 3, allFrames: true, probe: [RETIRE] },
      { tabId: 1, documentIds: ["top-doc", "frame-doc"], files: ["content.js"] },
    ])
    // Never the passkey hook: its port can't be handed over privately once the page's scripts ran.
    expect(fake.injected.some((i) => i.files?.includes("passkey-hook.js"))).toBe(false)
  })

  test("a discarded tab is left to load its own, and a document that went meanwhile counts for nothing", async () => {
    fake.tabs = { 1: { active: true, windowId: 7, discarded: true }, 2: { active: false, windowId: 7 } }
    fake.needsScript = () => ["gone-doc"]
    fake.injectFails = true
    expect(await reinject()).toBe(0)
    expect(fake.injected.map((i) => i.tabId)).toEqual([2, 2])
  })

  test("once per load of the extension: a worker waking again injects nothing, a reload does", async () => {
    fake.needsScript = () => ["top-doc"]
    await reinjectOnce()
    expect(fake.injected).toHaveLength(2)
    // The worker slept and woke: chrome.storage.session kept the word.
    await reinjectOnce()
    expect(fake.injected).toHaveLength(2)
    // chrome.runtime.reload wipes it, as an update or turning it off and on does.
    chrome.runtime.reload()
    await reinjectOnce()
    expect(fake.injected).toHaveLength(4)
  })

  test("without a session store to keep the guard, nothing is injected", async () => {
    fake.needsScript = () => ["top-doc"]
    chrome.storage.session.set = async () => { throw new Error("no store") }
    await reinjectOnce()
    expect(fake.injected).toEqual([])
  })
})

describe("the probe in a frame's isolated world", () => {
  const world = globalThis as { __deadbolt?: unknown }

  test("a world with no script is marked late, and an orphan is told to retire", () => {
    let told = 0
    const hear = () => told++
    window.addEventListener(RETIRE, hear)
    try {
      expect(claim(RETIRE)).toBe(true)
      expect(world.__deadbolt).toBe("late")
      expect(told).toBe(1)
    } finally {
      window.removeEventListener(RETIRE, hear)
    }
  })

  test("a live script answers for itself; one whose extension has gone doesn't", () => {
    let told = 0
    const hear = () => told++
    window.addEventListener(RETIRE, hear)
    try {
      world.__deadbolt = { alive: () => true }
      expect(claim(RETIRE)).toBe(false)
      expect(told).toBe(0)
      world.__deadbolt = { alive: () => false }
      expect(claim(RETIRE)).toBe(true)
      expect(told).toBe(1)
    } finally {
      window.removeEventListener(RETIRE, hear)
    }
  })
})