import { beforeEach, describe, expect, test } from "bun:test"
import { claim, reinject, reinjectOnce, reinjectTab, unreachableTab } from "../src/bg/reinject"
import { RETIRE } from "../src/messages"
import { installChrome, settle, type FakeChrome } from "./chrome"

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

describe("one tab, for the popup open over it", () => {
  /** The tab's page has no content script: nothing answers db:report there. */
  const silent = () => {
    fake.answer = () => {
      throw new Error("Could not establish connection. Receiving end does not exist.")
    }
  }

  test("only that tab is probed and injected into, never the rest of the browser", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 }, 2: { active: false, windowId: 7 }, 3: { active: false, windowId: 7 } }
    fake.needsScript = () => ["top-doc"]
    expect(await reinjectTab(1)).toBe("injected")
    expect(fake.queries).toEqual([])
    expect(fake.injected).toEqual([
      { tabId: 1, allFrames: true, probe: [RETIRE] },
      { tabId: 1, documentIds: ["top-doc"], files: ["content.js"] },
    ])
    fake.needsScript = () => []
    expect(await reinjectTab(2)).toBe("live")
  })

  test("a page still loading is left to the browser, and looked at once it has loaded", async () => {
    fake.tabs = { 1: { active: true, windowId: 7, status: "loading" }, 2: { active: false, windowId: 7, status: "complete" } }
    fake.needsScript = () => ["top-doc"]
    expect(await reinjectTab(1)).toBe("loading")
    expect(fake.injected).toEqual([])
    // Every tab: the loading one is skipped, and nothing of it is marked late under the browser's own script.
    expect(await reinject()).toBe(1)
    expect(fake.injected.map((i) => i.tabId)).toEqual([2, 2])
    fake.tabUpdated(1, {})
    await settle()
    expect(fake.injected.map((i) => i.tabId)).toEqual([2, 2])
    fake.tabUpdated(1, { status: "complete" })
    await settle()
    expect(fake.injected.map((i) => i.tabId)).toEqual([2, 2, 1, 1])
    // Once: the listener has gone with the last tab it waited on.
    expect(fake.tabListeners).toEqual([])
  })

  test("a tab no script can run in is unscriptable: a PDF viewer, the browser's own pages", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    // The PDF viewer's top document answers no probe; a frame under it may.
    fake.probes = () => []
    expect(await reinjectTab(1)).toBe("unscriptable")
    fake.probes = () => [{ documentId: "frame-doc", frameId: 4, result: true }]
    expect(await reinjectTab(1)).toBe("unscriptable")
    // The browser refuses the page outright.
    fake.probes = () => {
      throw new Error("The extensions gallery cannot be scripted.")
    }
    expect(await reinjectTab(1)).toBe("unscriptable")
    // A tab that closed meanwhile.
    chrome.tabs.get = async () => {
      throw new Error("No tab with id: 9")
    }
    expect(await reinjectTab(9)).toBe("unscriptable")
    expect(fake.injected.some((i) => i.files)).toBe(false)
  })

  test("Refresh tab is offered only where a reload would help", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    silent()
    // Given a script here that still doesn't answer: the one case a reload fixes.
    fake.needsScript = () => ["top-doc"]
    expect(await unreachableTab(1, "ready")).toBe(true)
    expect(await unreachableTab(1, "locked")).toBe(true)
    expect(fake.queries).toEqual([])

    // Deadbolt itself away: nothing fills here whatever the tab does, and nothing is probed.
    const probed = fake.injected.length
    for (const state of ["stopped", "not-installed", "not-set-up", "unavailable", "disconnected", "connecting"] as const) expect(await unreachableTab(1, state)).toBe(false)
    expect(fake.injected.length).toBe(probed)

    // Slow to load: its script is on its way.
    fake.tabs[1].status = "loading"
    expect(await unreachableTab(1, "ready")).toBe(false)
    fake.tabs[1].status = "complete"
    // A PDF: no reload gives it a script.
    fake.probes = () => []
    expect(await unreachableTab(1, "ready")).toBe(false)
  })

  test("a tab given its script here answers, and its reports are in before the popup reads them", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    fake.needsScript = () => ["top-doc"]
    let live = false
    const asked: string[] = []
    fake.answer = (message) => {
      asked.push(`${message.type}:${live}`)
      if (!live) throw new Error("Could not establish connection. Receiving end does not exist.")
      return true
    }
    const execute = chrome.scripting.executeScript
    chrome.scripting.executeScript = (async (injection: { files?: string[] }) => {
      if (injection.files) live = true
      return (execute as (i: unknown) => Promise<unknown>)(injection)
    }) as typeof chrome.scripting.executeScript
    expect(await unreachableTab(1, "ready")).toBe(false)
    // Asked again after the injection: that answer carries the new script's reports.
    expect(asked).toEqual(["db:report:false", "db:report:true"])
  })
})

describe("the probe in a frame's isolated world", () => {
  const world = globalThis as { __deadbolt?: unknown }

  test("a document still loading is left alone: no late mark under the browser's own script, and nobody told to go", () => {
    let told = 0
    const hear = () => told++
    window.addEventListener(RETIRE, hear)
    const state = Object.getOwnPropertyDescriptor(Document.prototype, "readyState")
    Object.defineProperty(document, "readyState", { configurable: true, get: () => "loading" })
    try {
      expect(claim(RETIRE)).toBe(false)
      expect(world.__deadbolt).toBeUndefined()
      expect(told).toBe(0)
    } finally {
      delete (document as { readyState?: string }).readyState
      if (state) Object.defineProperty(Document.prototype, "readyState", state)
      window.removeEventListener(RETIRE, hear)
    }
    // Loaded, and still none: now it's marked.
    expect(claim(RETIRE)).toBe(true)
  })

  test("a mark that is no script (null) is no live script", () => {
    world.__deadbolt = null
    expect(claim(RETIRE)).toBe(true)
    expect(world.__deadbolt).toBe("late")
  })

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