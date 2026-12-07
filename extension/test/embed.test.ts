import { describe, expect, test } from "bun:test"
import { Announcements, initFrameChecks } from "../src/content/embed"
import { placeBoxes, throughFrame } from "../src/content/fill"
import type { PageState } from "../src/content/inline"
import { installChrome } from "./chrome"

describe("Announcements", () => {
  test("names the window that announced the nonce, once", async () => {
    const a = new Announcements()
    const child = {}
    a.hear("n1", child, 0)
    expect(await a.from("n1", 10)).toBe(child)
    expect(await a.from("n1", 10)).toBeNull()
  })

  test("waits for an announcement still on its way", async () => {
    const a = new Announcements()
    const child = {}
    const answer = a.from("n1", 1000)
    setTimeout(() => a.hear("n1", child, 0), 5)
    expect(await answer).toBe(child)
  })

  test("none when nobody announces it", async () => {
    expect(await new Announcements().from("n1", 5)).toBeNull()
  })

  test("none when two windows announce the same nonce", async () => {
    const a = new Announcements()
    a.hear("n1", {}, 0)
    a.hear("n1", {}, 1)
    expect(await a.from("n1", 10)).toBeNull()
  })
})

describe("placeBoxes", () => {
  const clip = { left: 0, top: 0, right: 400, bottom: 300 }
  const field = { left: 10, top: 20, right: 210, bottom: 50 }
  const always = () => true

  test("moves boxes into this page's coordinates and hit-tests their middles", () => {
    const hits: number[][] = []
    expect(placeBoxes([field], { x: 100, y: 50 }, clip, (x, y) => (hits.push([x, y]), true))).toEqual([{ left: 110, top: 70, right: 310, bottom: 100 }])
    expect(hits).toEqual([[210, 85]])
  })

  test("a field whose middle is something else's isn't shown", () => {
    expect(placeBoxes([field], { x: 0, y: 0 }, clip, () => false)).toBeNull()
  })

  test("a field mostly cut off by the frame's clip isn't shown", () => {
    expect(placeBoxes([field], { x: 300, y: 0 }, clip, always)).toBeNull()
    expect(placeBoxes([field], { x: 0, y: 290 }, clip, always)).toBeNull()
    // A little cut off is fine; what's left is what goes up.
    expect(placeBoxes([field], { x: 250, y: 0 }, clip, always)).toEqual([{ left: 260, top: 20, right: 400, bottom: 50 }])
  })

  test("every field has to show, and there has to be one", () => {
    expect(placeBoxes([field, { left: 10, top: 500, right: 210, bottom: 530 }], { x: 0, y: 0 }, clip, always)).toBeNull()
    expect(placeBoxes([], { x: 0, y: 0 }, clip, always)).toBeNull()
  })
})

describe("throughFrame", () => {
  function frame(style = "") {
    // A div stands in for the iframe: happy-dom won't load frames, and only the box matters.
    document.body.innerHTML = `<div style="${style}"></div>`
    const el = document.querySelector("div")!
    el.getBoundingClientRect = () => ({ left: 100, top: 50, width: 300, height: 200, right: 400, bottom: 250, x: 100, y: 50, toJSON() {} }) as DOMRect
    Object.defineProperty(el, "offsetWidth", { value: 300, configurable: true })
    Object.defineProperty(el, "offsetHeight", { value: 200, configurable: true })
    document.elementFromPoint = () => el
    return el
  }
  const field = { left: 10, top: 20, right: 210, bottom: 50 }

  test("a plain frame shows its fields where they are on the page", () => {
    expect(throughFrame(frame(), [field])).toEqual([{ left: 110, top: 70, right: 310, bottom: 100 }])
  })

  test("not a faded, clipped or hidden one", () => {
    expect(throughFrame(frame("opacity: 0.02"), [field])).toBeNull()
    expect(throughFrame(frame("clip-path: inset(50%)"), [field])).toBeNull()
    expect(throughFrame(frame("visibility: hidden"), [field])).toBeNull()
  })

  test("not a scaled one", () => {
    const el = frame()
    Object.defineProperty(el, "offsetWidth", { value: 600, configurable: true })
    expect(throughFrame(el, [field])).toBeNull()
  })

  test("for a login frame, not a sandboxed one, whatever its flags", () => {
    const el = frame()
    el.setAttribute("sandbox", "allow-scripts allow-same-origin allow-forms")
    expect(throughFrame(el, [field], true)).toBeNull()
    el.setAttribute("sandbox", "")
    expect(throughFrame(el, [field], true)).toBeNull()
    // Other frames' checks (the popup's, cards') don't ask.
    expect(throughFrame(el, [field])).toEqual([{ left: 110, top: 70, right: 310, bottom: 100 }])
    el.removeAttribute("sandbox")
    expect(throughFrame(el, [field], true)).toEqual([{ left: 110, top: 70, right: 310, bottom: 100 }])
  })

  test("not one with something else over the field", () => {
    const el = frame()
    document.elementFromPoint = () => document.body
    expect(throughFrame(el, [field])).toBeNull()
  })
})

describe("db:frame-child TOCTOU re-measurement", () => {
  test("recomputes throughFrame synchronously after visibleNow resolves true", async () => {
    const g = globalThis as unknown as { chrome?: unknown; IntersectionObserver?: unknown }
    const prevChrome = g.chrome
    const prevIO = g.IntersectionObserver
    const prevHit = document.elementFromPoint
    const prevAll = document.elementsFromPoint
    const prevUrl = location.href
    ;(window as unknown as { happyDOM?: { setURL(u: string): void } }).happyDOM?.setURL("https://www.example.com/")
    const fake = installChrome()
    let left = 100
    let fireIO: (() => void) | undefined
    g.IntersectionObserver = class {
      constructor(private cb: (entries: Array<{ isIntersecting: boolean; intersectionRatio: number; isVisible: boolean; target: Element }>) => void) {}
      observe(target: Element) {
        fireIO = () => this.cb([{ isIntersecting: true, intersectionRatio: 1, isVisible: true, target }])
      }
      disconnect() {}
    }
    const iframe = document.createElement("frame")
    const fakeWin = {}
    Object.defineProperty(iframe, "contentWindow", { value: fakeWin, configurable: true })
    iframe.getBoundingClientRect = () => ({ left, top: 50, width: 300, height: 200, right: left + 300, bottom: 250, x: left, y: 50, toJSON() {} }) as DOMRect
    Object.defineProperty(iframe, "offsetWidth", { value: 300, configurable: true })
    Object.defineProperty(iframe, "offsetHeight", { value: 200, configurable: true })
    document.body.replaceChildren(iframe)
    document.elementFromPoint = () => iframe
    document.elementsFromPoint = () => [iframe]
    const state: PageState = { targets: () => [], form: () => 0, kind: () => null, rescan() {}, formFields: () => [], formsForm: () => 0 }
    initFrameChecks(state)
    const ask = (nonce: string) =>
      new Promise<unknown>((resolve) => {
        const msg = { type: "db:frame-child", nonce, boxes: [{ left: 10, top: 20, right: 210, bottom: 50 }], track: true, unsandboxed: true }
        for (const l of fake.listeners) l(msg, {} as chrome.runtime.MessageSender, resolve)
        window.dispatchEvent(new MessageEvent("message", { data: { type: "db:frame-here", nonce }, source: fakeWin as Window }))
      })
    try {
      // Frame shifts while IOv2 is pending: returns the post-await box, not the stale pre-await one.
      const p1 = ask("nonce-move")
      await new Promise((r) => setTimeout(r, 0))
      left = 240
      fireIO!()
      expect(await p1).toEqual({ boxes: [{ left: 250, top: 70, right: 450, bottom: 100 }] })

      // Frame becomes sandboxed while IOv2 is pending: fails closed to null.
      const p2 = ask("nonce-sandbox")
      await new Promise((r) => setTimeout(r, 0))
      iframe.setAttribute("sandbox", "allow-scripts")
      fireIO!()
      expect(await p2).toBeNull()
    } finally {
      document.body.replaceChildren()
      document.elementFromPoint = prevHit
      document.elementsFromPoint = prevAll
      ;(window as unknown as { happyDOM?: { setURL(u: string): void } }).happyDOM?.setURL(prevUrl)
      if (prevChrome === undefined) delete g.chrome
      else g.chrome = prevChrome
      if (prevIO === undefined) delete g.IntersectionObserver
      else g.IntersectionObserver = prevIO
    }
  })
})
