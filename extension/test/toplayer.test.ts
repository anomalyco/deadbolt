// The top-layer stand-in for a frame element's visibility reading (content/toplayer.ts):
// an unrelated popover away from the fields clears, anything that reaches them,
// or anything it can't read, never does. happy-dom has no popovers and no
// layout, so the top layer, boxes and hit tests are stubbed, as fill.test.ts does.
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { backdropDraws, clearOfTopLayer, reachOf } from "../src/content/toplayer"
import { markOwnHost } from "../src/content/shadow"

type Rect = [number, number, number, number]
const rect = (el: Element, [left, top, width, height]: Rect) => {
  el.getBoundingClientRect = () => ({ left, top, width, height, right: left + width, bottom: top + height, x: left, y: top, toJSON() {} }) as DOMRect
  el.getClientRects = () => [el.getBoundingClientRect()] as unknown as DOMRectList
}

/** The login frame's element, the whole width of the page below its header (App Store Connect). */
const FRAME: Rect = [0, 150, 1200, 601]
/** Where its username field shows in the page. */
const FIELD = { left: 370, top: 272, right: 830, bottom: 328 }

/** The frame's element (a stand-in box: happy-dom loads no frames). */
let frame: HTMLElement
let layer: Element[]
const saved = { qsa: document.querySelectorAll, one: document.elementFromPoint, all: document.elementsFromPoint }

function popover(box: Rect, css = "", tag = "x-toast"): HTMLElement {
  const el = document.createElement(tag)
  el.setAttribute("popover", "manual")
  el.style.cssText = css
  document.documentElement.append(el)
  rect(el, box)
  layer.push(el)
  return el
}

beforeEach(() => {
  layer = []
  frame = document.createElement("div")
  document.body.append(frame)
  rect(frame, FRAME)
  // The top layer, as Chromium keeps it: what's listed here.
  document.querySelectorAll = function (this: Document, selector: string) {
    if (selector === ":popover-open, dialog:modal, :fullscreen") return layer as unknown as NodeListOf<Element>
    return saved.qsa.call(this, selector)
  } as typeof document.querySelectorAll
  document.elementFromPoint = () => frame
  document.elementsFromPoint = () => [frame]
})

afterEach(() => {
  delete (document as { querySelectorAll?: unknown }).querySelectorAll
  Object.assign(document, { elementFromPoint: saved.one, elementsFromPoint: saved.all })
  for (const el of [frame, ...layer]) el.remove()
})

describe("a frame's fields with something in the top layer", () => {
  test("an unrelated popover far from the fields clears them (the toast in the corner)", () => {
    // Unstyled: happy-dom answers an element's own style for its ::backdrop.
    popover([8, 8, 40, 40])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
  })

  test("with the top layer empty there is nothing to stand in for: the reading was right", () => {
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })

  test("a popover over any part of a field never clears, opaque or not", () => {
    popover([720, 281, 96, 40])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    layer = []
    popover([720, 281, 96, 40], "opacity: 0")
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })

  test("a popover's descendant reaching over the field never clears, though the popover itself is far away", () => {
    const toast = popover([8, 8, 40, 40])
    const child = document.createElement("div")
    toast.append(child)
    rect(child, [500, 290, 30, 20])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })

  test("a shadow reaching the field counts as reaching it", () => {
    popover([300, 200, 60, 60], "box-shadow: 0 0 0 20px rgb(0 0 0 / 0.5)")
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })

  test("a modal dialog or a full-screen element never clears", () => {
    const dialog = popover([8, 8, 40, 40], "", "dialog")
    dialog.matches = ((s: string) => s.includes("dialog:modal")) as typeof dialog.matches
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })

  test("a top-layer element that holds the frame itself never clears", () => {
    const sheet = popover([0, 0, 1200, 800])
    sheet.append(frame)
    expect(clearOfTopLayer(frame, [{ left: 370, top: 272, right: 830, bottom: 328 }])).toBe(false)
    document.body.append(frame)
  })

  test("a ::backdrop that draws covers the whole page", () => {
    const toast = popover([8, 8, 40, 40])
    const backdrop = (props: Record<string, string>) =>
      ({ display: "block", backgroundColor: "rgba(0, 0, 0, 0)", backgroundImage: "none", filter: "none", boxShadow: "none", ...props, getPropertyValue: (p: string) => props[p] ?? "" }) as unknown as CSSStyleDeclaration
    expect(backdropDraws(toast, backdrop({}))).toBe(false)
    expect(backdropDraws(toast, backdrop({ backgroundColor: "rgba(0, 0, 0, 0.3)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ "backdrop-filter": "blur(4px)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ display: "none", backgroundColor: "rgb(0, 0, 0)" }))).toBe(false)
  })

  test("a faded, filtered or scaled frame element never clears (what the reading itself requires)", () => {
    popover([8, 8, 40, 40])
    for (const css of ["opacity: 0.6", "filter: blur(2px)", "transform: scale(0.98)", "mix-blend-mode: multiply"]) {
      frame.style.cssText = css
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    }
    frame.style.cssText = ""
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
  })

  test("something else under a corner of the field, where a click would land on it, never clears", () => {
    popover([8, 8, 40, 40])
    const cover = document.createElement("div")
    document.body.append(cover)
    document.elementFromPoint = (x: number) => (x > 780 ? cover : frame)
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    cover.remove()
  })

  test("Deadbolt's own corner offer in the top right clears; over the field it doesn't", () => {
    const offer = popover([888, 12, 300, 81])
    markOwnHost(offer)
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
    rect(offer, [700, 250, 300, 81])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
  })
})

describe("how far a box paints past itself", () => {
  const style = (props: Record<string, string>) =>
    ({ boxShadow: props["box-shadow"] ?? "none", getPropertyValue: (p: string) => props[p] ?? "" }) as unknown as CSSStyleDeclaration
  test("outlines, shadows, drop-shadows and blurs reach by their sizes", () => {
    expect(reachOf(style({}))).toBe(0)
    expect(reachOf(style({ "outline-style": "solid", "outline-width": "3px", "outline-offset": "2px" }))).toBe(5)
    expect(reachOf(style({ "box-shadow": "rgb(0 0 0 / 0.3) 0px 4px 8px 2px" }))).toBe(14)
    expect(reachOf(style({ filter: "drop-shadow(rgb(0 0 0) 2px 2px 4px)" }))).toBe(8)
    expect(reachOf(style({ filter: "blur(3px)" }))).toBe(9)
  })
  test("what it can't bound reaches everywhere", () => {
    expect(reachOf(style({ filter: "url(#x)" }))).toBe(Infinity)
    expect(reachOf(style({ "-webkit-box-reflect": "below 0px" }))).toBe(Infinity)
  })
})
