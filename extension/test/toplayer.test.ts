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
let prevChrome: unknown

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
  const g = globalThis as unknown as Record<string, unknown>
  prevChrome = g.chrome
  delete g.chrome
  document.body.replaceChildren()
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
  const g = globalThis as unknown as Record<string, unknown>
  if (prevChrome === undefined) delete g.chrome
  else g.chrome = prevChrome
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

  test("a single tiny trailing field badge (<= 64x34, right 28%, <= 10% area) clears, while tiled/centered/shadowed/narrow ones fail closed", () => {
    // 44x22 inline extension icon at right end of 460x56 input (x = 732..776, ~79%..88%, 3.8% area).
    const badge = popover([732, 289, 44, 22])
    document.elementFromPoint = (x: number, y: number) => (x >= 732 && x <= 776 && y >= 289 && y <= 311 ? badge : frame)
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)

    // Second trailing badge on the same field (tiling attack) fails closed.
    const badge2 = popover([780, 289, 36, 22])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    badge2.remove()
    layer = [badge]

    // Same badge centered over the input label/text fails closed.
    rect(badge, [570, 289, 44, 22])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)

    // Same badge with a wide blurred shadow crossing past 65% fails closed.
    rect(badge, [732, 289, 44, 22])
    badge.style.cssText = "box-shadow: 0 0 80px 0 rgb(0 0 0 / 0.5)"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    badge.style.cssText = ""

    // Same badge on a narrow field (< 220px wide) fails closed.
    const narrow = { left: 620, top: 272, right: 800, bottom: 328 }
    expect(clearOfTopLayer(frame, [narrow])).toBe(false)

    // Tiny popover wrapper holding a wide child (> 64px) fails closed.
    const wideChild = document.createElement("div")
    badge.append(wideChild)
    rect(wideChild, [690, 289, 120, 22])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    wideChild.remove()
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
    expect(backdropDraws(toast, backdrop({ backgroundColor: "rgba(0, 0, 0, 0.01)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ backgroundColor: "rgb(0 0 0 / .01)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ backgroundColor: "rgba(0, 0, 0, 0.3)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ "backdrop-filter": "blur(4px)" }))).toBe(true)
    expect(backdropDraws(toast, backdrop({ display: "none", backgroundColor: "rgb(0, 0, 0)" }))).toBe(false)
  })

  test("an active view transition fails closed even with an unrelated popover", () => {
    popover([8, 8, 40, 40])
    const d = document as unknown as Record<string, unknown>
    d.activeViewTransition = {}
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      delete d.activeViewTransition
    }
  })

  test("a non-top-layer overlay between the 5 sample points still fails closed", () => {
    popover([8, 8, 40, 40])
    const strip = document.createElement("div")
    strip.style.cssText = "position: fixed; background: rgba(0, 0, 0, 0.05)"
    document.body.append(strip)
    // Covers x in [15%, 45%] of FIELD, missing all 5 POINTS (0.1, 0.5, 0.9).
    rect(strip, [440, 272, 130, 56])
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      strip.remove()
    }
  })

  test("an extension runtime without chrome.dom.openOrClosedShadowRoot fails closed", () => {
    popover([8, 8, 40, 40])
    const g = globalThis as unknown as Record<string, unknown>
    g.chrome = { runtime: { id: "test-ext-id" } }
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    g.chrome = { runtime: { id: "test-ext-id" }, dom: { openOrClosedShadowRoot: () => null } }
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
  })

  test("a zoomed frame element never clears", () => {
    popover([8, 8, 40, 40])
    const f = frame as unknown as Record<string, unknown>
    f.currentCSSZoom = 0.5
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      delete f.currentCSSZoom
    }
  })

  test("a light-DOM decoy slotted into a shadow-DOM popover fails closed", () => {
    const host = document.createElement("div")
    const root = host.attachShadow({ mode: "open" })
    const pop = document.createElement("div")
    pop.setAttribute("popover", "manual")
    const slot = document.createElement("slot")
    pop.append(slot)
    root.append(pop)
    const decoy = document.createElement("div")
    host.append(decoy)
    document.documentElement.append(host)
    rect(host, [8, 8, 40, 40])
    rect(pop, [8, 8, 40, 40])
    rect(decoy, [420, 280, 200, 40])
    slot.assignedNodes = (() => [decoy]) as typeof slot.assignedNodes
    layer.push(pop)
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      host.remove()
    }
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
    expect(reachOf(style({ "box-shadow": "rgb(0 0 0 / 0.3) 0px 4px 8px 2px" }))).toBe(22)
    expect(reachOf(style({ filter: "drop-shadow(rgb(0 0 0) 2px 2px 4px)" }))).toBe(12)
    expect(reachOf(style({ filter: "blur(3px)" }))).toBe(9)
    expect(reachOf(style({ "outline-style": "solid", "outline-width": "3px", "outline-offset": "2px" }), 2)).toBe(10)
  })
  test("what it can't bound reaches everywhere", () => {
    expect(reachOf(style({ filter: "url(#x)" }))).toBe(Infinity)
    expect(reachOf(style({ "-webkit-box-reflect": "below 0px" }))).toBe(Infinity)
    expect(reachOf(style({ "box-shadow": "rgb(0 0 0) 0px 0px 10px 0px", transform: "scale(10)" }))).toBe(Infinity)
    expect(reachOf(style({ "box-shadow": "rgb(0 0 0) 0px 0px 4px 0px", transform: "matrix(1, 0, 0, 1, 0, -6.5)" }))).toBe(8)
  })
})

describe("top-layer fallback hardening", () => {
  test("strictlyBefore fails closed on z-index, flex/grid order, float, and negative z-index frame ancestors", () => {
    popover([8, 8, 40, 40])
    const before = document.createElement("div")
    document.body.insertBefore(before, frame)
    rect(before, [440, 272, 130, 56])
    // Plain static sibling before frame does not obscure it.
    before.style.cssText = "position: static; background: rgb(255, 0, 0)"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)

    // Non-auto z-index (e.g. static flex/grid item) fails closed.
    before.style.cssText = "position: static; background: rgb(255, 0, 0); z-index: 1"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)

    // Non-zero flex/grid order fails closed.
    before.style.cssText = "position: static; background: rgb(255, 0, 0); order: 2"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)

    // Float paints above normal-flow blocks: fails closed.
    before.style.cssText = "position: static; background: rgb(255, 0, 0); float: left"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)

    // Frame with negative z-index stacking ancestor below LCA fails closed.
    before.style.cssText = "position: static; background: rgb(255, 0, 0)"
    const wrap = document.createElement("div")
    wrap.style.cssText = "position: relative; z-index: -1"
    document.body.append(wrap)
    wrap.append(frame)
    rect(wrap, FRAME)
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      document.body.append(frame)
      wrap.remove()
      before.remove()
    }
  })

  test("strictlyBefore fails closed on floated frame/ancestor and Shadow DOM slot reordering", () => {
    popover([8, 8, 40, 40])
    const before = document.createElement("div")
    before.style.cssText = "position: static; background: rgb(255, 0, 0)"
    document.body.insertBefore(before, frame)
    rect(before, [440, 272, 130, 56])
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)

    // Floated frame paints behind in-flow inline/text content: fails closed.
    frame.style.cssText = "float: left"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    frame.style.cssText = ""

    // Floated ancestor of frame below LCA fails closed.
    const floatWrap = document.createElement("div")
    floatWrap.style.cssText = "position: static; float: left"
    document.body.append(floatWrap)
    floatWrap.append(frame)
    rect(floatWrap, FRAME)
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    document.body.append(frame)
    floatWrap.remove()
    before.remove()

    // Shadow DOM <slot> projection reversing light-DOM order fails closed.
    const host = document.createElement("div")
    const root = host.attachShadow({ mode: "open" })
    const slotFirst = document.createElement("slot")
    slotFirst.name = "first"
    const slotSecond = document.createElement("slot")
    slotSecond.name = "second"
    root.append(slotFirst, slotSecond)
    const slottedBefore = document.createElement("div")
    slottedBefore.slot = "second"
    slottedBefore.style.cssText = "position: static; background: rgb(255, 0, 0)"
    frame.slot = "first"
    host.append(slottedBefore, frame)
    document.body.append(host)
    rect(host, FRAME)
    rect(slottedBefore, [440, 272, 130, 56])
    Object.defineProperty(slottedBefore, "assignedSlot", { value: slotSecond, configurable: true })
    Object.defineProperty(frame, "assignedSlot", { value: slotFirst, configurable: true })
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      delete (frame as { assignedSlot?: unknown }).assignedSlot
      frame.removeAttribute("slot")
      document.body.append(frame)
      host.remove()
    }
  })

  test("pseudoBox static/relative fails closed on non-px insets/margins, positive margins, content-box overflow, and auto-sized text/image", () => {
    const toast = popover([8, 8, 40, 40], "display: block")
    const origGetCS = globalThis.getComputedStyle
    const basePseudo = (overrides: Record<string, string>) => {
      const props: Record<string, string> = {
        display: "block",
        position: "static",
        content: '""',
        backgroundColor: "rgb(255, 0, 0)",
        backgroundImage: "none",
        boxShadow: "none",
        filter: "none",
        transform: "none",
        marginLeft: "0px",
        marginRight: "0px",
        marginTop: "0px",
        marginBottom: "0px",
        borderLeftWidth: "0px",
        borderRightWidth: "0px",
        borderTopWidth: "0px",
        borderBottomWidth: "0px",
        paddingLeft: "0px",
        paddingRight: "0px",
        paddingTop: "0px",
        paddingBottom: "0px",
        boxSizing: "content-box",
        width: "20px",
        height: "20px",
        left: "auto",
        right: "auto",
        top: "auto",
        bottom: "auto",
        ...overrides,
      }
      const kebab = (p: string) => p.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())
      return new Proxy(props, {
        get: (t, k: string) => (k === "getPropertyValue" ? (p: string) => t[p] ?? t[kebab(p)] ?? "" : t[k] ?? ""),
      }) as unknown as CSSStyleDeclaration
    }
    let pseudo: CSSStyleDeclaration = basePseudo({})
    globalThis.getComputedStyle = ((el: Element, p?: string | null) => {
      if (el === toast && p === "::before") return pseudo
      if (el === toast && p === "::backdrop") return basePseudo({ display: "none", content: "none", backgroundColor: "rgba(0,0,0,0)" })
      return origGetCS(el, p)
    }) as typeof getComputedStyle
    try {
      // Bounded static empty pseudo fits inside toast far from field.
      expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
      // Non-px margin fails closed.
      pseudo = basePseudo({ marginLeft: "50%" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Non-px relative inset fails closed.
      pseudo = basePseudo({ position: "relative", left: "50%" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Positive margin shifting outside hostRect fails closed.
      pseudo = basePseudo({ marginLeft: "400px" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // content-box padding overflow fails closed.
      pseudo = basePseudo({ width: "30px", paddingLeft: "20px", boxSizing: "content-box" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Auto-sized text pseudo fails closed.
      pseudo = basePseudo({ content: '"████████"', width: "auto", height: "auto" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Auto-sized image pseudo fails closed.
      pseudo = basePseudo({ content: "url(https://example.com/cover.png)", width: "auto", height: "auto" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Explicit-sized non-empty content with overflow: visible fails closed (static and absolute).
      pseudo = basePseudo({ content: '"████"', width: "20px", height: "20px", overflowX: "visible", overflowY: "visible" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      pseudo = basePseudo({ content: '"████"', width: "20px", height: "20px", overflowX: "hidden", overflowY: "hidden" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
      toast.style.cssText = "display: block; position: relative"
      pseudo = basePseudo({ position: "absolute", left: "0px", top: "0px", content: '"████"', width: "20px", height: "20px", overflowX: "visible", overflowY: "visible" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      pseudo = basePseudo({ position: "absolute", left: "0px", top: "0px", content: '"████"', width: "20px", height: "20px", overflowX: "hidden", overflowY: "hidden" })
      expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
      // Layout displacement hazards on unclipped host fail closed; overflow: hidden host clips safely.
      pseudo = basePseudo({})
      toast.style.cssText = "display: grid"
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      toast.style.cssText = "display: block; text-indent: 400px"
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      toast.style.cssText = "display: block; direction: rtl"
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      toast.style.cssText = "display: block"
      const child = document.createElement("span")
      toast.append(child)
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
      // Host clipping both axes keeps a flow pseudo bounded inside hostRect even with children/grid.
      toast.style.cssText = "display: grid; overflow-x: hidden; overflow-y: hidden"
      expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
      child.remove()
    } finally {
      globalThis.getComputedStyle = origGetCS
    }
  })

  test("pseudoBox rejects ::after when unclipped host also generates ::before", () => {
    const toast = popover([8, 8, 40, 40], "display: block")
    const origGetCS = globalThis.getComputedStyle
    const mk = (props: Record<string, string>) => {
      const kebab = (p: string) => p.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())
      return new Proxy(props, {
        get: (t, k: string) => (k === "getPropertyValue" ? (p: string) => t[p] ?? t[kebab(p)] ?? "" : t[k] ?? ""),
      }) as unknown as CSSStyleDeclaration
    }
    const base = {
      display: "block", position: "static", content: '""', backgroundColor: "rgb(255, 0, 0)", backgroundImage: "none",
      boxShadow: "none", filter: "none", transform: "none", width: "20px", height: "20px", boxSizing: "content-box",
      marginLeft: "0px", marginRight: "0px", marginTop: "0px", marginBottom: "0px",
      borderLeftWidth: "0px", borderRightWidth: "0px", borderTopWidth: "0px", borderBottomWidth: "0px",
      paddingLeft: "0px", paddingRight: "0px", paddingTop: "0px", paddingBottom: "0px",
    }
    let beforeContent = "none"
    globalThis.getComputedStyle = ((el: Element, p?: string | null) => {
      if (el === toast && p === "::before") return mk({ ...base, content: beforeContent, backgroundColor: "rgba(0,0,0,0)" })
      if (el === toast && p === "::after") return mk(base)
      if (el === toast && p === "::backdrop") return mk({ display: "none", content: "none", backgroundColor: "rgba(0,0,0,0)" })
      return origGetCS(el, p)
    }) as typeof getComputedStyle
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
      beforeContent = '""'
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      globalThis.getComputedStyle = origGetCS
    }
  })

  test("trailingBadgeIndex rejects a tiny popover whose box-shadow or ::before paint exceeds badge size/area bounds", () => {
    // 2x2 popover at far right of 460x56 FIELD (x=370..830, 65% mark = 669).
    const tiny = popover([810, 299, 2, 2])
    // Without shadow/pseudo, it clears.
    expect(clearOfTopLayer(frame, [FIELD])).toBe(true)
    // box-shadow staying right of 65% (paint width > 64, height > 34) must fail closed.
    tiny.style.cssText = "box-shadow: -20px 0 0 22px rgb(255, 255, 255)"
    expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    tiny.style.cssText = ""

    // Tiny popover with a wide absolute ::before staying right of 65% (~34% field width) fails closed.
    tiny.style.cssText = "position: relative"
    const origGetCS = globalThis.getComputedStyle
    globalThis.getComputedStyle = ((el: Element, p?: string | null) => {
      if (el === tiny && p === "::before") {
        const props: Record<string, string> = {
          display: "block",
          position: "absolute",
          content: '""',
          backgroundColor: "rgb(255, 255, 255)",
          backgroundImage: "none",
          boxShadow: "none",
          filter: "none",
          transform: "none",
          left: "-130px",
          top: "-20px",
          right: "auto",
          bottom: "auto",
          width: "140px",
          height: "44px",
          boxSizing: "border-box",
          marginLeft: "0px",
          marginRight: "0px",
          marginTop: "0px",
          marginBottom: "0px",
          borderLeftWidth: "0px",
          borderRightWidth: "0px",
          borderTopWidth: "0px",
          borderBottomWidth: "0px",
          paddingLeft: "0px",
          paddingRight: "0px",
          paddingTop: "0px",
          paddingBottom: "0px",
        }
        const kebab = (k: string) => k.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())
        return new Proxy(props, {
          get: (t, k: string) => (k === "getPropertyValue" ? (q: string) => t[q] ?? t[kebab(q)] ?? "" : t[k] ?? ""),
        }) as unknown as CSSStyleDeclaration
      }
      if (el === tiny && p === "::backdrop") {
        return { display: "none", getPropertyValue: () => "" } as unknown as CSSStyleDeclaration
      }
      return origGetCS(el, p)
    }) as typeof getComputedStyle
    try {
      expect(clearOfTopLayer(frame, [FIELD])).toBe(false)
    } finally {
      globalThis.getComputedStyle = origGetCS
    }
  })
})
