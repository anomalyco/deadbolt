import { describe, expect, test } from "bun:test"
import { endButton, fieldChip } from "../src/content/inline/chip"
import { colorOf, darkGround, toneOf } from "../src/content/inline/ground"
import { markOwnHost } from "../src/content/shadow"
import { pillBox, setPillGeometry } from "../src/ui/pill-frame"
import { boxed, shellOf } from "../src/content/sweep"
import { backingAt, CURTAIN_MS, curtainAt, foldBacking, landingInsets, union, type CurtainPlan } from "../src/ui/curtain"

const box = (left: number, top: number, width: number, height: number) => ({ left, top, width, height })

describe("the curtain tuck", () => {
  const field = box(100, 200, 300, 40)
  const menu = box(100, 246, 300, 127)
  const chip = box(310, 207, 83, 26)
  const row = box(103, 275, 294, 46)
  const plan: CurtainPlan = { menu, field, chip, union: union(menu, chip, { width: 1280, height: 800 }), side: "below", reduced: false }

  test("the host's still box holds the list, the chip and their shadows, inside the viewport", () => {
    const u = plan.union
    expect(u.left).toBeLessThanOrEqual(menu.left - 20)
    expect(u.top).toBeLessThanOrEqual(chip.top - 20)
    expect(u.top + u.height).toBeGreaterThanOrEqual(menu.top + menu.height + 20)
    expect(union(box(0, 0, 100, 100), box(0, 0, 10, 10), { width: 50, height: 50 })).toEqual({ left: 0, top: 0, width: 50, height: 50 })
  })

  test("clipping a landed chip preserves both the old paint and the next paint", () => {
    for (const [menu, chip] of [
      [box(290, 220, 320, 125), box(473, 181, 131, 26)],
      [box(568, 12, 320, 66), box(813, 12, 75, 26)],
      [box(0, 16, 220, 125), box(69.5, 150.5, 135.5, 20)],
    ] as const) {
      const backing = foldBacking(menu, chip, { width: 900, height: 640 })
      const fold = { menu, chip, union: backing, reduced: false }
      const first = backingAt(fold, 0)
      expect([first.left, first.top]).toEqual([menu.left, menu.top])
      expect(backingAt(fold, CURTAIN_MS)).toEqual(backing)
      const { right, top } = landingInsets(fold)
      // Parent clips first; the previous child paint still uses union coordinates.
      const x = chip.left + chip.width + right - backing.width
      const y = chip.top - top
      expect([x, y]).toEqual([backing.left, backing.top])
      // Child switches to right/top anchoring first, before the parent clips.
      expect([backing.left + backing.width - right - chip.width, backing.top + top]).toEqual([chip.left, chip.top])
    }
  })

  test("it starts on the row and lands on the chip, the list gone under the field", () => {
    const start = curtainAt(plan, row, 0)
    expect(start.chip).toEqual(row)
    expect(start.menuTop).toBe(menu.top)
    expect(curtainAt(plan, row, 50).menuTop).toBeLessThan(menu.top)
    const end = curtainAt(plan, row, CURTAIN_MS)
    expect(end.done).toBe(true)
    for (const k of ["left", "top", "width", "height"] as const) expect(Math.abs(end.chip[k] - chip[k])).toBeLessThan(0.5)
    // The list's top has gone above the field's bottom edge, past its own height.
    expect(end.menuTop + menu.height).toBeLessThan(field.top + field.height)
    expect(end.shadow).toBeLessThan(0.01)
  })

  test("the shell moves with the row from the first stroke in either direction", () => {
    for (const side of ["below", "above"] as const) {
      const field = { ...plan.field, top: side === "below" ? 200 : 379 }
      const chip = { ...plan.chip, top: field.top + 7 }
      const fit = { ...plan, field, chip, side }
      const sign = side === "below" ? -1 : 1
      const first = curtainAt(fit, row, 25)
      const dy = first.chip.top + first.chip.height / 2 - (row.top + row.height / 2)
      expect(sign * dy).toBeGreaterThan(0)
      expect(Math.abs(first.menuTop - menu.top - dy)).toBeLessThan(1 / 64)
      let last = menu.top
      for (let ms = 0; ms <= CURTAIN_MS; ms += 4) {
        const frame = curtainAt(fit, row, ms)
        expect(sign * (frame.menuTop - last)).toBeGreaterThanOrEqual(-0.001)
        expect(frame.edge).toBe(side === "below" ? field.top + field.height : field.top)
        expect(frame.chipInk).toBe(1)
        if (ms >= 100) expect(frame.menuInk).toBe(0)
        last = frame.menuTop
      }
    }
  })

  test("reduced motion: no travel, the list fades and the chip fades in at its place", () => {
    const r = { ...plan, reduced: true }
    const s = curtainAt(r, row, 40)
    expect(s.chip).toEqual(chip)
    expect(s.menuTop).toBe(menu.top)
    expect(s.chipInk).toBe(0)
    expect(s.menuInk).toBeGreaterThan(0)
    expect(s.menuInk).toBeLessThan(1)
    expect(curtainAt(r, row, 330).chipInk).toBe(1)
  })
})

function input(style: string, html = "") {
  document.body.innerHTML = `<div><div style="position:relative"><input style="${style}">${html}</div></div>`
  return document.querySelector("input")!
}

describe("the chip on its field", () => {
  test("it's centred on the field, shorter on a short one, and never wider than fits", () => {
    const wide = fieldChip(null, box(0, 0, 360, 40))
    expect(wide.height).toBe(26)
    expect(wide.end).toBe(7)
    expect(wide.maxWidth).toBeCloseTo(360 * 0.62)
    const narrow = fieldChip(null, box(0, 0, 120, 27))
    expect(narrow.height).toBe(21)
    expect(narrow.maxWidth).toBe(96)
    // Very narrow: as wide as fits inside it, 6px clear each side.
    expect(fieldChip(null, box(0, 0, 90, 27)).maxWidth).toBe(78)
  })

  test("the host clip, chip and tile follow the tighter right corner at the same scale", () => {
    try {
      for (const [corners, fieldHeight, radius, tileRadius] of [
        ["0px", 48, 4, 3],
        ["2px", 44, 6, 3],
        ["8px", 40, 9, 5],
        ["12px", 44, 9, 5],
        ["20px", 52, 9, 5],
        ["20px", 44, 11, 7],
        ["9999px", 48, 13, 9],
        ["50%", 30, 12, 9],
        ["0 24px 4px 0", 48, 8, 4],
      ] as const) {
        const el = input(`border: 1px solid; border-radius: ${corners}`)
        const at = fieldChip(el, box(0, 0, 320, fieldHeight))
        expect(at.radius).toBeCloseTo(radius)
        setPillGeometry({ pillHeight: at.height, pillRadius: at.radius })
        expect(pillBox.radius * pillBox.k).toBeCloseTo(radius)
        expect(pillBox.tileRadius).toBeCloseTo(tileRadius)
        if (radius === at.height / 2) {
          expect(at.end + radius).toBe(fieldHeight / 2)
          expect(pillBox.padRight).toBe(13)
        }
      }
      expect(fieldChip(null, box(0, 0, 320, 30)).radius).toBeCloseTo(9 * 24 / 26)
    } finally {
      setPillGeometry({})
    }
  })

  test("a borderless input takes its outline from a tight single-field fieldset", () => {
    document.body.innerHTML = `<fieldset style="border:1px solid; border-radius:50%"><legend>Email</legend>
      <input style="border:0; background:transparent"></fieldset>`
    const el = document.querySelector("input")!
    const shell = document.querySelector("fieldset")!
    shell.getBoundingClientRect = () => new DOMRect(0, 0, 340, 48)
    el.getBoundingClientRect = () => new DOMRect(6, 6, 328, 36)
    expect(shellOf(el)).toBe(shell)
    expect(fieldChip(el, el.getBoundingClientRect()).radius).toBe(13)
    shell.append(document.createElement("input"))
    expect(shellOf(el)).toBeNull()
  })

  test("it moves left of a button at the field's end", () => {
    const el = input("", '<button aria-label="Show password"></button>')
    const r = box(0, 0, 300, 40)
    const button = document.querySelector("button")!
    el.getBoundingClientRect = () => ({ ...r, right: 300, bottom: 40, x: 0, y: 0, toJSON() {} }) as DOMRect
    button.getBoundingClientRect = () => ({ left: 266, top: 8, width: 24, height: 24, right: 290, bottom: 32, x: 266, y: 8, toJSON() {} }) as DOMRect
    expect(endButton(el, r)).toBe(266)
    expect(fieldChip(el, r).end).toBe(300 - 266 + 4)
  })

  test("it dodges a compact body-mounted trailing badge while ignoring Deadbolt's own host and wide covers", () => {
    const el = input("", "")
    const r = box(0, 0, 300, 40)
    el.getBoundingClientRect = () => ({ ...r, right: 300, bottom: 40, x: 0, y: 0, toJSON() {} }) as DOMRect
    const badge = document.createElement("div")
    badge.getBoundingClientRect = () => ({ left: 236, top: 8, width: 28, height: 24, right: 264, bottom: 32, x: 236, y: 8, toJSON() {} }) as DOMRect
    const own = document.createElement("div")
    markOwnHost(own)
    own.getBoundingClientRect = () => ({ left: 200, top: 8, width: 24, height: 24, right: 224, bottom: 32, x: 200, y: 8, toJSON() {} }) as DOMRect
    const wide = document.createElement("div")
    wide.getBoundingClientRect = () => ({ left: 0, top: 0, width: 300, height: 40, right: 300, bottom: 40, x: 0, y: 0, toJSON() {} }) as DOMRect
    const invisible = document.createElement("div")
    invisible.style.opacity = "0"
    document.body.append(invisible)
    invisible.getBoundingClientRect = () => ({ left: 210, top: 8, width: 20, height: 20, right: 230, bottom: 28, x: 210, y: 8, toJSON() {} }) as DOMRect
    const prev = document.elementsFromPoint
    document.elementsFromPoint = (x) => (x >= 236 && x <= 264 ? [own, wide, invisible, badge, el] : [own, wide, invisible, el])
    try {
      expect(endButton(el, r)).toBe(236)
      expect(fieldChip(el, r).end).toBe(300 - 236 + 4)
      // Wide desktop input (460px): badge inset 8px from right edge must still be sampled.
      const wr = box(0, 0, 460, 40)
      el.getBoundingClientRect = () => ({ ...wr, right: 460, bottom: 40, x: 0, y: 0, toJSON() {} }) as DOMRect
      const edgeBadge = document.createElement("div")
      edgeBadge.getBoundingClientRect = () => ({ left: 428, top: 8, width: 24, height: 24, right: 452, bottom: 32, x: 428, y: 8, toJSON() {} }) as DOMRect
      document.elementsFromPoint = (x) => (x >= 428 && x <= 452 ? [edgeBadge, el] : [el])
      expect(endButton(el, wr)).toBe(428)
      // Shadow DOM input stops at its outermost shadow host and ignores badges stacked behind it.
      const host = document.createElement("div")
      document.body.append(host)
      const sr = host.attachShadow({ mode: "open" })
      const inner = document.createElement("input")
      sr.append(inner)
      const behind = document.createElement("div")
      behind.getBoundingClientRect = () => ({ left: 240, top: 8, width: 24, height: 24, right: 264, bottom: 32, x: 240, y: 8, toJSON() {} }) as DOMRect
      document.elementsFromPoint = () => [host, behind]
      expect(endButton(inner, r)).toBeNull()
    } finally {
      document.elementsFromPoint = prev
    }
  })

  test("its tone is the field's own ground, or what shows through it", () => {
    expect(toneOf(input("background-color: rgb(255, 255, 255)"))).toBe("light")
    expect(toneOf(input("background-color: rgb(13, 17, 23)"))).toBe("dark")
    expect(toneOf(input("background-color: transparent"))).toBe("light")
  })

  test("it reads the page's own way of writing a colour", () => {
    expect(darkGround(colorOf("rgb(255 255 255 / 80%)")!)).toBe(false)
    expect(colorOf("rgb(255 255 255 / 80%)")!.alpha).toBeCloseTo(0.8)
    expect(colorOf("rgba(0, 0, 0, 0)")!.alpha).toBe(0)
    // CSS Color 4: L as a fraction or a percentage, its own perceptual scale.
    expect(darkGround(colorOf("oklch(0.35 0.02 250)")!)).toBe(true)
    expect(darkGround(colorOf("oklch(75% 0 0)")!)).toBe(false)
    expect(darkGround(colorOf("oklab(0.3 0 0)")!)).toBe(true)
    expect(darkGround(colorOf("color(srgb 0.1 0.1 0.12)")!)).toBe(true)
    expect(darkGround(colorOf("color(display-p3 1 1 1)")!)).toBe(false)
    expect(colorOf("transparent")).toBeNull()
    expect(colorOf("currentColor")).toBeNull()
  })

  test("a field in a shadow root takes its ground from the page around it", () => {
    document.body.innerHTML = '<div style="background-color: rgb(10, 10, 12)"><span id="wrap"></span></div>'
    const root = document.getElementById("wrap")!.attachShadow({ mode: "open" })
    const el = document.createElement("input")
    el.style.backgroundColor = "transparent"
    root.append(el)
    expect(toneOf(el)).toBe("dark")
  })
})

describe("the hairline sweep", () => {
  test("it runs round a field with a box, never round an underline or a bare input", () => {
    expect(boxed(input("border: 1px solid rgb(200, 200, 200)"))).toBe(true)
    expect(boxed(input("border: 0; background-color: rgb(255, 255, 255)"))).toBe(true)
    expect(boxed(input("border: 0; border-bottom: 1px solid rgb(0, 0, 0); background-color: transparent"))).toBe(false)
    expect(boxed(input("border: 0; background-color: transparent"))).toBe(false)
  })
})
