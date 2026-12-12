import { expect, test } from "bun:test"
import { LatestIntent } from "../src/content/inline/intent"
import { CHIP, curtainAt, CURTAIN_MS, type CurtainPlan } from "../src/ui/curtain"
import { gridBox } from "../src/ui/motion"

const box = (left: number, top: number, width: number, height: number) => ({ left, top, width, height })

test("tile centre follows the same segment at every sample, even on a short field", () => {
  for (const height of [26, 21]) for (const side of ["above", "below"] as const) {
    const y = side === "below" ? 107 : 427
    const chip = box(293, y, 120, height)
    const plan: CurtainPlan = { menu: box(100, 146, 320, 265), field: box(100, y - 7, 320, 40), chip, side, union: box(0, 0, 500, 500), reduced: false }
    const row = box(106, 175, 308, 46)
    for (const [padding, size] of [[6, 26], [8, 28]]) {
      const x0 = row.left + padding + size / 2
      const dx = chip.left + 13 * height / CHIP.height - x0
      const dy = chip.top + height / 2 - 198
      let worst = 0
      for (let ms = 0; ms <= CURTAIN_MS; ms += 1000 / 120) {
        const s = curtainAt(plan, row, ms, padding + size / 2)
        const x = s.chip.left + ((padding + size / 2) * (1 - s.lw) + 13 * s.lw) * s.scale
        const y = s.chip.top + s.chip.height / 2
        worst = Math.max(worst, Math.abs(dx * (y - 198) - dy * (x - x0)) / Math.hypot(dx, dy))
      }
      expect(worst).toBeLessThanOrEqual(1 / 64)
    }
  }
})

test("a stationary edge never toggles across a half-device-pixel rounding boundary", () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "devicePixelRatio")
  Object.defineProperty(globalThis, "devicePixelRatio", { configurable: true, value: 2 })
  try {
    for (const delta of [0.24, 0.25, 0.26]) {
      const b = gridBox(box(100, 30, 313, 40), { left: { value: delta }, top: { value: delta }, width: { value: -delta }, height: { value: -delta } })
      expect(b.left + b.width).toBe(413)
      expect(b.top + b.height).toBe(70)
    }
  } finally {
    if (previous) Object.defineProperty(globalThis, "devicePixelRatio", previous)
    else Reflect.deleteProperty(globalThis, "devicePixelRatio")
  }
})

test("pending focus collapses to the latest field and Escape invalidates a lookup", async () => {
  const queue = new LatestIntent<string>()
  const shown: string[] = []
  const gate = Promise.withResolvers<void>()
  for (const id of ["A", "B", "C"]) queue.request(id, false, async (current, edited) => {
    await gate.promise
    if (current()) shown.push(id + (edited() ? " filtered" : ""))
  })
  queue.edit("C", true)
  gate.resolve()
  await Bun.sleep(0)
  queue.request("D", true, async (current) => {
    await Promise.resolve()
    if (current()) shown.push("D")
  })
  queue.cancel()
  await Bun.sleep(0)
  expect(shown).toEqual(["C filtered"])
})
