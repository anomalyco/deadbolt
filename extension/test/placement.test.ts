import { describe, expect, test } from "bun:test"
import { MENU_GAP, MENU_GAP_MAX, MENU_MARGIN, menuPlace } from "../src/content/inline/dom"
import { chipHeight } from "../src/ui/curtain"

// A 900 px tall viewport and a 150 px list (three rows).
const VIEW = 900
const HEIGHT = 150
const field = (top: number, height = 40) => ({ top, bottom: top + height })

describe("the account list's place by its field", () => {
  test("it goes below the field, 6 px under it", () => {
    for (const top of [0, 20, 400, 600]) {
      const r = field(top)
      expect(menuPlace(r, HEIGHT, VIEW)).toEqual({ side: "below", top: r.bottom + MENU_GAP })
    }
  })

  test("a field with a focus ring gets the gap past its ring, up to 8 px", () => {
    const r = field(400)
    expect(menuPlace(r, HEIGHT, VIEW, { gap: 8 }).top).toBe(r.bottom + 8)
    expect(MENU_GAP_MAX).toBe(8)
  })

  test("it goes above only when it can't fit below, clearing the field's label", () => {
    const r = field(800)
    expect(menuPlace(r, HEIGHT, VIEW)).toEqual({ side: "above", top: 800 - HEIGHT - MENU_GAP })
    // A label over the field: the list sits over the label, not on it.
    expect(menuPlace(r, HEIGHT, VIEW, { label: 778 })).toEqual({ side: "above", top: 778 - HEIGHT - MENU_GAP })
    // Below, the label doesn't matter.
    expect(menuPlace(field(400), HEIGHT, VIEW, { label: 378 }).side).toBe("below")
  })

  test("above, it doesn't sit on another field of the form unless neither side fits", () => {
    const password = field(800)
    expect(menuPlace(password, HEIGHT, VIEW, { others: [field(730)] }).side).toBe("above")
    expect(menuPlace(password, HEIGHT, VIEW, { others: [field(100)] })).toEqual({ side: "above", top: 800 - HEIGHT - MENU_GAP })
  })

  test("with no room either side it goes above, kept inside the viewport", () => {
    expect(menuPlace(field(60), 880, VIEW)).toEqual({ side: "above", top: MENU_MARGIN })
  })

  test("a list that grows keeps its near edge pinned and stays on its side while it fits", () => {
    const low = field(700)
    let side = menuPlace(low, 58, VIEW).side
    expect(side).toBe("below")
    // Grown past the room below, it goes above, and stays there while it fits.
    const placed = menuPlace(low, 242, VIEW, { was: side })
    expect(placed).toEqual({ side: "above", top: 700 - 242 - MENU_GAP })
    side = placed.side
    expect(menuPlace(low, 150, VIEW, { was: side }).side).toBe("above")
    // Opened below, it stays below as it grows while it fits.
    const r = field(100)
    for (const height of [58, 104, 150, 242]) expect(menuPlace(r, height, VIEW, { was: "below" })).toEqual({ side: "below", top: r.bottom + MENU_GAP })
  })
})

describe("the chip's height on its field", () => {
  test("26 px where there's room, never over a short field's border", () => {
    expect(chipHeight(40)).toBe(26)
    expect(chipHeight(32)).toBe(26)
    expect(chipHeight(30)).toBe(24)
    // Hacker News's 27 px boxes.
    expect(chipHeight(27)).toBe(21)
    expect(chipHeight(23)).toBe(17)
    expect(chipHeight(16)).toBe(14)
  })
})
