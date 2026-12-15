// Deadbolt's keyhole in the focused login field (content/inline/keyhole.ts):
// where it sits, that it's Deadbolt's own closed host and never a cover of
// its own field, and that it's put away for a visibility reading.
import { afterEach, describe, expect, test } from "bun:test"
import { hideKeyhole, holdKeyhole, keyholeBox, keyholeHost, KEYHOLE_SIZE, onKeyhole, restKeyhole, showKeyhole, wakeKeyhole } from "../src/content/inline/keyhole"
import { isOwnHost } from "../src/content/shadow"
import { whenDrawn } from "../src/menu/pill"

afterEach(() => hideKeyhole())

describe("where it sits", () => {
  const field = { left: 370, top: 123, width: 460, height: 56 }
  test("at the field's right end, centred, inset as far as it is from the top up to 10px", () => {
    const box = keyholeBox(field, null)!
    expect(box.size).toBe(KEYHOLE_SIZE)
    expect(box.left + box.size).toBe(370 + 460 - 10)
    expect(box.top).toBe(Math.round(123 + (56 - KEYHOLE_SIZE) / 2))
  })
  test("a capsule centres the keyhole in its end cap, still clear of an eye", () => {
    const box = keyholeBox(field, null, true)!
    expect(box.left + box.size / 2).toBe(field.left + field.width - field.height / 2)
    expect(keyholeBox(field, 790, true)!.left + box.size).toBe(786)
  })
  test("left of a button at the field's end (an eye, a clear button, an arrow), never over it", () => {
    const box = keyholeBox(field, 790)!
    expect(box.left + box.size).toBeLessThanOrEqual(790 - 4)
  })
  test("a button in the field's left half isn't one at its end", () => {
    expect(keyholeBox(field, 400)).toEqual(keyholeBox(field, null))
  })
  test("smaller on a short field; none on one too small", () => {
    expect(keyholeBox({ ...field, height: 28 }, null)!.size).toBe(22)
    expect(keyholeBox({ ...field, height: 20 }, null)).toBeNull()
    expect(keyholeBox({ ...field, width: 90 }, null)).toBeNull()
  })
})

describe("its host", () => {
  test("is Deadbolt's own, with a closed shadow root the page can't read", () => {
    const input = document.createElement("input")
    document.body.append(input)
    showKeyhole(input, () => {})
    const host = keyholeHost()!
    expect(host.isConnected).toBe(true)
    expect(isOwnHost(host)).toBe(true)
    expect(host.shadowRoot).toBeNull()
    expect(host.matches("[popover]")).toBe(false)
    input.remove()
  })

  test("its host draws nothing of its own, so the fill's checks skip it as they skip the menu", () => {
    // happy-dom answers a host's own style for its pseudo-elements, so
    // paintedOver can't be run over it here (the E2E frameLogins run does).
    const input = document.createElement("input")
    document.body.append(input)
    showKeyhole(input, () => {})
    const host = keyholeHost()!
    expect(host.style.getPropertyValue("all")).toBe("initial")
    for (const p of ["background", "background-color", "background-image", "box-shadow", "outline"]) expect(host.style.getPropertyValue(p)).toBe("")
    expect(["", "0", "0px"]).toContain(host.style.getPropertyValue("border-width") || host.style.getPropertyValue("border"))
    expect(host.style.getPropertyPriority("position")).toBe("important")
    input.remove()
  })

  test("is put away at once for a reading, and while a pick's pill rests on the field", () => {
    const input = document.createElement("input")
    document.body.append(input)
    showKeyhole(input, () => {})
    const host = keyholeHost()!
    const release = holdKeyhole()
    expect(host.style.getPropertyValue("display")).toBe("none")
    release()
    restKeyhole()
    expect(host.style.getPropertyValue("display")).toBe("none")
    wakeKeyhole()
    input.remove()
  })

  test("tells its own events from the page's", () => {
    const input = document.createElement("input")
    document.body.append(input)
    showKeyhole(input, () => {})
    const host = keyholeHost()!
    expect(onKeyhole({ composedPath: () => [host, document.documentElement, document] } as unknown as Event)).toBe(true)
    expect(onKeyhole({ composedPath: () => [input, document.body, document] } as unknown as Event)).toBe(false)
    input.remove()
  })

  test("does not show on readOnly or disabled inputs", () => {
    const input = document.createElement("input")
    input.readOnly = true
    document.body.append(input)
    showKeyhole(input, () => {})
    expect(keyholeHost()?.isConnected ?? false).toBe(false)
    input.readOnly = false
    input.disabled = true
    showKeyhole(input, () => {})
    expect(keyholeHost()?.isConnected ?? false).toBe(false)
    input.remove()
  })

  test("hideKeyhole(true) resets stuck holds from teardown", () => {
    const input = document.createElement("input")
    document.body.append(input)
    showKeyhole(input, () => {})
    holdKeyhole()
    hideKeyhole(true)
    showKeyhole(input, () => {})
    expect(keyholeHost()?.isConnected).toBe(true)
    input.remove()
  })
})

describe("a pill that isn't laid out", () => {
  test("waits to be drawn before it says how it went, and goes ahead after a while anyway", async () => {
    const pill = document.createElement("div")
    document.body.append(pill)
    let ran = 0
    whenDrawn(pill, () => ran++, 30)
    expect(ran).toBe(0)
    await new Promise((r) => setTimeout(r, 60))
    expect(ran).toBe(1)
    pill.remove()
  })

  test("does not run if the pill was detached before drawing", async () => {
    const pill = document.createElement("div")
    let ran = 0
    whenDrawn(pill, () => ran++, 20)
    await new Promise((r) => setTimeout(r, 50))
    expect(ran).toBe(0)
  })
})
