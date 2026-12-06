import { describe, expect, test } from "bun:test"
import { endMorph, morphLabel, morphPlan, type MorphRun } from "../src/ui/motion"

const plan = (a: string, b: string) => morphPlan(Array.from(a), Array.from(b))
const text = (s: string, runs: MorphRun[], kind: MorphRun["kind"]) =>
  runs.filter((r) => r.kind === kind).map((r) => Array.from(s).slice(kind === "in" ? r.to : r.from, (kind === "in" ? r.to : r.from) + r.n).join(""))

/** What a screen reader reads: the text outside aria-hidden parts. */
function readable(el: Element): string {
  let out = ""
  for (const node of Array.from(el.childNodes)) {
    if (node.nodeType === 3) out += node.textContent
    else if (node instanceof Element && node.getAttribute("aria-hidden") !== "true") out += readable(node)
  }
  return out
}

describe("a label's text morph", () => {
  test("Saving… → Saved: Sav stays, ing… goes, ed comes", () => {
    const p = plan("Saving…", "Saved")
    expect(p.whole).toBe(false)
    expect(text("Saving…", p.runs, "keep")).toEqual(["Sav"])
    expect(text("Saving…", p.runs, "out")).toEqual(["ing…"])
    expect(text("Saved", p.runs, "in")).toEqual(["ed"])
  })

  test("Save → Saving…: Sav stays, e goes, ing… comes", () => {
    const p = plan("Save", "Saving…")
    expect(p.whole).toBe(false)
    expect(text("Save", p.runs, "keep")).toEqual(["Sav"])
    expect(text("Save", p.runs, "out")).toEqual(["e"])
    expect(text("Saving…", p.runs, "in")).toEqual(["ing…"])
  })

  test("words that share little change whole", () => {
    const p = plan("Acme", "Couldn't fill")
    expect(p.whole).toBe(true)
    expect(p.runs.map((r) => r.kind)).toEqual(["out", "in"])
  })

  test("a run of six new letters changes the word whole", () => {
    expect(plan("Save", "Save this login").whole).toBe(true)
  })

  test("a lone shared letter doesn't stay: it would fly across the word", () => {
    const p = plan("abcxd", "abcyd")
    expect(p.whole).toBe(false)
    expect(text("abcxd", p.runs, "keep")).toEqual(["abc"])
    expect(text("abcxd", p.runs, "out")).toEqual(["xd"])
    expect(text("abcyd", p.runs, "in")).toEqual(["yd"])
  })

  test("the runs rebuild both texts", () => {
    for (const [a, b] of [["Saving…", "Saved"], ["Save", "Saving…"], ["Update", "Saving…"], ["", "Saved"], ["Saved", ""]] as const) {
      const p = plan(a, b)
      const old = p.runs.filter((r) => r.kind !== "in").map((r) => Array.from(a).slice(r.from, r.from + r.n).join("")).join("")
      const fresh = p.runs.filter((r) => r.kind !== "out").map((r) => Array.from(b).slice(r.to, r.to + r.n).join("")).join("")
      expect([old, fresh]).toEqual([a, b])
    }
  })

  test("a screen reader reads the new text whole, mid-morph and after, and an interrupted morph leaves nothing behind", () => {
    const el = document.createElement("span")
    el.textContent = "Save"
    el.dataset.text = "Save"
    document.body.append(el)
    morphLabel(el, "Saving…")
    expect(readable(el)).toBe("Saving…")
    morphLabel(el, "Save")
    expect(readable(el)).toBe("Save")
    expect(el.dataset.text).toBe("Save")
    endMorph(el)
    expect(el.textContent).toBe("Save")
    expect(el.children.length).toBe(0)
    el.remove()
  })

  /** A label laid out 8px a letter, so its width changes with its text (happy-dom does no layout). */
  const laidOut = (text: string) => {
    const el = document.createElement("span")
    el.textContent = text
    el.dataset.text = text
    const width = () => 8 * Array.from(el.querySelector(".morph-ghost")?.textContent ?? el.textContent ?? "").length
    el.getBoundingClientRect = () => ({ x: 0, y: 0, left: 0, top: 0, right: width(), bottom: 16, width: width(), height: 16, toJSON() {} }) as DOMRect
    Object.defineProperty(el, "offsetWidth", { get: width })
    document.body.append(el)
    return el
  }

  test("ended early, a morph stops its width too: the label is its new text's own width at once", () => {
    const el = laidOut("Save")
    morphLabel(el, "Saving…")
    expect(el.getAnimations().length).toBeGreaterThan(0)
    endMorph(el)
    expect(el.getAnimations()).toEqual([])
    expect(el.style.width).toBe("")
    expect(el.textContent).toBe("Saving…")
    el.remove()
  })

  test("right-to-left or joined letters change whole: split, they'd lose their shapes", () => {
    // Shared letters a morph would otherwise keep: حفظ → حفظ الآن.
    expect(plan("حفظ", "حفظ الآن").whole).toBe(false)
    const el = laidOut("حفظ")
    morphLabel(el, "حفظ الآن")
    expect(Array.from(el.querySelectorAll(".morph-out"), (s) => s.textContent)).toEqual(["حفظ"])
    expect(Array.from(el.querySelectorAll(".morph-run"), (s) => s.textContent)).toEqual(["حفظ الآن"])
    endMorph(el)
    el.remove()
  })

  test("interrupting an already-whole ellipsized morph preserves ellipsis clamping during fade-out", () => {
    const el = document.createElement("span")
    el.textContent = "Short"
    el.dataset.text = "Short"
    el.style.whiteSpace = "nowrap"
    el.getBoundingClientRect = () => ({ x: 0, y: 0, left: 0, top: 0, right: 64, bottom: 16, width: 64, height: 16, toJSON() {} }) as DOMRect
    Object.defineProperty(el, "offsetWidth", { configurable: true, get: () => 64 })
    Object.defineProperty(el, "clientWidth", { configurable: true, get: () => 64 })
    document.body.append(el)
    const scrollDescriptor = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollWidth")
    Object.defineProperty(HTMLElement.prototype, "scrollWidth", {
      configurable: true,
      get(this: HTMLElement) { return 8 * (this.textContent?.length ?? 0) },
    })
    try {
      // First morph overflows 64px (whole = true), laying out .morph-run with ellipsis at 64px.
      morphLabel(el, "A very long account title that overflows")
      const runSpan = el.querySelector<HTMLElement>(".morph-run")!
      Object.defineProperty(runSpan, "offsetWidth", { get: () => 64 })
      runSpan.getBoundingClientRect = () => ({ x: 0, y: 0, left: 0, top: 0, right: 64, bottom: 16, width: 64, height: 16, toJSON() {} }) as DOMRect
      expect(runSpan.style.textOverflow).toBe("ellipsis")
      // Interrupting mid-morph must keep .morph-out clamped with ellipsis instead of unclamping.
      morphLabel(el, "Couldn't fill")
      const outSpan = Array.from(el.querySelectorAll<HTMLElement>(".morph-out")).at(-1)!
      expect(outSpan.textContent).toBe("A very long account title that overflows")
      expect(outSpan.style.width).toBe("64px")
      expect(outSpan.style.textOverflow).toBe("ellipsis")
      expect(outSpan.style.overflow).toBe("clip visible")
      expect(outSpan.style.left).toBe("0px")
      endMorph(el)
    } finally {
      if (scrollDescriptor) Object.defineProperty(HTMLElement.prototype, "scrollWidth", scrollDescriptor)
      else delete (HTMLElement.prototype as { scrollWidth?: unknown }).scrollWidth
      el.remove()
    }
  })

  test("off the page it just changes", () => {
    const el = document.createElement("span")
    el.textContent = "Saving…"
    morphLabel(el, "Saved")
    expect(el.textContent).toBe("Saved")
    expect(el.children.length).toBe(0)
  })
})