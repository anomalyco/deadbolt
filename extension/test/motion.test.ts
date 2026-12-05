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

  test("off the page it just changes", () => {
    const el = document.createElement("span")
    el.textContent = "Saving…"
    morphLabel(el, "Saved")
    expect(el.textContent).toBe("Saved")
    expect(el.children.length).toBe(0)
  })
})