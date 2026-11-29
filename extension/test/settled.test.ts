// When the top page tells the background it settled (db:settled): a page that
// has shown no login form for a moment, or a code step (content.ts scan), and
// how content.ts remembers it.
import { describe, expect, test } from "bun:test"
import { settleDue, settleStep, type Settle } from "../src/content/settled"

const HOME = "https://app.example.com/"

/** content.ts's own bookkeeping: the step and form snapshot it last told, and whether this one is told too. */
function page() {
  let told: Settle | null = null
  return {
    /** The page settled as a code step (`mfa`) or as the page `url`, with form snapshot `form`. */
    settle(url: string, form: number, mfa = false) {
      const step = settleStep(mfa, url)
      const due = settleDue(told, step, form)
      if (due) told = { step, form }
      return due
    },
    /** A submit: the sign-in is its own, whatever was told before. */
    submitted() {
      told = null
    },
    /** What content.ts remembers of it now. */
    told: () => told,
  }
}

describe("a settle on the same URL", () => {
  test("is told once for a form, and again when another form appears on that URL", () => {
    const p = page()
    expect(p.settle(HOME, 4)).toBe(true)
    // The same page, the same form gone: nothing new to tell.
    expect(p.settle(HOME, 4)).toBe(false)
    // Signed out, the app opens its Sign in modal over `/`: a new form, a new sign-in.
    expect(p.settle(HOME, 9)).toBe(true)
    expect(p.settle(HOME, 9)).toBe(false)
    // And another form, another time.
    expect(p.settle(HOME, 12)).toBe(true)
  })

  test("a submitted form is a new sign-in, even with its snapshot unchanged", () => {
    const p = page()
    expect(p.settle(HOME, 9)).toBe(true)
    p.submitted()
    expect(p.settle(HOME, 9)).toBe(true)
    expect(p.settle(HOME, 9)).toBe(false)
  })

  test("a code step is its own settle, and a URL's isn't the code step's", () => {
    const p = page()
    expect(p.settle(HOME, 5)).toBe(true)
    expect(p.settle(HOME, 5, true)).toBe(true)
    expect(p.settle(HOME, 5, true)).toBe(false)
    // Back on the page, a code step behind it: the URL's own settle is news, once.
    expect(p.settle(HOME, 5)).toBe(true)
    expect(p.settle(HOME, 5)).toBe(false)
    expect(settleStep(true, HOME)).toBe(`mfa ${HOME}`)
  })

  test("another page, or its own sign-in again, is news", () => {
    const p = page()
    expect(p.settle(HOME, 7)).toBe(true)
    expect(p.settle("https://app.example.com/home", 7)).toBe(true)
    expect(p.settle("https://app.example.com/home", 7)).toBe(false)
    expect(p.settle(HOME, 7)).toBe(true)
    expect(p.told()).toEqual({ step: HOME, form: 7 })
  })
})
