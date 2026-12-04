// The corner sign-in offer's own parts (src/menu/corner.ts): "Not now" in the
// shell's band, whose caption the band rolls, and a pick folding into its
// pill with no ring. And the shell's sizes, which the content script guesses
// (content/inline/dom.ts) before the frame says them.

import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { MENU_CHROME, MENU_ROW, RADIUS, SIGNIN_GUESS } from "../src/content/inline/dom"
import { CORNER_WIDTH, dismissButton, foldPick, LISTED_HEIGHT, NOT_NOW, type DismissHost, type FoldHost } from "../src/menu/corner"
import { foldInto, onFoldEnd, onFoldPlan, type FoldViewHost } from "../src/menu/fold-view"
import { createPillController } from "../src/menu/pill"
import type { PickReply } from "../src/messages"
import { CHIP } from "../src/ui/curtain"
import { ROLL_CSS, rollLabel } from "../src/ui/motion"
import { MARK_ROOM } from "../src/ui/pill-frame"

const trusted = <T extends Event>(event: T): T => (Object.defineProperty(event, "isTrusted", { value: true }), event)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

// Animations that never end by themselves: what they'd remove when over (a pill's glow) stays to be seen.
const animate = Element.prototype.animate
beforeAll(() => {
  Element.prototype.animate = (() => ({ finished: new Promise(() => {}), cancel() {}, finish() {} })) as unknown as typeof animate
})
afterAll(() => {
  Element.prototype.animate = animate
})

describe("the shell's sizes", () => {
  const css = readFileSync(join(import.meta.dir, "../static/menu.css"), "utf8")
  /** The declarations of the rule for exactly `selector`. */
  const rule = (selector: string) => css.match(new RegExp(`(?:^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`))?.[1] ?? ""
  const px = (text: string, prop: string) => Number(text.match(new RegExp(`(?:^|\\s)${prop}: (-?\\d+)px`))?.[1])

  test("the content script guesses the offer at rest: the shell round one row, as wide as the frame asks for", () => {
    expect(SIGNIN_GUESS).toEqual({ width: CORNER_WIDTH, height: MENU_ROW + MENU_CHROME })
    expect(SIGNIN_GUESS).toEqual({ width: 300, height: 81 })
    expect(px(rule(".surface"), "border-radius")).toBe(RADIUS)
  })

  test("listed, it's three rows tall whatever the count", () => {
    const list = rule(".universal.expanded .list")
    expect(px(list, "height")).toBe(3 * MENU_ROW + 2 * px(rule(".list"), "padding"))
    expect(px(list, "height")).toBe(LISTED_HEIGHT)
    expect(list).toContain("max-height: none")
  })

  test("it keeps the shell's band and tray: nothing of them is hidden or restyled, only laid out to fill the frame", () => {
    expect(css).not.toMatch(/\.universal \.band \{[^}]*display: none/)
    for (const part of [".highlight", ".row"]) expect(css).not.toContain(`.universal ${part} {`)
    // The shell fills its frame as it springs: only how it's laid out changes, never how it looks.
    const layout = /^\s*(display: flex|flex: [^;]+|flex-direction: column|height: 100%|min-height: 0|max-height: none);$/
    for (const selector of [".surface.universal", ".surface.universal > .band,\n.surface.universal .foot", ".surface.universal .tray", ".surface.universal .list"]) {
      const decls = rule(selector).split("\n").filter((l) => l.trim())
      expect(decls.length).toBeGreaterThan(0)
      for (const d of decls) expect(d).toMatch(layout)
    }
  })

  test("the × and the chevron under it share one centre line, 23px in from the shell's edge", () => {
    const [, bandRight] = rule(".universal .band").match(/padding: 0 (\d+)px 0 \d+px/) ?? []
    const [, rowRight] = rule(".row").match(/padding: 0 (\d+)px 0 \d+px/) ?? []
    const [, shellSide] = rule(".surface").match(/padding: 0 (\d+)px \d+px/) ?? []
    const x = rule(".signin-dismiss")
    const more = rule(".universal .row .more")
    const [, moreRight] = more.match(/margin: 0 (-?\d+)px 0 auto/) ?? []
    const cross = Number(shellSide) + Number(bandRight) + px(x, "width") / 2
    const chevron = Number(shellSide) + px(rule(".list"), "padding") + Number(rowRight) + Number(moreRight) + px(more, "width") / 2
    expect(cross).toBe(23)
    expect(chevron).toBe(cross)
    expect([px(x, "width"), px(x, "height"), px(x, "border-radius")]).toEqual([20, 20, 6])
  })

  test("folding into its pill, nothing in the band is cut at once: it fades with the shell (menu/fold-view.ts)", () => {
    expect(css).not.toMatch(/\.universal\.folded[^{]*\{[^}]*visibility: hidden/)
  })

  test("the ×'s lit state is the frame's own word, not :hover, and Tab skips it for the list", () => {
    expect(css).not.toContain(".signin-dismiss:hover")
    expect(css).not.toContain(".signin-dismiss:focus-visible")
    expect(rule(".signin-dismiss.over")).toContain("background: var(--hover)")
  })

  test("the band's site caption stays a block box so long hostnames ellipsis", () => {
    expect(rule(".band .site")).toContain("text-overflow: ellipsis")
    expect(rule(".universal .band .site")).not.toContain("display: inline-flex")
  })

  test("the caption fills the band between the brand and the ×, ending at the ×: a long hostname is cut, never the brand", () => {
    const site = rule(".universal .band .site")
    expect(site).toContain("flex: 1")
    expect(site).toContain("text-align: right")
    expect(site).not.toContain("margin-left")
    expect(rule(".brand")).toContain("flex-shrink: 0")
    expect(rule(".signin-dismiss")).toContain("flex: none")
  })

  test("a long title in the corner's pill ends in an ellipsis", () => {
    const label = rule(".pill.corner .pill-label")
    expect(label).toContain("display: block")
    expect(label).toContain("text-overflow: ellipsis")
  })
})

describe("the band's caption rolling right-aligned", () => {
  test("each word keeps its ellipsis mid-roll, and once rolled the caption is plain text again", async () => {
    document.body.innerHTML = `<span class="site">a-rather-long-hostname.example.test</span>`
    const el = document.querySelector<HTMLElement>(".site")!
    Object.defineProperty(el, "clientWidth", { value: 120 })
    const held = Element.prototype.animate
    let end = () => {}
    const finished = new Promise<void>((r) => (end = r))
    Element.prototype.animate = (() => ({ finished, cancel() {}, finish() {} })) as unknown as typeof held
    try {
      rollLabel(el, NOT_NOW, { align: "right" })
      expect(el.classList.contains("roll-right")).toBe(true)
      // The old word, wider than the new, is cut at the slot's width, not the new word's.
      expect(el.querySelector<HTMLElement>(".roll-out")?.style.maxWidth).toBe("120px")
      expect(ROLL_CSS).toContain(".roll-right .roll-window{max-width:100%}")
      expect(ROLL_CSS).toContain(".roll-right .roll-in,.roll-right .roll-out{max-width:100%;overflow:clip visible;text-overflow:ellipsis")
      expect(el.style.overflow).toBe("")
      end()
      await sleep(0)
      expect(el.children.length).toBe(0)
      expect(el.textContent).toBe(NOT_NOW)
      expect(el.dataset.text).toBe(NOT_NOW)
    } finally {
      Element.prototype.animate = held
    }
  })

  test("a roll cut short by the next one leaves the label to it", async () => {
    document.body.innerHTML = `<span class="site">acme.test</span>`
    const el = document.querySelector<HTMLElement>(".site")!
    const held = Element.prototype.animate
    let fail = () => {}
    const first = new Promise<void>((_, r) => (fail = () => r(new Error("cancelled"))))
    first.catch(() => {})
    let calls = 0
    Element.prototype.animate = (() => ({ finished: calls++ < 2 ? first : new Promise(() => {}), cancel() {}, finish() {} })) as unknown as typeof held
    try {
      rollLabel(el, NOT_NOW, { align: "right" })
      rollLabel(el, "acme.test", { align: "right" })
      fail()
      await sleep(0)
      expect(el.querySelector(".roll-text")?.textContent).toBe("acme.test")
    } finally {
      Element.prototype.animate = held
    }
  })
})

describe("\"Not now\" in the band", () => {
  let caption: HTMLElement
  let busy = false
  /** Whether the pointer events to come are the person's own movement (menu.ts moving). */
  let real = true
  let pressed: HTMLElement[] = []
  let dismissals: MouseEvent[] = []
  let answer: (gone: boolean) => void = () => {}
  const host = (): DismissHost => ({
    caption,
    site: () => "acme.test",
    busy: () => busy,
    real: () => real,
    press: (el) => void pressed.push(el),
    dismiss: (e) => (dismissals.push(e), new Promise((r) => (answer = r))),
  })
  const mount = () => {
    const dismiss = dismissButton(host())
    caption.after(dismiss.el)
    return dismiss
  }

  beforeEach(() => {
    document.body.innerHTML = `<header class="band"><span class="brand">Deadbolt</span><span id="site" class="site">acme.test</span></header>`
    caption = document.getElementById("site")!
    caption.dataset.text = "acme.test"
    busy = false
    real = true
    pressed = []
    dismissals = []
  })

  test("is a drawn ×, out of the Tab order, and says what it does to a screen reader", () => {
    const { el } = mount()
    expect(el.className).toBe("signin-dismiss")
    expect(el.textContent).toBe("")
    expect(el.getAttribute("tabindex")).toBe("-1")
    expect(el.querySelector("svg path")?.getAttribute("d")).toBe("M4.5 4.5l7 7M11.5 4.5l-7 7")
    expect(el.getAttribute("aria-label")).toBe("Not now for this site (30 minutes)")
    expect(el.parentElement?.className).toBe("band")
  })

  test("the band's caption rolls to what it does while the pointer is on it, and back to the site as it leaves", () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerenter"))
    expect(caption.dataset.text).toBe(NOT_NOW)
    expect(caption.querySelector(".roll-text")?.textContent).toBe("Not now · 30 min")
    expect(el.classList.contains("over")).toBe(true)
    el.dispatchEvent(new PointerEvent("pointerleave"))
    expect(caption.dataset.text).toBe("acme.test")
    expect(caption.querySelector(".roll-text")?.textContent).toBe("acme.test")
    expect(el.classList.contains("over")).toBe(false)
  })

  test("the pointer leaving the frame for the page, which the frame never hears of, is the content script's to say", () => {
    const dismiss = mount()
    dismiss.el.dispatchEvent(new PointerEvent("pointermove"))
    expect(caption.dataset.text).toBe(NOT_NOW)
    dismiss.away()
    expect(caption.dataset.text).toBe("acme.test")
    expect(dismiss.el.classList.contains("over")).toBe(false)
    // Said again while the pointer stays in the page: nothing more to do.
    dismiss.away()
    expect(caption.dataset.text).toBe("acme.test")
  })

  test("a pointer the browser replays where it last was, or one resting where the offer came in, rolls nothing", () => {
    const { el } = mount()
    real = false
    el.dispatchEvent(new PointerEvent("pointerenter"))
    el.dispatchEvent(new PointerEvent("pointermove"))
    expect(caption.dataset.text).toBe("acme.test")
    expect(el.classList.contains("over")).toBe(false)
    // Its first real movement there does.
    real = true
    el.dispatchEvent(new PointerEvent("pointermove"))
    expect(caption.dataset.text).toBe(NOT_NOW)
  })

  test("nothing rolls under a pick", () => {
    const { el } = mount()
    busy = true
    el.dispatchEvent(new PointerEvent("pointerenter"))
    expect(caption.dataset.text).toBe("acme.test")
    expect(caption.textContent).toBe("acme.test")
  })

  test("only the person's own main-button press shows as one", () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerdown", { button: 0 }))
    el.dispatchEvent(trusted(new PointerEvent("pointerdown", { button: 2 })))
    busy = true
    el.dispatchEvent(trusted(new PointerEvent("pointerdown", { button: 0 })))
    expect(pressed).toEqual([])
    busy = false
    el.dispatchEvent(trusted(new PointerEvent("pointerdown", { button: 0 })))
    expect(pressed).toEqual([el])
  })

  test("a click is the host's to check; while it's checked nothing rolls, and refused, the band says where the pointer is by then", async () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerenter"))
    const click = new MouseEvent("click", { detail: 1 })
    el.dispatchEvent(click)
    // A second click while the first is checked asks nothing more.
    el.dispatchEvent(new MouseEvent("click", { detail: 1 }))
    expect(dismissals).toEqual([click])
    el.dispatchEvent(new PointerEvent("pointerleave"))
    expect(caption.dataset.text).toBe(NOT_NOW)
    answer(false)
    await sleep(0)
    expect(caption.dataset.text).toBe("acme.test")
    // Free again: the next click is checked too, and refused with the pointer still on it, the caption stays.
    el.dispatchEvent(new PointerEvent("pointerenter"))
    el.dispatchEvent(new MouseEvent("click", { detail: 1 }))
    expect(dismissals.length).toBe(2)
    answer(false)
    await sleep(0)
    expect(caption.dataset.text).toBe(NOT_NOW)
  })

  test("dismissed, the caption stays: the offer is on its way out", async () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerenter"))
    el.dispatchEvent(new MouseEvent("click", { detail: 1 }))
    el.dispatchEvent(new PointerEvent("pointerleave"))
    answer(true)
    await sleep(0)
    expect(caption.dataset.text).toBe(NOT_NOW)
  })
})
describe("a pick from the corner offer", () => {
  let surface: HTMLElement
  let tile: HTMLElement
  let log: string[] = []
  /** What the frame told the content script over its channel. */
  let said: string[] = []
  let answer: (reply: PickReply | null) => void = () => {}
  const sendPick = () => new Promise<PickReply | null>((r) => (answer = r))
  /** The pill controller itself (menu/pill.ts) and the fold (menu/fold-view.ts), with the menu's part of the pick written down. */
  const host = (): FoldHost => {
    const entries = log
    const note = (what: string) => () => void entries.push(what)
    const setMode = (mode: string) => void entries.push(`mode ${mode}`)
    const pill = createPillController({ surface, setMode, report: note("report"), done: note("done"), relax: note("relax") })
    const port = { postMessage: (m: { type: string }) => void said.push(m.type) } as unknown as MessagePort
    const view = { surface, stage: document.getElementById("stage")!, setMode, report: note("report"), port: () => port }
    const row = surface.querySelector<HTMLElement>(".row")!
    return { ...pill, fold: (t, name) => foldInto(view, row, t, name), idle: note("idle"), relax: note("relax"), announce: (t) => void entries.push(`announce ${t}`), say: (t) => void entries.push(`say ${t}`), done: note("done") }
  }
  const pill = () => document.querySelector<HTMLElement>(".pill")!
  const ring = () => document.querySelector(".ring, .ring-track, .ring-spin, .ring-comet")
  const box = (left: number, top: number, width: number, height: number) => ({ left, top, width, height })
  /** The content script's plan: the offer, its pill in the same corner, and the still box round both. */
  const plan = { menu: box(588, 12, 300, 81), chip: box(818, 12, 70, 26), union: box(564, 0, 336, 117), reduced: false }

  beforeEach(() => {
    document.body.innerHTML = `<div id="stage"><main id="surface" class="surface universal"><header class="band"><span class="site">acme.test</span><button class="signin-dismiss"></button></header><div class="tray"><button class="row"><span class="avatar">A</span><span class="text"><span class="title">Sign in as alex</span></span></button></div></main></div>`
    surface = document.getElementById("surface")!
    tile = surface.querySelector(".avatar")!
    log = []
    said = []
  })

  test("folds into a pill of its tile and its name on one clock, then lights its rim and opens its check with no ring", async () => {
    const picked = foldPick(host(), tile, "Acme", sendPick)
    // Nothing is cut at once: the pill waits, unseen, for the content script to hold still for the fold.
    expect(surface.classList.contains("folded")).toBe(false)
    expect(log).toEqual(["mode pill", "report"])
    expect(said).toEqual(["db:curtain-lift"])
    expect(pill().classList.contains("waiting")).toBe(true)
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    // The plan comes: the tile and the name travel, drawn here, and the frame says it's ready.
    onFoldPlan(plan)
    expect(said).toContain("db:curtain-ready")
    expect(tile.parentElement?.className).toBe("fold-travel")
    expect(document.querySelector(".fold-ground")).not.toBeNull()
    expect(surface.querySelector<HTMLElement>(".title")?.style.visibility).toBe("hidden")
    expect(ring()).toBeNull()
    // A fast answer frees the list right away, but waits for the landing before lighting the rim.
    answer({ ok: true })
    await sleep(20)
    expect(log).toContain("idle")
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(pill().classList.contains("ok")).toBe(false)
    // Landed: the pill is laid out as one, on the folded shell.
    onFoldEnd()
    await picked
    expect(tile.parentElement).toBe(pill())
    expect(tile.style.position).toBe("")
    expect(pill().classList.contains("waiting")).toBe(false)
    expect(surface.classList.contains("folded")).toBe(true)
    expect(document.querySelector(".fold-ground, .fold-travel")).toBeNull()
    // Now the fold has landed: its rim lights and the check comes with the frame's width.
    expect(surface.querySelector(".pill-glow:not(.failed)")).not.toBeNull()
    expect(log).toContain("announce Continuing sign-in")
    await sleep(250)
    expect(pill().classList.contains("ok")).toBe(true)
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    expect(ring()).toBeNull()
    expect(log).not.toContain("done")
  })

  test("a fill that didn't land waits for the fold too, then says so in the pill in red", async () => {
    const picked = foldPick(host(), tile, "Acme", sendPick)
    onFoldPlan(plan)
    answer({ ok: false, message: "The page changed. Nothing was filled." })
    await sleep(20)
    expect(surface.querySelector(".pill-glow")).toBeNull()
    onFoldEnd()
    await picked
    expect(surface.querySelector(".pill-glow.failed")).not.toBeNull()
    expect(log).toContain("say The page changed. Nothing was filled.")
    await sleep(350)
    const label = pill().querySelector<HTMLElement>(".pill-label")!
    expect(label.dataset.text).toBe("Couldn't fill")
    expect(label.title).toBe("The page changed. Nothing was filled.")
    expect(pill().classList.contains("failed")).toBe(true)
    expect(pill().classList.contains("ok")).toBe(false)
    expect(ring()).toBeNull()
  })

  test("an offer that went under the pick leaves at once without waiting out the fold", async () => {
    const started = performance.now()
    const picked = foldPick(host(), tile, "Acme", sendPick)
    answer({ ok: false, message: "" })
    await picked
    expect(performance.now() - started).toBeLessThan(150)
    expect(log.filter((l) => l === "done").length).toBe(1)
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(log.some((l) => l.startsWith("say") || l.startsWith("announce"))).toBe(false)
  })

  test("bails if the pill was removed while waiting out the fold", async () => {
    const picked = foldPick(host(), tile, "Acme", sendPick)
    answer({ ok: true })
    pill().remove()
    await picked
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(log.some((l) => l.startsWith("announce") || l === "done")).toBe(false)
  })

  test("with no plan from the content script it lands by itself, where it rests", async () => {
    const picked = foldPick(host(), tile, "Acme", sendPick)
    answer({ ok: true })
    await picked
    expect(tile.parentElement).toBe(pill())
    expect(surface.classList.contains("folded")).toBe(true)
  })

  test("a row with no tile folds into its name alone: no stand-in tile for a ring to turn round", async () => {
    const picked = foldPick(host(), null, "Acme", sendPick)
    onFoldPlan(plan)
    onFoldEnd()
    expect(pill().querySelector(".avatar")).toBeNull()
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    answer({ ok: true })
    await picked
  })

  /** The fold's own host (menu/fold-view.ts), with what it tells the content script written down. */
  const view = (): FoldViewHost => ({
    surface,
    stage: document.getElementById("stage")!,
    setMode: () => {},
    report: () => {},
    port: () => ({ postMessage: (m: { type: string }) => void said.push(m.type) }) as unknown as MessagePort,
  })
  const row = () => surface.querySelector<HTMLElement>(".row")!

  test("a long title is capped to the corner's width before the fold measures where it rests", () => {
    const { label } = foldInto(view(), row(), tile, "A very long account name that would never fit in the corner's pill")
    const room = Math.min(CORNER_WIDTH, innerWidth) - CHIP.padLeft - CHIP.tile - CHIP.gap - CHIP.padRight - MARK_ROOM
    expect(label.style.maxWidth).toBe(`${Math.max(48, room)}px`)
    expect(Math.max(48, room) + CHIP.padLeft + CHIP.tile + CHIP.gap + CHIP.padRight + MARK_ROOM).toBeLessThanOrEqual(CORNER_WIDTH)
    expect(pill().classList.contains("corner")).toBe(true)
    onFoldEnd()
  })

  test("a second pick while one still folds lands the first, and only the second draws", async () => {
    const first = foldInto(view(), row(), tile, "Acme")
    const firstPill = pill()
    const second = foldInto(view(), row(), null, "Other")
    await first.landed
    expect(firstPill.classList.contains("waiting")).toBe(false)
    onFoldPlan(plan)
    expect(said.filter((m) => m === "db:curtain-ready").length).toBe(1)
    expect(document.querySelectorAll(".fold-travel").length).toBe(1)
    onFoldEnd()
    await second.landed
  })

  test("with reduced motion the picked row fades out whole where it is, while its tile and the pill's name fade in where they rest", () => {
    foldInto(view(), row(), tile, "Acme")
    onFoldPlan({ ...plan, reduced: true })
    const travel = document.querySelector<HTMLElement>(".fold-travel")!
    // The row keeps its title and a copy of its tile: nothing of it is taken away mid-fade.
    expect(row().querySelector<HTMLElement>(".title")?.style.visibility).toBe("")
    expect(row().querySelector(".avatar")?.textContent).toBe("A")
    expect(row().querySelector(".avatar")).not.toBe(tile)
    expect(travel.querySelector(".title")).toBeNull()
    expect(tile.parentElement).toBe(travel)
    onFoldEnd()
    expect(tile.parentElement).toBe(pill())
  })
})
