// The corner sign-in offer's own parts (src/menu/corner.ts): the × in the
// shell's band, and a pick folding into its pill, ringed only while a slow answer waits. And the shell's sizes, which the content script guesses
// (content/inline/dom.ts) before the frame says them.

import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { CORNER_RADIUS as DOM_CORNER_RADIUS, RADIUS, SIGNIN_GUESS } from "../src/content/inline/dom"
import { CORNER_RADIUS, CORNER_ROW, CORNER_WIDTH, cornerWords, dismissButton, LISTED_HEIGHT, ROW_GAP, type DismissHost } from "../src/menu/corner"
import { onCurtain, onCurtainEnd } from "../src/menu/curtain-view"
import { foldInto, type FoldViewHost } from "../src/menu/fold-view"
import { createPillController } from "../src/menu/pill"
import type { PickReply } from "../src/messages"
import { CHIP } from "../src/ui/curtain"
import { ring as mountRing } from "../src/ui/ring"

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
  const px = (text: string, prop: string) => Number(text.match(new RegExp(`(?:^|\\s)${prop}: (-?\\d+)(?:px)?(?=;|\\s|$)`))?.[1])

  test("the content script guesses the offer at rest: the card round one row, as wide and as round as the frame asks for", () => {
    const card = rule(".surface.universal:not(.folded)")
    expect(SIGNIN_GUESS).toEqual({ width: CORNER_WIDTH, height: 2 * px(card, "padding") + px(rule(".universal .band"), "height") + CORNER_ROW })
    expect(SIGNIN_GUESS).toEqual({ width: 300, height: 84 })
    expect(px(card, "border-radius")).toBe(CORNER_RADIUS)
    expect(DOM_CORNER_RADIUS).toBe(CORNER_RADIUS)
    // The account list under a field keeps its own shell.
    expect(px(rule(".surface"), "border-radius")).toBe(RADIUS)
  })

  test("its corners are concentric: the card's 14px is its rows' 8px plus its 6px inset, and the highlight is the rows' shape", () => {
    expect(px(rule(".universal .row"), "border-radius") + px(rule(".surface.universal:not(.folded)"), "padding")).toBe(CORNER_RADIUS)
    expect(px(rule(".universal .highlight"), "border-radius")).toBe(px(rule(".universal .row"), "border-radius"))
    expect(px(rule(".universal .row"), "height")).toBe(CORNER_ROW)
    expect(px(rule(".universal .rows"), "gap")).toBe(ROW_GAP)
  })

  test("two logins or more take two rows' room whatever their count: the frame tells the page only one from more", () => {
    expect(LISTED_HEIGHT).toBe(2 * CORNER_ROW + ROW_GAP)
    expect(rule(".surface.universal .list")).toContain("padding: 0;")
    // Nothing in the stylesheet sizes the list by its rows: the frame does, from LISTED_HEIGHT (menu.ts cornerHeight).
    expect(css).not.toMatch(/\.universal[^{]*\.list[^{]*\{[^}]*(?:^|\s)height:/m)
  })

  test("a login's row leads with who it signs in as, over the login's own name; the vault and a fill-only row say so", () => {
    const login = { ref: "r", vault: "Personal", title: "Acme", username: "alex@acme.test", hasPassword: true, hasTotp: false, urls: ["https://acme.test"] }
    expect(cornerWords(login)).toEqual(["alex@acme.test", "Acme"])
    expect(cornerWords(login, { vault: true })).toEqual(["alex@acme.test", "Personal · Acme"])
    expect(cornerWords(login, { fillsOnly: true })).toEqual(["alex@acme.test", "Fill only · Acme"])
    expect(cornerWords({ ...login, username: " " })).toEqual(["Acme", "No username"])
    expect(cornerWords({ ...login, title: " " }, { fillsOnly: true })).toEqual(["alex@acme.test", "Fill only"])
    expect(cornerWords(login).join(" ")).not.toMatch(/Fills and submits|Sign in as/)
  })

  test("it fills its frame as it springs, a band over its rows; locked, one row with the × beside it", () => {
    expect(rule(".surface.universal")).toContain("height: 100%")
    for (const selector of [".surface.universal .tray", ".surface.universal .list"]) expect(rule(selector)).toContain("min-height: 0")
    expect(rule(".universal .band")).not.toContain("display: none")
    expect(rule(".universal.locked .band")).toContain("display: none")
    expect(rule(".universal.locked .signin-dismiss")).toContain("position: absolute")
    // The locked row stops short of the ×'s target, out to its hit area (both measured from the card's edge): a click on one never lands on the other.
    const pad = px(rule(".surface.universal:not(.folded)"), "padding")
    const rowEnds = pad + px(rule(".universal.locked .list"), "margin-right")
    const x = rule(".universal.locked .signin-dismiss")
    const [, , , , reach] = rule(".universal.locked .signin-dismiss::before").match(/inset: (-?\d+)px (-?\d+)px (-?\d+)px (-?\d+)px/)!.map(Number)
    expect(rowEnds).toBeGreaterThanOrEqual(px(x, "right") + px(rule(".signin-dismiss"), "width") - reach)
    // Centred on the row, not on the card, which a foot under the row makes taller.
    expect(px(x, "top")).toBe(pad + (px(rule(".universal.locked .row"), "height") - px(rule(".signin-dismiss"), "height")) / 2)
    expect(x).not.toContain("50%")
  })

  test("its one edge is the frame's hairline: no shell rim inside it to draw a second ring", () => {
    expect(rule(".surface.universal:not(.folded)")).toContain("box-shadow: none")
  })

  test("folded into its pill, it keeps the pill's corners and ground: the card's own apply only unfolded", () => {
    for (const prop of ["padding", "border-radius", "background", "box-shadow"]) expect(rule(".surface.universal")).not.toContain(`${prop}:`)
  })

  test("a list that scrolls rests on whole rows, and fades only the last few pixels of an edge it cuts in passing", () => {
    expect(rule(".universal .list")).toContain("scroll-snap-type: y mandatory")
    expect(rule(".universal .row")).toContain("scroll-snap-align: start")
    expect(px(rule(".universal .list"), "--fade")).toBeLessThanOrEqual(8)
    expect(rule(".universal .list.more-below")).toContain("var(--fade)")
  })

  test("on the lit row the tile rises off the highlight, and the arrow leans only with motion allowed", () => {
    expect(rule(".universal .list:has(.highlight:not([hidden])) .row.active .avatar")).toContain("box-shadow: var(--elevation-button)")
    expect(css).toMatch(/@media \(prefers-reduced-motion: no-preference\) \{\s*\.universal \.list:has\(\.highlight:not\(\[hidden\]\)\) \.row\.active \.go \{\s*transform: translateX\(1\.5px\);/)
  })

  test("the × centres on the rows' trailing arrows, 21px in from the card's edge, and the keyhole's ink sits on the tiles' left edge", () => {
    const pad = px(rule(".surface.universal:not(.folded)"), "padding")
    const [, bandRight, bandLeft] = rule(".universal .band").match(/padding: 0 (\d+)px \d+px (\d+)px/) ?? []
    const [, rowSide] = rule(".universal .row").match(/padding: 0 (\d+)px/) ?? []
    const x = rule(".signin-dismiss")
    const cross = pad + Number(bandRight) + px(x, "width") / 2
    const arrow = pad + Number(rowSide) + px(rule(".universal .row .go"), "width") / 2
    expect(cross).toBe(21)
    expect(arrow).toBe(cross)
    // The keyhole's circle starts 7.9 units into its 24-unit box, drawn 12px wide.
    expect(Math.abs(pad + Number(bandLeft) + (7.9 * 12) / 24 - (pad + Number(rowSide)))).toBeLessThan(0.1)
    expect([px(x, "width"), px(x, "height"), px(x, "border-radius")]).toEqual([20, 20, 6])
  })

  test("the lit row's arrow steps up in neutral ink without laggy transitions, keyed to the highlight showing, not to :hover", () => {
    expect(css).toContain(".universal .list:has(.highlight:not([hidden])) .row.active .go")
    expect(rule(".universal .list:has(.highlight:not([hidden])) .row.active .go")).toContain("var(--icon)")
    expect(rule(".universal .list:has(.highlight:not([hidden])) .row.active .go")).not.toContain("var(--text-success)")
    expect(rule(".universal .row .go")).not.toContain("transition:")
    expect(rule(".universal .row .avatar")).not.toContain("transition:")
    expect(css).not.toContain(".row:hover")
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

describe("the × in the band", () => {
  let caption: HTMLElement
  let busy = false
  /** Whether the pointer events to come are the person's own movement (menu.ts moving). */
  let real = true
  let pressed: HTMLElement[] = []
  let dismissals: MouseEvent[] = []
  let answer: (gone: boolean) => void = () => {}
  const host = (): DismissHost => ({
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
  /** The band's caption says the site's name and nothing else, whatever the × is doing. */
  const calm = () => {
    expect(caption.textContent).toBe("acme.test")
    expect(caption.children.length).toBe(0)
  }

  beforeEach(() => {
    document.body.innerHTML = `<header class="band"><span class="brand">Deadbolt</span><span id="site" class="site">acme.test</span></header>`
    caption = document.getElementById("site")!
    busy = false
    real = true
    pressed = []
    dismissals = []
  })

  test("is a drawn ×, out of the Tab order, named Dismiss for a screen reader", () => {
    const { el } = mount()
    expect(el.className).toBe("signin-dismiss")
    expect(el.textContent).toBe("")
    expect(el.getAttribute("tabindex")).toBe("-1")
    expect(el.querySelector("svg path")?.getAttribute("d")).toBe("M4.5 4.5l7 7M11.5 4.5l-7 7")
    expect(el.getAttribute("aria-label")).toBe("Dismiss")
    expect(el.parentElement?.className).toBe("band")
  })

  test("it lights while the pointer is on it, and the band's caption stays the site's name", () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerenter"))
    expect(el.classList.contains("over")).toBe(true)
    calm()
    el.dispatchEvent(new PointerEvent("pointerleave"))
    expect(el.classList.contains("over")).toBe(false)
    calm()
  })

  test("the pointer leaving the frame for the page, which the frame never hears of, is the content script's to say", () => {
    const dismiss = mount()
    dismiss.el.dispatchEvent(new PointerEvent("pointermove"))
    expect(dismiss.el.classList.contains("over")).toBe(true)
    dismiss.away()
    expect(dismiss.el.classList.contains("over")).toBe(false)
    // Said again while the pointer stays in the page: nothing more to do.
    dismiss.away()
    expect(dismiss.el.classList.contains("over")).toBe(false)
    calm()
  })

  test("a pointer the browser replays where it last was, or one resting where the offer came in, lights nothing", () => {
    const { el } = mount()
    real = false
    el.dispatchEvent(new PointerEvent("pointerenter"))
    el.dispatchEvent(new PointerEvent("pointermove"))
    expect(el.classList.contains("over")).toBe(false)
    // Its first real movement there does.
    real = true
    el.dispatchEvent(new PointerEvent("pointermove"))
    expect(el.classList.contains("over")).toBe(true)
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

  test("a click is the host's to check, and a second click while it's checked asks nothing more", async () => {
    const { el } = mount()
    el.dispatchEvent(new PointerEvent("pointerenter"))
    const click = new MouseEvent("click", { detail: 1 })
    el.dispatchEvent(click)
    el.dispatchEvent(new MouseEvent("click", { detail: 1 }))
    expect(dismissals).toEqual([click])
    // Refused: free again, and the next click is checked too.
    answer(false)
    await sleep(0)
    el.dispatchEvent(new MouseEvent("click", { detail: 1 }))
    expect(dismissals.length).toBe(2)
    answer(true)
    await sleep(0)
    calm()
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
  /** The pill controller (menu/pill.ts) and the fold (menu/fold-view.ts), with the menu's part of the pick written down. */
  const pickCorner = (t: HTMLElement | null, name: string, send = sendPick) => {
    const entries = log
    const note = (what: string) => () => void entries.push(what)
    const setMode = (mode: string) => void entries.push(`mode ${mode}`)
    const controller = createPillController({
      surface,
      setMode,
      report: note("report"),
      done: note("done"),
      relax: note("relax"),
      idle: note("idle"),
      announce: (msg) => void entries.push(`announce ${msg}`),
      say: (msg) => void entries.push(`say ${msg}`),
    })
    const port = { postMessage: (m: { type: string }) => void said.push(m.type) } as unknown as MessagePort
    const view = { surface, stage: document.getElementById("stage")!, setMode, report: note("report"), port: () => port }
    const row = surface.querySelector<HTMLElement>(".row")!
    return controller.settlePick(foldInto(view, row, t, name), send, { corner: true })
  }
  const pill = () => document.querySelector<HTMLElement>(".pill")!
  const ring = () => document.querySelector(".ring, .ring-track, .ring-comet")
  const box = (left: number, top: number, width: number, height: number) => ({ left, top, width, height })
  /** The content script's plan: the offer, its pill in the same corner, and the still box round both. */
  const plan = { menu: box(588, 12, 300, 81), chip: box(818, 12, 70, 26), union: box(564, 0, 336, 117), reduced: false }

  beforeEach(() => {
    document.body.innerHTML = `<div id="stage"><main id="surface" class="surface universal"><header class="band"><span class="site">acme.test</span><button class="signin-dismiss"></button></header><div class="tray"><button class="row"><span class="avatar">A</span><span class="text"><span class="title">Sign in as alex</span></span></button></div></main></div>`
    surface = document.getElementById("surface")!
    tile = surface.querySelector(".avatar")!
    Object.defineProperties(tile, { offsetWidth: { configurable: true, value: 18 }, offsetHeight: { configurable: true, value: 18 } })
    log = []
    said = []
  })

  test("folds into a pill of its tile and its name on one clock, then lights its rim and pops a check onto its tile with no ring", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    // Nothing is cut at once: the pill waits, unseen, for the content script to hold still for the fold.
    expect(surface.classList.contains("folded")).toBe(false)
    expect(log).toEqual(["mode pill", "report"])
    expect(said).toEqual(["db:curtain-lift"])
    expect(pill().classList.contains("waiting")).toBe(true)
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    // The plan comes: the tile and the name travel, drawn here, and the frame says it's ready.
    onCurtain(plan)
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
    onCurtainEnd()
    await picked
    expect(tile.parentElement).toBe(pill())
    expect(tile.style.position).toBe("")
    expect(pill().classList.contains("waiting")).toBe(false)
    expect(surface.classList.contains("folded")).toBe(true)
    expect(document.querySelector(".fold-ground, .fold-travel")).toBeNull()
    // Now the fold has landed: unified success pops a check onto the tile's corner with no green outer rim flash.
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(pill().classList.contains("ok")).toBe(true)
    expect(tile.querySelector(".pill-badge svg")).not.toBeNull()
    expect(log).toContain("announce Continuing sign-in")
    // The pill keeps its size: no check of its own to open, and nothing more said of its width.
    const reports = log.filter((l) => l === "report").length
    await sleep(250)
    expect(pill().querySelector(".pill-mark")).toBeNull()
    expect(log.filter((l) => l === "report").length).toBe(reports)
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    expect(ring()).toBeNull()
    expect(log).not.toContain("done")
  })

  test("a slow answer rings the landed tile as a field's chip does; it closes green, then the check comes, with no rim of the pill's own", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    onCurtain(plan)
    onCurtainEnd()
    // Landed, and no answer past WAITS_MS (220ms): the tile is ringed, a rounded rect round it.
    await sleep(270)
    expect(tile.querySelector(".ring:not(.ok) rect.ring-track")).not.toBeNull()
    answer({ ok: true })
    await picked
    // Closes immediately from its current arc length (180–420ms): green frame first, then check badge.
    expect(tile.querySelector(".ring.ok")).not.toBeNull()
    expect(tile.querySelector(".pill-badge")).toBeNull()
    await sleep(460)
    expect(tile.querySelector(".pill-badge svg")).not.toBeNull()
    expect(pill().classList.contains("ok")).toBe(true)
    expect(surface.querySelector(".pill-glow")).toBeNull()
  })

  test("a pick its page no longer wants stops its ring as the pill goes", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    onCurtain(plan)
    onCurtainEnd()
    await sleep(270)
    expect(tile.querySelector(".ring")).not.toBeNull()
    answer(null)
    await picked
    expect(log).toContain("done")
    // Once it has come in whole, it draws back and fades: nothing left drawing after the pill.
    await sleep(900)
    expect(tile.querySelector(".ring")).toBeNull()
  })

  test("a fill that didn't land waits for the fold too, then says so in the pill in red", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    onCurtain(plan)
    answer({ ok: false, message: "The page changed. Nothing was filled." })
    await sleep(20)
    expect(surface.querySelector(".pill-glow")).toBeNull()
    onCurtainEnd()
    await picked
    expect(surface.querySelector(".pill-glow.failed")).not.toBeNull()
    expect(log).toContain("say The page changed. Nothing was filled.")
    await sleep(350)
    const label = pill().querySelector<HTMLElement>(".pill-label")!
    expect(label.dataset.text).toBe("Couldn't fill")
    expect(label.title).toBe("The page changed. Nothing was filled.")
    expect(pill().classList.contains("failed")).toBe(true)
    expect(pill().classList.contains("ok")).toBe(false)
    expect(document.querySelector(".pill-badge")).toBeNull()
    expect(ring()).toBeNull()
  })

  test("an offer that went under the pick leaves at once without waiting out the fold", async () => {
    const started = performance.now()
    const picked = pickCorner(tile, "Acme", sendPick)
    answer({ ok: false, message: "" })
    await picked
    expect(performance.now() - started).toBeLessThan(150)
    expect(log.filter((l) => l === "done").length).toBe(1)
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(log.some((l) => l.startsWith("say") || l.startsWith("announce"))).toBe(false)
  })

  test("bails if the pill was removed while waiting out the fold", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    answer({ ok: true })
    pill().remove()
    await picked
    expect(surface.querySelector(".pill-glow")).toBeNull()
    expect(log.some((l) => l.startsWith("announce") || l === "done")).toBe(false)
  })

  test("with no plan from the content script it lands by itself, where it rests", async () => {
    const picked = pickCorner(tile, "Acme", sendPick)
    answer({ ok: true })
    await picked
    expect(tile.parentElement).toBe(pill())
    expect(surface.classList.contains("folded")).toBe(true)
  })

  test("a row with no tile gets the login's letter on its pill, for the check to sit on", async () => {
    const picked = pickCorner(null, "Acme", sendPick)
    onCurtain(plan)
    onCurtainEnd()
    const letter = pill().querySelector<HTMLElement>(".avatar")
    expect(letter?.textContent).toBe("A")
    expect(letter).not.toBe(tile)
    expect(pill().querySelector(".pill-label")?.textContent).toBe("Acme")
    answer({ ok: true })
    await picked
    expect(letter?.querySelector(".pill-badge")).not.toBeNull()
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
    // No room kept for a check at its end: the check sits on the tile.
    const room = Math.min(CORNER_WIDTH, innerWidth) - CHIP.padLeft - CHIP.tile - CHIP.gap - CHIP.padRight
    expect(label.style.maxWidth).toBe(`${Math.max(48, room)}px`)
    expect(Math.max(48, room) + CHIP.padLeft + CHIP.tile + CHIP.gap + CHIP.padRight).toBe(CORNER_WIDTH)
    expect(pill().classList.contains("corner")).toBe(true)
    expect(pill().querySelector(".pill-mark")).toBeNull()
    onCurtainEnd()
  })

  test("a second pick while one still folds lands the first, and only the second draws", async () => {
    const first = foldInto(view(), row(), tile, "Acme")
    const firstPill = pill()
    const second = foldInto(view(), row(), null, "Other")
    await first.landed
    expect(firstPill.classList.contains("waiting")).toBe(false)
    onCurtain(plan)
    expect(said.filter((m) => m === "db:curtain-ready").length).toBe(1)
    expect(document.querySelectorAll(".fold-travel").length).toBe(1)
    onCurtainEnd()
    await second.landed
  })

  test("with reduced motion the picked row fades out whole where it is, while its tile and the pill's name fade in where they rest", () => {
    foldInto(view(), row(), tile, "Acme")
    onCurtain({ ...plan, reduced: true })
    const travel = document.querySelector<HTMLElement>(".fold-travel")!
    // The row keeps its title and a copy of its tile: nothing of it is taken away mid-fade.
    expect(row().querySelector<HTMLElement>(".title")?.style.visibility).toBe("")
    expect(row().querySelector(".avatar")?.textContent).toBe("A")
    expect(row().querySelector(".avatar")).not.toBe(tile)
    expect(travel.querySelector(".title")).toBeNull()
    expect(tile.parentElement).toBe(travel)
    onCurtainEnd()
    expect(tile.parentElement).toBe(pill())
  })

  test("ring.close skips callbacks when detached and removes via fallback timer when animations stall", async () => {
    const detached = document.createElement("span")
    Object.defineProperties(detached, { offsetWidth: { configurable: true, value: 18 }, offsetHeight: { configurable: true, value: 18 } })
    document.body.append(detached)
    const r1 = mountRing(detached)
    detached.remove()
    let called = false
    r1.close(() => { called = true })
    await sleep(600)
    expect(called).toBe(false)
    expect(detached.querySelector(".ring")).toBeNull()

    const r2 = mountRing(tile)
    let closed = false
    r2.close(() => { closed = true })
    await sleep(1650)
    expect(closed).toBe(true)
    expect(tile.querySelector(".ring")).toBeNull()
  })

  test("partial fill with a maxlength warning settles as .pill.ok while morphing the label and title to the warning", async () => {
    const warning = "Password is longer than this site's 6-character limit."
    const picked = pickCorner(tile, "Acme", sendPick)
    onCurtain(plan)
    answer({ ok: true, submitted: false, warning })
    onCurtainEnd()
    await picked
    expect(pill().classList.contains("ok")).toBe(true)
    expect(pill().classList.contains("failed")).toBe(false)
    expect(document.querySelector(".pill-badge")).not.toBeNull()
    expect(log).toContain(`say ${warning}`)
    await sleep(350)
    const label = pill().querySelector<HTMLElement>(".pill-label")!
    expect(label.dataset.text).toBe(warning)
    expect(label.title).toBe(warning)
  })
})
