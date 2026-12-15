import { afterEach, describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { CornerPills } from "../src/bg/corner-pill"
import { isOwnHost } from "../src/content/shadow"
import { boxed, clearSweeps, ECHO_MS, holdSweeps, shellOf, SWEEP_MS, sweep, sweepStagger, tapEcho, TINT_MS } from "../src/content/sweep"
import { lift, onCurtain, onCurtainEnd } from "../src/menu/curtain-view"
import { foldInto } from "../src/menu/fold-view"
import { geometry } from "../src/ui/geometry.generated"
import { inFrame } from "../src/ui/motion"
import { setPillGeometry } from "../src/ui/pill-frame"
import { timedMark } from "../src/menu/offer"
import { completePill, createFlowChannel, createPillController } from "../src/menu/pill"
import type { PickReply } from "../src/messages"
import { ring, ringCloseMs, ringIfSlow, WAITS_MS } from "../src/ui/ring"

const setLayout = (el: HTMLElement, width: number, height: number, rect?: Partial<DOMRect>) => {
  Object.defineProperties(el, {
    offsetWidth: { configurable: true, get: () => width },
    offsetHeight: { configurable: true, get: () => height },
  })
  const left = rect?.left ?? 0
  const top = rect?.top ?? 0
  el.getBoundingClientRect = () =>
    ({ x: left, y: top, left, top, width, height, right: left + width, bottom: top + height, toJSON() {} }) as DOMRect
}

/** Check that the straight edges of a clockwise ring never turn back around its corners. */
function assertNonInvertedRoundedRect(d: string) {
  const rect = /^M([\d.-]+) ([\d.-]+)H([\d.-]+)A([\d.-]+) ([\d.-]+) 0 0 1 ([\d.-]+) ([\d.-]+)V([\d.-]+)A[\d.-]+ [\d.-]+ 0 0 1 ([\d.-]+) ([\d.-]+)H([\d.-]+)A[\d.-]+ [\d.-]+ 0 0 1 ([\d.-]+) ([\d.-]+)V([\d.-]+)/.exec(d)
  expect(rect).not.toBeNull()
  const [, , y0, topEnd, rx, , x1, rightStart, rightEnd, botStart, , botEnd, x0, leftStart, leftEnd] = rect!.map(Number)
  expect(rx).toBeGreaterThanOrEqual(0)
  expect(topEnd).toBeGreaterThanOrEqual(botEnd - 1e-6)
  expect(rightEnd).toBeGreaterThanOrEqual(rightStart - 1e-6)
  expect(botStart).toBeGreaterThanOrEqual(botEnd - 1e-6)
  expect(leftStart).toBeGreaterThanOrEqual(leftEnd - 1e-6)
  expect(x1 - x0).toBeGreaterThanOrEqual(2 * rx - 1e-6)
  expect(rightEnd + rx - y0).toBeGreaterThan(0)
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const waitFor = async (pred: () => boolean, timeoutMs = 1500) => {
  const end = Date.now() + timeoutMs
  while (!pred() && Date.now() < end) await sleep(5)
}

const origResizeObserver = globalThis.ResizeObserver
const origMatchMedia = globalThis.matchMedia

function mockReducedMotion(reduced: boolean) {
  globalThis.matchMedia = ((q: string) =>
    ({
      matches: q.includes("prefers-reduced-motion") ? reduced : false,
      media: q,
      addEventListener() {},
      removeEventListener() {},
    }) as unknown as MediaQueryList) as typeof matchMedia
}

afterEach(() => {
  clearSweeps()
  globalThis.ResizeObserver = origResizeObserver
  globalThis.matchMedia = origMatchMedia
  document.body.innerHTML = ""
  for (const el of Array.from(document.documentElement.children)) {
    if (el !== document.head && el !== document.body) el.remove()
  }
})

describe("motion lint: ring geometry, deferral, and close velocity", () => {
  test("ring() on a 0x0 hidden tile mounts no SVG and skips close callbacks once detached", () => {
    const tile = document.createElement("span")
    setLayout(tile, 0, 0)
    document.body.append(tile)
    const r = ring(tile)
    expect(tile.querySelector(".ring")).toBeNull()
    let fired = false
    r.close(() => { fired = true })
    expect(fired).toBe(true)

    const gone = document.createElement("span")
    setLayout(gone, 0, 0)
    document.body.append(gone)
    const rGone = ring(gone)
    gone.remove()
    let firedGone = false
    rGone.close(() => { firedGone = true })
    expect(firedGone).toBe(false)
  })

  test("ring() clamps huge borderRadius so the perimeter never has inverted arcs", () => {
    const tile = document.createElement("span")
    tile.style.borderRadius = "999px"
    setLayout(tile, 18, 18)
    document.body.append(tile)
    const r = ring(tile)
    const svg = tile.querySelector<SVGSVGElement>(".ring svg")!
    expect(svg).not.toBeNull()
    expect(svg.getAttribute("viewBox")).toBe("0 0 22 22")
    const track = tile.querySelector("rect.ring-track")!
    const w = Number(track.getAttribute("width"))
    const h = Number(track.getAttribute("height"))
    const rx = Number(track.getAttribute("rx"))
    expect(rx).toBeLessThanOrEqual(Math.min(w, h) / 2)
    const path = tile.querySelector(".ring-comet path")!
    assertNonInvertedRoundedRect(path.getAttribute("d")!)
    r.stop()
  })

  test("ringCloseMs() bounds every comet age: 180ms when young, 240–420ms otherwise, monotonic entry velocity", () => {
    const TAIL = 0.42
    const GROW_MS = 450
    const SPEED = 1 / 800
    const easeOut = (u: number) => 1 - (1 - u) ** 3
    for (const age of [0, 50, 130, 300, 450, 1000]) {
      const len = TAIL * easeOut(Math.min(1, age / GROW_MS))
      const ms = ringCloseMs(len, false)
      if (len < 0.12) {
        expect(ms).toBe(180)
      } else {
        expect(ms).toBeGreaterThanOrEqual(240)
        expect(ms).toBeLessThanOrEqual(420)
        const gap = 1 - len
        const k = (SPEED * ms) / gap
        // Monotonic cubic Hermite requires k <= 3; initial slope dh/dt equals SPEED exactly.
        expect(k).toBeLessThanOrEqual(3)
        const eps = 1e-4
        const glide = (u: number) => (u ** 3 - 2 * u ** 2 + u) * k + (3 * u ** 2 - 2 * u ** 3)
        const v0 = (gap * glide(eps)) / (eps * ms)
        expect(Math.abs(v0 - SPEED) / SPEED).toBeLessThanOrEqual(0.05)
      }
    }
    expect(WAITS_MS).toBe(220)
  })

  test("ringIfSlow() does not mount before WAITS_MS and defers while 0x0 until ResizeObserver reports layout", async () => {
    const holder: { cb?: () => void } = {}
    let disconnected = false
    globalThis.ResizeObserver = class {
      constructor(fn: ResizeObserverCallback) {
        holder.cb = () => fn([], this as unknown as ResizeObserver)
      }
      observe() {}
      unobserve() {}
      disconnect() { disconnected = true }
    } as unknown as typeof ResizeObserver

    let size = 0
    const tile = document.createElement("span")
    Object.defineProperties(tile, {
      offsetWidth: { configurable: true, get: () => size },
      offsetHeight: { configurable: true, get: () => size },
    })
    tile.style.borderRadius = "5px"
    document.body.append(tile)

    const done = ringIfSlow(tile, Promise.resolve())
    await sleep(60)
    expect(holder.cb).toBeUndefined()
    expect(tile.querySelector(".ring")).toBeNull()

    await waitFor(() => !!holder.cb)
    expect(tile.querySelector(".ring")).toBeNull()
    expect(holder.cb).toBeDefined()

    size = 18
    holder.cb?.()
    const svg = tile.querySelector<SVGSVGElement>(".ring svg")
    expect(svg).not.toBeNull()
    expect(svg!.getAttribute("viewBox")).toBe("0 0 22 22")
    expect(disconnected).toBe(true)
    done()?.stop()
  })

  test("ringIfSlow() answered while still 0x0 disconnects ResizeObserver and never mounts", async () => {
    const holder: { cb?: () => void } = {}
    let disconnected = false
    globalThis.ResizeObserver = class {
      constructor(fn: ResizeObserverCallback) {
        holder.cb = () => fn([], this as unknown as ResizeObserver)
      }
      observe() {}
      unobserve() {}
      disconnect() { disconnected = true }
    } as unknown as typeof ResizeObserver

    const tile = document.createElement("span")
    setLayout(tile, 0, 0)
    document.body.append(tile)

    const done = ringIfSlow(tile, Promise.resolve())
    await waitFor(() => !!holder.cb)
    expect(done()).toBeNull()
    expect(disconnected).toBe(true)
    setLayout(tile, 18, 18)
    holder.cb?.()
    expect(tile.querySelector(".ring")).toBeNull()
  })
})

describe("motion lint: wrapper shell heuristic (shellOf)", () => {
  const bareInput = (w = 240, h = 36, left = 20, top = 20, extra = "") => {
    const el = document.createElement("input")
    el.type = "text"
    el.style.cssText = `border: 0; background-color: transparent; ${extra}`
    setLayout(el, w, h, { left, top })
    return el
  }

  test("finds a tight styled shell around a bare input (with optional eye toggle <= 44px)", () => {
    const shell = document.createElement("div")
    shell.style.cssText = "border: 1px solid rgb(180, 180, 180); border-radius: 10px"
    setLayout(shell, 300, 44, { left: 10, top: 16 })
    const label = document.createElement("span")
    label.textContent = "Password"
    const inp = bareInput(220, 36, 20, 20)
    const eye = document.createElement("button")
    setLayout(eye, 32, 32, { left: 268, top: 22 })
    shell.append(label, inp, eye)
    document.body.append(shell)
    expect(boxed(inp)).toBe(false)
    expect(shellOf(inp)).toBe(shell)
  })

  test("finds a Material-style absolutely positioned sibling fieldset outline", () => {
    const wrap = document.createElement("div")
    wrap.style.cssText = "border: 0; background-color: transparent; position: relative"
    setLayout(wrap, 280, 48, { left: 10, top: 14 })
    const inp = bareInput(240, 36, 20, 20)
    const outline = document.createElement("fieldset")
    outline.style.cssText = "position: absolute; border: 1px solid rgb(150, 150, 150); border-radius: 6px"
    setLayout(outline, 280, 48, { left: 10, top: 14 })
    wrap.append(inp, outline)
    document.body.append(wrap)
    expect(shellOf(inp)).toBe(outline)
  })

  test("rejects underline inputs, multi-input cards, forms, wide Sign In buttons, tall wrappers, and verbose cards", () => {
    // 1. Underline input
    const uWrap = document.createElement("div")
    uWrap.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(uWrap, 280, 44, { left: 10, top: 16 })
    const uInp = bareInput(240, 36, 20, 20, "border-bottom: 1px solid rgb(0, 0, 0)")
    uWrap.append(uInp)
    document.body.append(uWrap)
    expect(shellOf(uInp)).toBeNull()

    // 2. Multi-input card
    const card = document.createElement("div")
    card.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(card, 300, 48, { left: 10, top: 14 })
    const a = bareInput(110, 36, 20, 20)
    const b = bareInput(110, 36, 150, 20)
    card.append(a, b)
    document.body.append(card)
    expect(shellOf(a)).toBeNull()

    // 3. Whole <form>
    const form = document.createElement("form")
    form.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(form, 300, 48, { left: 10, top: 14 })
    const fInp = bareInput(240, 36, 20, 20)
    form.append(fInp)
    document.body.append(form)
    expect(shellOf(fInp)).toBeNull()

    // 4. Shell with a wide 120px Sign In button
    const btnShell = document.createElement("div")
    btnShell.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(btnShell, 380, 44, { left: 10, top: 16 })
    const bInp = bareInput(220, 36, 20, 20)
    const submit = document.createElement("button")
    submit.textContent = "Sign in"
    setLayout(submit, 120, 36, { left: 250, top: 20 })
    btnShell.append(bInp, submit)
    document.body.append(btnShell)
    expect(shellOf(bInp)).toBeNull()

    // 5. Tall wrapper (> 72px)
    const tall = document.createElement("div")
    tall.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(tall, 300, 96, { left: 10, top: 0 })
    const tInp = bareInput(240, 36, 20, 20)
    tall.append(tInp)
    document.body.append(tall)
    expect(shellOf(tInp)).toBeNull()

    // 6. Verbose text (> 40 chars)
    const verbose = document.createElement("div")
    verbose.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(verbose, 300, 48, { left: 10, top: 14 })
    const help = document.createElement("span")
    help.textContent = "Enter the primary corporate email address tied to your account"
    const vInp = bareInput(240, 36, 20, 20)
    verbose.append(help, vInp)
    document.body.append(verbose)
    expect(shellOf(vInp)).toBeNull()
  })
})

describe("motion lint: field sweep, submit tapEcho, and clearSweeps", () => {
  test("sweepStagger matches i * min(90, round(240 / (n - 1)))", () => {
    expect(sweepStagger(0, 1)).toBe(0)
    expect([0, 1].map((i) => sweepStagger(i, 2))).toEqual([0, 90])
    expect([0, 1, 2, 3, 4, 5].map((i) => sweepStagger(i, 6))).toEqual([0, 48, 96, 144, 192, 240])
  })

  test("sweep mounts closed-shadow own host without mutating the field and clears completely on completion or clearSweeps", () => {
    mockReducedMotion(false)
    let fakeNow = 500
    const origNow = performance.now.bind(performance)
    const origRaf = globalThis.requestAnimationFrame
    const origAttach = Element.prototype.attachShadow
    const roots: { host: Element; mode: string; root: ShadowRoot }[] = []
    const rafs: FrameRequestCallback[] = []
    performance.now = () => fakeNow
    globalThis.requestAnimationFrame = ((fn: FrameRequestCallback) => {
      rafs.push(fn)
      return rafs.length
    }) as typeof requestAnimationFrame
    Element.prototype.attachShadow = function (init: ShadowRootInit) {
      const r = origAttach.call(this, init)
      roots.push({ host: this, mode: init.mode, root: r })
      return r
    }

    try {
      const inp = document.createElement("input")
      inp.style.cssText = "border: 1px solid rgb(180, 180, 180); background-color: rgb(255, 255, 255); border-radius: 8px"
      setLayout(inp, 280, 40, { left: 40, top: 80 })
      document.body.append(inp)
      const beforeStyle = inp.getAttribute("style")

      sweep([inp])
      expect(roots.length).toBe(1)
      const { host, mode, root } = roots[0]
      expect(mode).toBe("closed")
      expect(isOwnHost(host)).toBe(true)
      expect((host as HTMLElement).style.getPropertyValue("pointer-events")).toBe("none")
      expect((host as HTMLElement).style.getPropertyPriority("pointer-events")).toBe("important")
      expect(inp.getAttribute("style")).toBe(beforeStyle)

      // Mid-sweep: tint <= 0.045 on light ground, pixel-width linear gradient moving.
      const tint = root.children[0] as HTMLElement
      const line = root.children[1] as HTMLElement
      fakeNow = 500 + 200
      rafs.shift()?.(fakeNow)
      expect(Number(tint.style.opacity)).toBeGreaterThan(0)
      expect(Number(tint.style.opacity)).toBeLessThanOrEqual(0.0451)
      expect(line.style.background).toContain("px")

      // Past SWEEP_MS (640), hairline fades to 0 while tint finishes cooling until TINT_MS (760).
      fakeNow = 500 + SWEEP_MS + 20
      rafs.shift()?.(fakeNow)
      expect(line.style.opacity).toBe("0")
      expect(host.isConnected).toBe(true)

      fakeNow = 500 + TINT_MS + 1
      rafs.shift()?.(fakeNow)
      expect(host.isConnected).toBe(false)

      // clearSweeps() removes live overlays immediately before visibility checks.
      sweep([inp])
      expect(roots[1].host.isConnected).toBe(true)
      clearSweeps()
      expect(roots[1].host.isConnected).toBe(false)
    } finally {
      performance.now = origNow
      globalThis.requestAnimationFrame = origRaf
      Element.prototype.attachShadow = origAttach
    }
  })

  test("the sweep follows each field corner and insets the tint without rounding seams", () => {
    mockReducedMotion(false)
    const attach = Element.prototype.attachShadow
    let root!: ShadowRoot
    Element.prototype.attachShadow = function (init) {
      return (root = attach.call(this, init))
    }
    const corners = ({ style }: HTMLElement) => [
      style.borderTopLeftRadius, style.borderTopRightRadius, style.borderBottomRightRadius, style.borderBottomLeftRadius,
    ].map(parseFloat)
    try {
      for (const [css, width, expected] of [
        ["9999px", 240, [24, 24, 24, 24]],
        ["50%", 240, [24, 24, 24, 24]],
        ["25%", 240, [12, 12, 12, 12]],
        ["9999px", 36, [18, 18, 18, 18]],
        ["12px 12px 0 0", 240, [12, 12, 0, 0]],
        ["0 0 12px 12px", 240, [0, 0, 12, 12]],
        ["0px", 240, [0, 0, 0, 0]],
        // The left side overflows 48px by 2×; CSS halves the right side too.
        ["48px 16px 10px 48px", 240, [24, 8, 5, 24]],
      ] as const) {
        const el = document.createElement("input")
        el.style.cssText = `border: 1px solid; border-radius: ${css}`
        setLayout(el, width, 48)
        document.body.append(el)
        sweep([el])
        const [tint, line] = root.querySelectorAll("div")
        expect(corners(line)).toEqual([...expected])
        expect(corners(tint)).toEqual(expected.map((n) => Math.max(0, n - 1)))
        clearSweeps()
        el.remove()
      }
    } finally {
      Element.prototype.attachShadow = attach
    }
  })

  test("reduced-motion sweep has no tint element and no moving gradient", () => {
    mockReducedMotion(true)
    const origAttach = Element.prototype.attachShadow
    const roots: ShadowRoot[] = []
    Element.prototype.attachShadow = function (init: ShadowRootInit) {
      const r = origAttach.call(this, init)
      roots.push(r)
      return r
    }
    try {
      const inp = document.createElement("input")
      inp.style.cssText = "border: 1px solid rgb(180, 180, 180); background-color: rgb(255, 255, 255)"
      setLayout(inp, 240, 40, { left: 20, top: 40 })
      document.body.append(inp)
      sweep([inp])
      expect(roots.length).toBe(1)
      expect(roots[0].children.length).toBe(1)
      expect((roots[0].children[0] as HTMLElement).style.background).not.toContain("linear-gradient")
    } finally {
      Element.prototype.attachShadow = origAttach
    }
  })

  test("tapEcho grows outward monotonically with concentric radius, zero transform, and skips oversized cards", () => {
    mockReducedMotion(false)
    let fakeNow = 200
    const origNow = performance.now.bind(performance)
    const origRaf = globalThis.requestAnimationFrame
    const origAttach = Element.prototype.attachShadow
    const roots: { host: Element; root: ShadowRoot }[] = []
    const rafBox: { fn?: FrameRequestCallback } = {}
    performance.now = () => fakeNow
    globalThis.requestAnimationFrame = ((fn: FrameRequestCallback) => {
      rafBox.fn = fn
      return 1
    }) as typeof requestAnimationFrame
    Element.prototype.attachShadow = function (init: ShadowRootInit) {
      const r = origAttach.call(this, init)
      roots.push({ host: this, root: r })
      return r
    }
    try {
      const card = document.createElement("button")
      setLayout(card, 520, 140, { left: 10, top: 10 })
      document.body.append(card)
      tapEcho(card)
      expect(roots.length).toBe(0)

      const btn = document.createElement("button")
      btn.style.cssText = "border-radius: 10px 0 4px 0"
      setLayout(btn, 160, 44, { left: 100, top: 200 })
      document.body.append(btn)
      tapEcho(btn)
      expect(roots.length).toBe(1)
      const ringEl = roots[0].root.children[0] as HTMLElement
      let prevD = -1
      let prevAlpha = 2
      for (const dt of [0, 40, 100, 180, 280, 380, 440]) {
        fakeNow = 200 + dt
        if (dt > 0) {
          const fn = rafBox.fn
          rafBox.fn = undefined
          fn?.(fakeNow)
        }
        const d = 100 - parseFloat(ringEl.style.left)
        const alpha = parseFloat(ringEl.style.opacity)
        const rad = parseFloat(ringEl.style.borderTopLeftRadius)
        expect(ringEl.style.borderTopRightRadius).toBe("0px")
        expect(ringEl.style.borderBottomLeftRadius).toBe("0px")
        expect(parseFloat(ringEl.style.borderBottomRightRadius)).toBeCloseTo(4 + d, 1)
        expect(ringEl.style.transform).toBe("")
        expect(d).toBeGreaterThanOrEqual(prevD - 1e-4)
        expect(d).toBeLessThanOrEqual(6.01)
        expect(Math.abs(rad - (10 + d))).toBeLessThanOrEqual(0.05)
        expect(alpha).toBeLessThanOrEqual(prevAlpha + 1e-4)
        prevD = d
        prevAlpha = alpha
      }
      fakeNow = 200 + ECHO_MS + 1
      rafBox.fn?.(fakeNow)
      expect(roots[0].host.isConnected).toBe(false)
    } finally {
      performance.now = origNow
      globalThis.requestAnimationFrame = origRaf
      Element.prototype.attachShadow = origAttach
    }
  })
})

test("a reduced-motion completion puts one static check on the tile", () => {
  mockReducedMotion(true)
  const pill = document.createElement("div")
  const tile = timedMark().tile
  pill.append(tile)
  document.body.append(pill)
  const animate = Element.prototype.animate
  try {
    Element.prototype.animate = () => { throw new Error("unexpected completion motion") }
    completePill({ pill, tile })
    expect(pill.classList.contains("ok")).toBe(true)
    expect(tile.querySelectorAll(".pill-badge svg")).toHaveLength(1)
  } finally {
    Element.prototype.animate = animate
  }
})

describe("motion lint: continuous corner pill flow & CornerPills tracker", () => {
  test("continues holds quiet ring with no premature badge until done, step resets idle timer, timeout exits cleanly", async () => {
    const origAnimate = Element.prototype.animate
    Element.prototype.animate = (() => ({ finished: new Promise(() => {}), cancel() {}, finish() {} })) as unknown as typeof origAnimate
    try {
      const makeChip = () => {
        const surface = document.createElement("main")
        const pill = document.createElement("div")
        pill.className = "pill corner"
        const tile = document.createElement("span")
        tile.className = "avatar"
        setLayout(tile, 18, 18)
        const label = document.createElement("span")
        label.className = "pill-label"
        label.textContent = "Acme"
        pill.append(tile, label)
        surface.append(pill)
        document.body.append(surface)
        return { surface, pill, tile, label, landed: Promise.resolve() }
      }

      // Case 1: continues -> step (resets idle) -> done -> single green badge, NO green .pill-glow
      const c1 = makeChip()
      const log1: string[] = []
      const ctl1 = createPillController({
        surface: c1.surface,
        setMode() {},
        report() {},
        done: () => log1.push("done"),
        relax: () => log1.push("relax"),
      })
      const flow1 = createFlowChannel()
      const p1 = ctl1.settlePick(c1, async (): Promise<PickReply> => ({ ok: true, submitted: true, continues: true }), {
        corner: true,
        flow: flow1,
        flowIdleMs: 260,
        flowMaxMs: 1200,
      })
      await sleep(120)
      expect(c1.tile.querySelector(".ring")).not.toBeNull()
      expect(c1.tile.querySelector(".pill-badge")).toBeNull()
      flow1.push({ state: "step" })
      await sleep(170)
      // Still turning past the original 260ms idle deadline (290ms elapsed) because "step" reset it.
      expect(log1).not.toContain("done")
      expect(c1.tile.querySelector(".pill-badge")).toBeNull()
      flow1.push({ state: "done" })
      await p1
      expect(c1.tile.querySelector(".ring.ok")).not.toBeNull()
      await waitFor(() => c1.tile.querySelectorAll(".pill-badge").length === 1, 800)
      expect(c1.tile.querySelectorAll(".pill-badge").length).toBe(1)
      expect(c1.surface.querySelector(".pill-glow:not(.failed)")).toBeNull()
      c1.surface.remove()

      // Case 2: idle timeout -> stops ring quietly, calls done(), zero badge, zero red error
      const c2 = makeChip()
      const log2: string[] = []
      const ctl2 = createPillController({
        surface: c2.surface,
        setMode() {},
        report() {},
        done: () => log2.push("done"),
        relax() {},
      })
      const flow2 = createFlowChannel()
      await ctl2.settlePick(c2, async (): Promise<PickReply> => ({ ok: true, submitted: true, continues: true }), {
        corner: true,
        flow: flow2,
        flowIdleMs: 40,
        flowMaxMs: 200,
      })
      expect(log2).toEqual(["done"])
      expect(c2.tile.querySelector(".pill-badge")).toBeNull()
      expect(c2.surface.querySelector(".pill-glow.failed")).toBeNull()

      // Case 3: failed -> red glow, no badge
      const c3 = makeChip()
      const ctl3 = createPillController({
        surface: c3.surface,
        setMode() {},
        report() {},
        done() {},
        relax() {},
      })
      const flow3 = createFlowChannel()
      const p3 = ctl3.settlePick(c3, async (): Promise<PickReply> => ({ ok: true, submitted: true, continues: true }), {
        corner: true,
        flow: flow3,
        flowIdleMs: 500,
      })
      await sleep(20)
      flow3.push({ state: "failed", message: "The page changed." })
      await p3
      expect(c3.tile.querySelector(".pill-badge")).toBeNull()
      expect(c3.surface.querySelector(".pill-glow.failed")).not.toBeNull()
      c3.surface.remove()

      // Case 4: eager continues on a temporarily 0x0 held tile defers via ResizeObserver instead of mounting a no-op ring
      const holder: { cb?: () => void } = {}
      globalThis.ResizeObserver = class {
        constructor(fn: ResizeObserverCallback) { holder.cb = () => fn([], this as unknown as ResizeObserver) }
        observe() {}
        unobserve() {}
        disconnect() {}
      } as unknown as typeof ResizeObserver
      const c4 = makeChip()
      let sz = 0
      Object.defineProperties(c4.tile, {
        offsetWidth: { configurable: true, get: () => sz },
        offsetHeight: { configurable: true, get: () => sz },
      })
      const ctl4 = createPillController({ surface: c4.surface, setMode() {}, report() {}, done() {}, relax() {} })
      const flow4 = createFlowChannel()
      const p4 = ctl4.settlePick(c4, async (): Promise<PickReply> => ({ ok: true, submitted: true, continues: true }), {
        corner: true,
        flow: flow4,
        flowIdleMs: 500,
      })
      await waitFor(() => !!holder.cb)
      expect(c4.tile.querySelector(".ring")).toBeNull()
      sz = 18
      holder.cb?.()
      expect(c4.tile.querySelector(".ring svg")?.getAttribute("viewBox")).toBe("0 0 22 22")
      flow4.push({ state: "stop" })
      await p4
      c4.surface.remove()
    } finally {
      Element.prototype.animate = origAnimate
    }
  })

  test("holdSweeps clears live overlays and suppresses new sweeps/echoes until released, and deep DOM never overflows shellOf", () => {
    const inp = document.createElement("input")
    inp.style.cssText = "border: 1px solid rgb(180, 180, 180); background-color: rgb(255, 255, 255)"
    setLayout(inp, 240, 40, { left: 20, top: 40 })
    const btn = document.createElement("button")
    setLayout(btn, 120, 40, { left: 20, top: 90 })
    document.body.append(inp, btn)
    const ownCount = () => Array.from(document.documentElement.children).filter(isOwnHost).length
    sweep([inp])
    expect(ownCount()).toBe(1)
    const release = holdSweeps()
    expect(ownCount()).toBe(0)
    sweep([inp])
    tapEcho(btn)
    expect(ownCount()).toBe(0)
    release()
    release() // idempotent
    sweep([inp])
    expect(ownCount()).toBe(1)
    clearSweeps()

    // 400-node deep wrapper inside a compact box returns null via node budget with zero stack overflow.
    const shell = document.createElement("div")
    shell.style.cssText = "border: 1px solid rgb(180, 180, 180)"
    setLayout(shell, 280, 44, { left: 10, top: 16 })
    const bare = document.createElement("input")
    bare.style.cssText = "border: 0; background-color: transparent"
    setLayout(bare, 220, 36, { left: 20, top: 20 })
    let deep: HTMLElement = document.createElement("span")
    shell.append(bare, deep)
    for (let i = 0; i < 400; i++) {
      const next = document.createElement("span")
      deep.append(next)
      deep = next
    }
    document.body.append(shell)
    expect(shellOf(bare)).toBeNull()
  })

  test("CornerPills matches only frameId 0 with the exact documentId and clears cleanly", () => {
    const cp = new CornerPills()
    cp.set(7, "doc-a", "tok-1")
    expect(cp.of({ tabId: 7, frameId: 0, documentId: "doc-a" })).toBe("tok-1")
    expect(cp.of({ tabId: 7, frameId: 1, documentId: "doc-a" })).toBeNull()
    expect(cp.of({ tabId: 7, frameId: 0, documentId: "doc-b" })).toBeNull()
    cp.clear(7, "other")
    expect(cp.of({ tabId: 7, frameId: 0, documentId: "doc-a" })).toBe("tok-1")
    cp.clear(7, "tok-1")
    expect(cp.of({ tabId: 7, frameId: 0, documentId: "doc-a" })).toBeNull()
  })
})

test("the selected row keeps its ink and relinquishes its old focus and highlight at lift-off", () => {
  document.body.innerHTML = `<div id="stage"><main><div class="highlight"></div><button class="row"><span class="avatar">A</span><span class="title">Alex</span><span class="sub">Acme</span><span class="verb">Fill only</span></button></main></div>`
  const stage = document.getElementById("stage")!
  const surface = stage.querySelector("main")!
  const row = surface.querySelector("button")!
  const highlight = surface.querySelector<HTMLElement>(".highlight")!
  const tile = row.querySelector<HTMLElement>(".avatar")!
  const title = row.querySelector<HTMLElement>(".title")!
  const sub = row.querySelector(".sub")!
  const verb = row.querySelector(".verb")!
  setLayout(row, 308, 48, { left: 6, top: 31 })
  setLayout(tile, 28, 28, { left: 14, top: 41 })
  setLayout(title, 140, 18, { left: 50, top: 37 })

  const original = globalThis.requestAnimationFrame
  let step!: FrameRequestCallback
  globalThis.requestAnimationFrame = (cb) => { step = cb; return 1 }
  let revision = 0
  try {
    setPillGeometry({ pillHeight: 26, pillRadius: 13 })
    const { pill, label } = lift({ surface, stage, highlight, setMode() {}, report(n) { revision = n }, port: () => undefined }, row, tile, "Alex")
    const start = performance.now()
    inFrame(start, () => onCurtain(revision, {
      menu: { left: 0, top: 48, width: 320, height: 133 }, field: { left: 0, top: 0, width: 320, height: 40 },
      chip: { left: 242, top: 7, width: 72, height: 26 }, side: "below",
      union: { left: 0, top: 0, width: innerWidth, height: innerHeight }, reduced: false,
    }))
    expect(row.style.visibility).toBe("hidden")
    expect(highlight.style.visibility).toBe("hidden")
    expect(label.textContent).toBe("Alex")
    expect(label.style.left).toBe("44px")
    expect(label.style.top).toBe("7px")
    expect(pill.style.borderRadius).toBe("8px")
    const ink = pill.querySelector<HTMLElement>(".carried")!
    expect(ink.contains(sub) && ink.contains(verb)).toBe(true)
    expect(ink.style.opacity).toBe("1")
    step(start + 25)
    expect(Number(ink.style.opacity)).toBeGreaterThan(0)
    expect(Number(ink.style.opacity)).toBeLessThan(1)
    expect(parseFloat(surface.style.top)).toBeLessThan(48)
    step(start + 100)
    expect(ink.style.opacity).toBe("0")
    expect(Number(pill.style.opacity || 1)).toBe(1)
    expect(Number(surface.style.opacity || 1)).toBe(1)
    expect(pill.contains(tile)).toBe(true)
    // The title and tile centres approach the same baseline without
    // changing the type size, even in the last subpixel of travel.
    for (let ms = 100; ms < 420; ms += 10) {
      step(start + ms)
      const x = parseFloat(pill.style.left)
      const p = (x - 6) / (242 - 6)
      const tileSize = parseFloat(tile.style.height) * Number(tile.style.scale)
      const mid = parseFloat(tile.style.top) + tileSize / 2
      const tileX = parseFloat(tile.style.left) + tileSize / 2
      expect(Math.abs(tileX - (22 - 9 * p))).toBeLessThan(0.03)
      expect(Math.abs(parseFloat(label.style.top) + 8 - mid + 9 * (1 - p))).toBeLessThan(0.05)
      expect(Math.abs(parseFloat(label.style.left) - (44 - 16 * p))).toBeLessThan(0.03)
      expect(label.style.fontSize).toBe("")
    }
    // The last flying frame and the resting style agree after cleanup.
    expect(parseFloat(pill.style.borderRadius)).toBeCloseTo(13)
    expect(parseFloat(tile.style.borderRadius) * Number(tile.style.scale)).toBeCloseTo(9)
    step(start + 420)
    expect(pill.style.getPropertyValue("--pill-radius")).toBe("13px")
    expect(pill.style.getPropertyValue("--pill-tile-radius")).toBe("9px")
  } finally {
    onCurtainEnd(revision)
    setPillGeometry({})
    globalThis.requestAnimationFrame = original
  }
})

describe("motion lint: corner fold vertical alignment and containment", () => {
  test("the save card contracts at once, carrying its mark and trading the question for the answer", () => {
    document.body.innerHTML = `<div id="stage"><main id="surface"><section class="offer"><header class="band"><h1 class="offer-title"><span class="offer-mark"><svg class="offer-ring"></svg><span class="offer-tile"></span></span><span class="question">Save login?</span></h1></header><div class="tray"><div class="offer-row"><button>Save</button></div></div></section><button class="dot"></button></main></div>`
    const surface = document.getElementById("surface")!
    const stage = document.getElementById("stage")!
    const row = surface.querySelector<HTMLElement>(".band")!
    const tile = row.querySelector<HTMLElement>(".offer-tile")!
    const title = row.querySelector<HTMLElement>(".question")!
    const dot = surface.querySelector<HTMLElement>(".dot")!
    setLayout(title, 66, 16, { left: 29.5, top: 6 })
    setLayout(tile.parentElement!, 18, 18, { left: 7.5, top: 5 })
    setLayout(tile, 14, 14, { left: 9.5, top: 7 })
    const original = globalThis.requestAnimationFrame
    let step!: FrameRequestCallback
    globalThis.requestAnimationFrame = (cb) => { step = cb; return 1 }
    let revision = 0
    try {
      const { pill, label } = foldInto({ surface, stage, setMode() {}, report(n) { revision = n }, port: () => undefined }, row, tile, "Saved")
      setLayout(pill, 75, 26)
      setLayout(pill.querySelector(".pill-slot")!, 18, 18, { left: 4, top: 4 })
      setLayout(label, 35, 16, { left: 28, top: 5 })
      const start = performance.now()
      onCurtain(revision, {
        menu: { left: 0, top: 0, width: 320, height: geometry.compact },
        chip: { left: 245, top: 0, width: 75, height: 26 },
        union: { left: 0, top: 0, width: innerWidth, height: innerHeight },
        reduced: false,
      })
      const result = document.querySelector<HTMLElement>(".fold-travel .pill-label")!
      expect(title.style.visibility).not.toBe("hidden")
      expect(dot.style.opacity).toBe("")
      const offer = row.closest<HTMLElement>(".offer")!
      const mark = tile.closest<HTMLElement>(".offer-mark")!
      expect(mark.querySelector(".offer-ring")).not.toBeNull()
      for (const ms of [20, 50, 80, 105, 140, 180, 260, 400, 500]) {
        step(start + ms)
        const left = parseFloat(surface.style.left)
        const right = left + parseFloat(surface.style.width)
        expect(left).toBeGreaterThan(0)
        expect(right).toBe(320)
        expect(parseFloat(surface.style.top)).toBe(0)
        expect(Number(surface.style.opacity || 1)).toBe(1)
        expect(left + parseFloat(mark.style.left)).toBeGreaterThan(7.5)
        const question = Number(offer.style.opacity)
        const answer = Number(result.style.opacity)
        expect(question * answer).toBe(0)
        if (ms < 100) expect(question).toBeGreaterThan(0)
        if (ms > 120) expect(question).toBe(0)
        if (ms >= 200) expect(answer).toBe(1)
      }
      step(start + 850)
      expect(pill.classList.contains("waiting")).toBe(false)
      expect(pill.contains(tile)).toBe(true)
    } finally {
      onCurtainEnd(revision)
      globalThis.requestAnimationFrame = original
    }
  })

  test("one opaque name travels from its original baseline to the tile centre and header fades cleanly before p = 0.28", () => {
    document.body.innerHTML = `<div id="stage"><main id="surface" class="surface universal"><header class="band"><span class="site">idmsa.apple.com</span><button class="signin-dismiss"></button></header><div class="tray"><button class="row"><span class="avatar">A</span><span class="text"><span class="title">alex@acme.test</span><span class="sub">Acme</span></span></button></div></main></div>`
    const surface = document.getElementById("surface")!
    const stage = document.getElementById("stage")!
    const row = surface.querySelector<HTMLElement>(".row")!
    const tile = row.querySelector<HTMLElement>(".avatar")!
    const title = row.querySelector<HTMLElement>(".title")!
    // The first row below the band: tile centred at y=55, title 9px higher.
    setLayout(row, 288, 48, { left: 6, top: 31 })
    setLayout(tile, 28, 28, { left: 14, top: 41 })
    setLayout(title, 180, 18, { left: 50, top: 37 })

    let fakeNow = 1000
    const origNow = performance.now.bind(performance)
    const origRaf = globalThis.requestAnimationFrame
    const origW = Object.getOwnPropertyDescriptor(window, "innerWidth")
    const origH = Object.getOwnPropertyDescriptor(window, "innerHeight")
    const rafBox: { fn?: FrameRequestCallback } = {}
    performance.now = () => fakeNow
    globalThis.requestAnimationFrame = ((fn: FrameRequestCallback) => {
      rafBox.fn = fn
      return 1
    }) as typeof requestAnimationFrame

    try {
      const port = { postMessage() {} } as unknown as MessagePort
      let revision = 0
      foldInto({ surface, stage, setMode() {}, report(n) { revision = n }, port: () => port }, row, tile, "alex@acme.test")
      const pill = document.querySelector<HTMLElement>(".pill")!
      const slot = pill.querySelector<HTMLElement>(".pill-slot")!
      const label = pill.querySelector<HTMLElement>(".pill-label")!
      setLayout(pill, 72, 26, { left: 0, top: 0 })
      setLayout(slot, 18, 18, { left: 4, top: 4 })
      setLayout(label, 38, 16, { left: 28, top: 5 })

      const plan = {
        menu: { left: 588, top: 12, width: 300, height: geometry.compact },
        chip: { left: 816, top: 12, width: 72, height: 26 },
        union: { left: 564, top: 0, width: 336, height: 121 },
        reduced: false,
      }
      onCurtain(revision, plan)
      Object.defineProperties(window, {
        innerWidth: { configurable: true, value: plan.union.width },
        innerHeight: { configurable: true, value: plan.union.height },
      })
      window.dispatchEvent(new Event("resize"))

      const travel = document.querySelector<HTMLElement>(".fold-travel")!
      const ground = document.querySelector<HTMLElement>(".fold-ground")!
      const band = surface.querySelector<HTMLElement>(".band")!
      const nameClone = travel.querySelector<HTMLElement>(".pill-label")!
      let prevW = Infinity
      let prevH = Infinity

      for (let ms = 0; ms <= 420; ms += 20) {
        fakeNow = 1000 + ms
        const fn = rafBox.fn
        rafBox.fn = undefined
        fn?.(fakeNow)
        const gw = Number.parseFloat(ground.style.width)
        const gh = Number.parseFloat(ground.style.height)
        if (Number.isFinite(gw) && Number.isFinite(gh)) {
          // Critically damped spring: monotonic shrink with zero overshoot.
          expect(gw).toBeLessThanOrEqual(prevW + 0.5)
          expect(gh).toBeLessThanOrEqual(prevH + 0.5)
          prevW = gw
          prevH = gh
        }
        const nameOp = Number.parseFloat(nameClone.style.opacity || "0")
        expect(nameOp).toBe(1)
        expect(nameClone.textContent).toBe("alex@acme.test")
        {
          const tileCy = Number.parseFloat(tile.style.top) + Number.parseFloat(tile.style.height) / 2
          const nameCy = Number.parseFloat(nameClone.style.top) + 16 / 2
          const t = (2 * Math.PI * ms) / 360
          const remaining = (1 + t) * Math.exp(-t)
          expect(Math.abs(nameCy - tileCy + 9 * remaining)).toBeLessThanOrEqual(0.51)
        }
        if (ms >= 140) {
          expect(Number.parseFloat(band.style.opacity || "0")).toBeLessThanOrEqual(0.05)
        }
      }
      onCurtainEnd(revision)
      expect(document.querySelector(".fold-ground, .fold-travel")).toBeNull()
    } finally {
      performance.now = origNow
      globalThis.requestAnimationFrame = origRaf
      if (origW) Object.defineProperty(window, "innerWidth", origW)
      if (origH) Object.defineProperty(window, "innerHeight", origH)
    }
  })
})

describe("the save offer's time left", () => {
  const css = readFileSync(join(import.meta.dir, "../static/menu.css"), "utf8")

  test("is a ring round the mark, whole at first and emptied by its dash alone", () => {
    const mark = timedMark()
    const left = mark.el.querySelector<SVGPathElement>(".offer-ring .left")!
    const track = mark.el.querySelector<SVGPathElement>(".offer-ring .track")!
    expect(mark.el.contains(mark.tile)).toBe(true)
    // The same clockwise lap as a pending fill, closed at twelve o'clock.
    const path = left.getAttribute("d")!
    expect(path).toBe(track.getAttribute("d")!)
    assertNonInvertedRoundedRect(path)
    expect(path).toMatch(/^M11 0\.625H15A6\.375 .+H11Z$/)
    expect(mark.el.querySelector(".offer-ring")?.getAttribute("stroke-width")).toBe("1.25")
    expect(left.getAttribute("pathLength")).toBe("1")
    // Whole: no dashes, so no seam where the path's ends meet.
    expect(left.style.strokeDasharray).toBe("")
    mark.drain(0.6)
    expect(left.style.strokeDasharray).toBe("1")
    expect(Number(left.style.strokeDashoffset)).toBeCloseTo(-0.4, 4)
    expect(left.style.visibility).toBe("")
    mark.drain(0)
    expect(left.style.visibility).toBe("hidden")
    mark.drain(1)
    expect(left.style.strokeDasharray).toBe("")
    expect(left.style.visibility).toBe("")
  })

  test("is never a CSS animation: one running in the frame would pause the readings its buttons rely on", () => {
    const rules = [...css.matchAll(/(?:^|\n)(\.(?:offer-ring|offer-mark|offer-tile|dot)[^{\n]*) \{([^}]*)\}/g)]
    expect(rules.length).toBeGreaterThanOrEqual(5)
    for (const [, selector, body] of rules) {
      if (selector === ".dot" || selector === "body[data-offer=\"dot\"] .dot") continue
      expect(`${selector}: ${/animation|transition/.exec(body!)?.[0] ?? "still"}`).toBe(`${selector}: still`)
    }
  })

  test("the countdown follows the same optical centre as the mark carried into the pill", () => {
    const mark = timedMark()
    const center = mark.tile.querySelector("svg")!.getAttribute("viewBox")!.split(" ").map(Number)
    const [x, y, w, h] = center
    // The keyhole's head and stem have different weights. Their combined
    // centroid is at y=11.32 in the drawing, above the box's midpoint.
    expect(x + w / 2).toBe(12)
    expect(y + h / 2).toBeCloseTo(11.32)
    expect(geometry.chip.padLeft * 2 + geometry.chip.tile).toBe(geometry.chip.height)
    expect(geometry.chip.padLeft + geometry.chip.tileRadius).toBe(geometry.chip.radius)
  })
})
