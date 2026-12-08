import { afterEach, describe, expect, test } from "bun:test"
import { foldInto } from "../src/menu/fold-view"
import { onCurtain, onCurtainEnd } from "../src/menu/curtain-view"
import { ring, ringIfSlow } from "../src/ui/ring"

const setLayout = (el: HTMLElement, width: number, height: number, rect?: Partial<DOMRect>) => {
  Object.defineProperties(el, {
    offsetWidth: { configurable: true, get: () => width },
    offsetHeight: { configurable: true, get: () => height },
  })
  if (rect) {
    const left = rect.left ?? 0
    const top = rect.top ?? 0
    el.getBoundingClientRect = () =>
      ({ x: left, y: top, left, top, width, height, right: left + width, bottom: top + height, toJSON() {} }) as DOMRect
  }
}

/** Parses `H` and `V` coordinates of `twiceRound` and checks no edge inverts backwards around its corner radius. */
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
const waitFor = async (pred: () => boolean, timeoutMs = 1000) => {
  const end = Date.now() + timeoutMs
  while (!pred() && Date.now() < end) await sleep(5)
}
const origResizeObserver = globalThis.ResizeObserver

afterEach(() => {
  globalThis.ResizeObserver = origResizeObserver
  document.body.innerHTML = ""
})

describe("motion lint: ring geometry and visibility guards", () => {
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

  test("ring() clamps huge borderRadius so twiceRound never produces inverted arcs", () => {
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

  test("ringIfSlow() defers while 0x0 and mounts a valid concentric ring once ResizeObserver reports layout", async () => {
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

describe("motion lint: corner fold vertical alignment and containment", () => {
  test("pill name stays optically locked to tile centre and header fades cleanly before p = 0.28", () => {
    document.body.innerHTML = `<div id="stage"><main id="surface" class="surface universal"><header class="band"><span class="site">idmsa.apple.com</span><button class="signin-dismiss"></button></header><div class="tray"><button class="row"><span class="avatar">A</span><span class="text"><span class="title">Sign in as alex@acme.test</span><span class="sub">Fills and submits this sign-in</span></span></button></div></main></div>`
    const surface = document.getElementById("surface")!
    const stage = document.getElementById("stage")!
    const row = surface.querySelector<HTMLElement>(".row")!
    const tile = row.querySelector<HTMLElement>(".avatar")!
    const title = row.querySelector<HTMLElement>(".title")!
    // Realistic 2-line corner offer geometry: tile centred at y=55, title line 8px higher at y=47.
    setLayout(row, 294, 46, { left: 3, top: 32 })
    setLayout(tile, 26, 26, { left: 15, top: 42 })
    setLayout(title, 180, 16, { left: 51, top: 39 })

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
      foldInto({ surface, stage, setMode() {}, report() {}, port: () => port }, row, tile, "Acme")
      const pill = document.querySelector<HTMLElement>(".pill")!
      const slot = pill.querySelector<HTMLElement>(".pill-slot")!
      const label = pill.querySelector<HTMLElement>(".pill-label")!
      setLayout(pill, 72, 26, { left: 0, top: 0 })
      setLayout(slot, 18, 18, { left: 4, top: 4 })
      setLayout(label, 38, 16, { left: 28, top: 5 })

      const plan = {
        menu: { left: 588, top: 12, width: 300, height: 81 },
        chip: { left: 816, top: 12, width: 72, height: 26 },
        union: { left: 564, top: 0, width: 336, height: 117 },
        reduced: false,
      }
      onCurtain(plan)
      // Trigger start via resize event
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
        if (nameOp > 0.05) {
          const tileCy = Number.parseFloat(tile.style.top) + Number.parseFloat(tile.style.height) / 2
          const nameCy = Number.parseFloat(nameClone.style.top) + 16 / 2
          expect(Math.abs(nameCy - tileCy)).toBeLessThanOrEqual(0.5)
        }
        if (ms >= 140) {
          expect(Number.parseFloat(band.style.opacity || "0")).toBeLessThanOrEqual(0.05)
        }
      }
      onCurtainEnd()
    } finally {
      performance.now = origNow
      globalThis.requestAnimationFrame = origRaf
      if (origW) Object.defineProperty(window, "innerWidth", origW)
      if (origH) Object.defineProperty(window, "innerHeight", origH)
    }
  })
})