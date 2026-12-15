// Keep a landed label anchored while its status changes width.
import { CHIP } from "./curtain"
import { devicePx, inFrame, Spring, type SpringState } from "./motion"

/**
 * The host's springs as the content script last handed them over (see
 * db:fold): how far the frame still is from the pill's place on the page.
 * The pill is laid out at that place from the first frame and stays there
 * while the frame contracts onto it, so it never rides along with the frame.
 */
export type Edge = "left" | "top" | "width" | "height"
export const host = { springs: null as Record<Edge, Spring> | null, width: 0, raf: 0, waiters: [] as Array<{ width: number | null; go: () => void }> }

/**
 * The pill's frame at rest (inline.ts targetRect): 26px tall (menu.css
 * .pill), or shorter on a short field, the pill scaled down to it by `k`
 * so it never crosses the field's border (db:reveal says which).
 */
export const pillBox = {
  height: Number(CHIP.height), k: 1, maxWidth: 260, tone: null as "light" | "dark" | null,
  radius: Number(CHIP.radius), tileRadius: Number(CHIP.tileRadius), padRight: Number(CHIP.padRight),
}

// A curved end steals this many pixels from the label's optical padding.
const cornerInset = (r: number) => Math.round((1 - Math.PI / 4) * r * r / (CHIP.height / 2))

/** The host sends viewport px. The plate and tile are drawn in design px and scaled together. */
export function setPillGeometry({ pillHeight, pillRadius, pillMax, pillTone }: {
  pillHeight?: unknown; pillRadius?: unknown; pillMax?: unknown; pillTone?: unknown
}) {
  const height = Number(pillHeight)
  pillBox.height = height > 0 && height <= CHIP.height ? height : CHIP.height
  pillBox.k = pillBox.height / CHIP.height
  const radius = Number(pillRadius) / pillBox.k
  pillBox.radius = radius > 0 ? Math.min(CHIP.height / 2, radius) : CHIP.radius
  pillBox.tileRadius = Math.max(3, Math.min(CHIP.tile / 2, pillBox.radius - CHIP.padLeft))
  pillBox.padRight = CHIP.padRight + Math.max(0, cornerInset(pillBox.radius) - cornerInset(CHIP.radius))
  const max = Number(pillMax)
  if (max >= 48) pillBox.maxWidth = max
  pillBox.tone = pillTone === "light" || pillTone === "dark" ? pillTone : null
}

/** Apply before measuring the lifted row, and again when it sheds its flight styles. */
export function sizeChip(pill: HTMLElement) {
  pill.style.setProperty("--pill-radius", `${pillBox.radius}px`)
  pill.style.setProperty("--pill-tile-radius", `${pillBox.tileRadius}px`)
  pill.style.setProperty("--pill-pad-right", `${pillBox.padRight}px`)
  pill.style.scale = pillBox.k === 1 ? "" : String(pillBox.k)
}

/** Widest the chip's label may run before ellipsising, in unscaled chip px. */
export function chipLabelMax(): string {
  return `${Math.max(24, pillBox.maxWidth / pillBox.k - CHIP.padLeft - CHIP.tile - CHIP.gap - pillBox.padRight)}px`
}

export function placePill() {
  const pill = document.querySelector<HTMLElement>(".pill")
  const s = host.springs
  if (!pill) return
  // The frame is the pill's place plus these offsets: undo them, anchored at the right
  // (pills grow leftward from the end of the field, and from the top right of the page).
  // On the pixel grid, as the host's box is (inline.ts position), so the two cancel exactly.
  // Its top is the frame's top at rest, scaled from its top right corner on a short field.
  const ox = s ? devicePx(s.left.value + s.width.value) : 0
  const oy = s ? devicePx(s.top.value) : 0
  pill.style.right = `calc(var(--rest-right, 0px) + ${ox}px)`
  pill.style.top = `calc(var(--rest-top, 0px) - ${oy}px)`
  if (pill.classList.contains("chip")) sizeChip(pill)
  const moving = !!s && !(s.left.done && s.top.done && s.width.done && s.height.done)
  // One loop, however often this is called directly.
  if (moving && !host.raf)
    host.raf = requestAnimationFrame((time) => {
      host.raf = 0
      inFrame(time, placePill)
    })
}

/** The content script's springs for the frame, as it starts or changes the fold. */
export function onFold(data: { width?: unknown; at?: unknown; springs?: Record<string, SpringState> }) {
  if (typeof data.at !== "number" || !data.springs) return
  const resume = (k: Edge) => Spring.resume(data.springs![k], data.at as number)
  host.springs = { left: resume("left"), top: resume("top"), width: resume("width"), height: resume("height") }
  host.width = typeof data.width === "number" ? data.width : host.width
  placePill()
  // Whatever waited for the frame to take this width goes now (see whenWide).
  const ready = host.waiters.filter((w) => w.width === null || Math.abs(w.width - host.width) < 2)
  host.waiters = host.waiters.filter((w) => !ready.includes(w))
  for (const w of ready) w.go()
}

/**
 * Runs `go` once the content script has started the frame toward `width`
 * (null: toward the pill at all), or after a moment, whatever happens.
 */
export function whenWide(width: number | null, go: () => void) {
  let ran = false
  const once = () => {
    if (ran) return
    ran = true
    host.waiters = host.waiters.filter((w) => w.go !== once)
    go()
  }
  host.waiters.push({ width, go: once })
  setTimeout(once, 150)
}
