// Points at something on the page for the user to click themselves: the
// site's "Sign in with Google" button, or the account's tile on the
// provider's chooser. A ring around it and a small pill, drawn by Deadbolt in
// a closed shadow root on its own element (nothing of the page is changed;
// the page can see that an element appeared, not what it says). It lets
// clicks through, follows the target as the page lays out, and goes on any
// click, Escape, the target scrolling away, or after a few seconds.

import { geometry } from "../ui/geometry.generated"
import { reducedMotion, timing } from "../ui/motion"
import { important } from "./inline/dom"
import { pagePill } from "./page-pill"
import { markOwnHost } from "./shadow"

const STAYS_MS = 10_000
const GAP = 10

let host: HTMLElement | null = null
let raf = 0
let timer: ReturnType<typeof setTimeout> | undefined
let off: (() => void) | null = null

export function hideRing() {
  cancelAnimationFrame(raf)
  clearTimeout(timer)
  off?.()
  off = null
  host?.remove()
  host = null
}

/** Rings `target` with a pill saying `label` (generic: the page may read nothing new from it). */
export function showRing(target: Element, label: string) {
  hideRing()
  const r0 = target.getBoundingClientRect()
  if (r0.bottom < 0 || r0.top > innerHeight || r0.right < 0 || r0.left > innerWidth) target.scrollIntoView({ block: "center", behavior: reducedMotion() ? "auto" : "smooth" })

  host = document.createElement("div")
  host.style.cssText = important({ all: "initial", position: "fixed", inset: "0", "pointer-events": "none", "z-index": "2147483647", display: "block" })
  markOwnHost(host)
  const root = host.attachShadow({ mode: "closed" })
  const ring = document.createElement("div")
  const { pill, label: text, colors, dark } = pagePill()
  text.textContent = label
  pill.style.maxWidth = "calc(100vw - 8px)"
  const radius = Math.max(10, (parseFloat(getComputedStyle(target).borderTopLeftRadius) || 0) + 4)
  const halo = `color-mix(in srgb, ${colors.keyhole} ${dark ? 30 : 18}%, transparent)`
  ring.style.cssText = `position:fixed;box-sizing:border-box;border:2px solid ${colors.keyhole};border-radius:${radius}px;box-shadow:0 0 0 4px ${halo};pointer-events:none;`
  root.append(ring, pill)
  document.documentElement.append(host)

  const startedAt = performance.now()
  const place = () => {
    if (!host) return
    if (!target.isConnected) return hideRing()
    const r = target.getBoundingClientRect()
    const gone = r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth
    // Once it has had a moment to scroll into view, the target scrolling away ends it.
    if (gone && performance.now() - startedAt > 1200) return hideRing()
    ring.style.left = `${r.left - 4}px`
    ring.style.top = `${r.top - 4}px`
    ring.style.width = `${r.width + 8}px`
    ring.style.height = `${r.height + 8}px`
    const above = r.top - geometry.chip.height - GAP
    pill.style.top = `${above > 4 ? above : r.bottom + GAP}px`
    pill.style.left = `${Math.max(4, Math.min(r.right + 4 - pill.offsetWidth, innerWidth - pill.offsetWidth - 4))}px`
    raf = requestAnimationFrame(place)
  }
  place()
  const enter = reducedMotion() ? [{ opacity: 0 }, { opacity: 1 }] : [{ opacity: 0, transform: "scale(1.04)" }, { opacity: 1, transform: "none" }]
  ring.animate(enter, timing(0.25))
  pill.animate(reducedMotion() ? [{ opacity: 0 }, { opacity: 1 }] : [{ opacity: 0, transform: "translateY(4px)" }, { opacity: 1, transform: "none" }], timing(0.3))

  timer = setTimeout(hideRing, STAYS_MS)
  // Any click (the user's own, on the target or not) or Escape: done.
  const onDown = (e: Event) => e.isTrusted && hideRing()
  const onKey = (e: KeyboardEvent) => e.isTrusted && e.key === "Escape" && hideRing()
  addEventListener("pointerdown", onDown, true)
  addEventListener("keydown", onKey, true)
  off = () => {
    removeEventListener("pointerdown", onDown, true)
    removeEventListener("keydown", onKey, true)
  }
}
