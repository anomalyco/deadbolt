// Settling picked accounts and reporting the result.

import type { FlowState, PickReply, SurfaceMode } from "../messages"
import { h, icon } from "../ui/dom"
import { MENU_MOTION, morphLabel, reducedMotion, SHRINK_WAITS_MS, spring } from "../ui/motion"
import { whenWide } from "../ui/pill-frame"
import { ringIfSlow, type Ring } from "../ui/ring"
import type { Chip } from "./curtain-view"
import { FILLED_STAYS_MS } from "./offer"

/** A failed pill's rim lighting: up quickly, then cooling. */
const PILL_FLASH_MS = 1100
/** A filled field chip rests this long with its check before it goes. */
const FILLED_RESTS_MS = 700
/** A pill that says a fill failed stays this long, to be read. */
export const FAILED_STAYS_MS = 1800
/** How long a continuing corner pill waits between steps, and in total, before quietly stopping. */
export const FLOW_IDLE_MS = 8_000
export const FLOW_MAX_MS = 20_000

/** Once the tile lands (and any waiting ring closes), check it and pulse its ground together. */
export function completePill({ pill, tile }: Pick<Chip, "pill" | "tile">) {
  pill.classList.add("ok")
  const check = h("span", { class: "pill-badge", "aria-hidden": "true" }, icon("check"))
  tile.append(check)
  if (reducedMotion() || typeof tile.animate !== "function") return
  check.animate([{ opacity: 0, scale: "0.6" }, { opacity: 1, scale: "1" }], spring(0.28))
  flashTile(tile)
}

function flashTile(tile: HTMLElement) {
  const ground = getComputedStyle(tile).backgroundColor
  tile.animate(
    [{ backgroundColor: ground }, { backgroundColor: "color-mix(in srgb, var(--text-success) 30%, transparent)", offset: 0.25 }, { backgroundColor: ground }],
    { duration: MENU_MOTION.ringFlash * 1000, easing: "ease-out" },
  )
}

export interface FlowEvent {
  state: FlowState
  message?: string
}

export interface FlowChannel {
  push(event: FlowEvent): void
  peek(): FlowEvent | null
  wait(idleMs?: number, maxMs?: number): Promise<FlowEvent | null>
  cancel(): void
}

/** Buffered channel for multi-step corner pill updates so early terminal events aren't missed during fold. */
export function createFlowChannel(): FlowChannel {
  let terminal: FlowEvent | null = null
  let resolveWait: ((ev: FlowEvent | null) => void) | null = null
  let idleTimer: ReturnType<typeof setTimeout> | undefined
  let maxTimer: ReturnType<typeof setTimeout> | undefined
  let currentIdle = FLOW_IDLE_MS
  const clear = () => {
    clearTimeout(idleTimer)
    clearTimeout(maxTimer)
    idleTimer = maxTimer = undefined
  }
  const finish = (ev: FlowEvent | null) => {
    clear()
    const r = resolveWait
    resolveWait = null
    r?.(ev)
  }
  const armIdle = () => {
    clearTimeout(idleTimer)
    idleTimer = setTimeout(() => finish(null), currentIdle)
  }
  return {
    push(event) {
      if (terminal) return
      if (event.state === "step") {
        if (resolveWait) armIdle()
        return
      }
      terminal = event
      finish(event)
    },
    peek: () => terminal,
    wait(idleMs = FLOW_IDLE_MS, maxMs = FLOW_MAX_MS) {
      if (terminal) return Promise.resolve(terminal)
      currentIdle = idleMs
      return new Promise<FlowEvent | null>((resolve) => {
        resolveWait = resolve
        armIdle()
        maxTimer = setTimeout(() => finish(null), maxMs)
      })
    },
    cancel() {
      finish(null)
    },
  }
}

export interface PillHost {
  surface: HTMLElement
  setMode(mode: SurfaceMode): void
  report(grow?: number): void
  readonly canRetry?: boolean
  retry?(): void
  done(travel?: boolean): void
  relax(): void
  idle?(): void
  say?(text: string): void
  announce?(text: string): void
}

export function createPillController(p: PillHost) {
  /** The red rim stays (menu.css .pill.failed), so this only lights it. */
  function lightFailure() {
    const glow = h("span", { class: "pill-glow failed", "aria-hidden": "true" })
    p.surface.append(glow)
    glow
      .animate([{ opacity: 0, easing: "ease-out" }, { opacity: 1, offset: 0.18, easing: "cubic-bezier(.2,.7,.3,1)" }, { opacity: 0 }], PILL_FLASH_MS)
      .finished.then(() => glow.remove(), () => glow.remove())
  }

  /** The label's width with `text` in it, measured off to the side. */
  function widthOf(label: HTMLElement, text: string): number {
    const probe = h("span", { class: label.className, "aria-hidden": "true" }, text)
    probe.style.cssText = "position:absolute;visibility:hidden;left:0;top:0"
    probe.style.maxWidth = label.style.maxWidth
    label.parentElement?.append(probe)
    const w = probe.getBoundingClientRect().width
    probe.remove()
    return w
  }

  /**
   * The pill says how it went. Growing, its width leads; shrinking, the label
   * goes first and the frame follows on the same spring. A frame put away for
   * a moment (content/inline.ts hold, while a frame's fields are checked) has
   * no layout until its host is drawn again, and every width reads 0 there:
   * measured then, the frame would keep its old width round the new words and
   * cut off their start. So it waits until the pill is drawn.
   */
  function settle(label: HTMLElement, text: string, ok: boolean, onShown?: () => void, waited = false) {
    const pill = label.parentElement
    if (!pill?.isConnected) return
    if (!(pill.getBoundingClientRect().width > 0)) {
      if (!waited) return whenDrawn(pill, () => settle(label, text, ok, onShown, true))
      // Still hidden at timeout: start any dismissal timer so the pill can't stick, and wait to morph/report if it draws before closing.
      onShown?.()
      whenDrawn(pill, () => {
        if (pill.isConnected && pill.getBoundingClientRect().width > 0) settle(label, text, ok, undefined, true)
      }, FAILED_STAYS_MS)
      return
    }
    const grow = widthOf(label, text) - label.getBoundingClientRect().width
    const width = Math.ceil(pill.getBoundingClientRect().width + grow)
    const say = () => {
      if (!pill.isConnected) return
      morphLabel(label, text)
      p.relax()
      pill.classList.toggle("ok", ok)
      pill.classList.toggle("failed", !ok)
      onShown?.()
    }
    if (grow < 0) {
      say()
      return void setTimeout(() => p.report(grow), SHRINK_WAITS_MS)
    }
    p.report(grow)
    whenWide(width, say)
  }

  /**
   * Settles a picked chip (on a field or in the corner): rings the tile if the
   * answer waits past landing, then lights/checks it or morphs to the error.
   */
  async function settlePick(
    chip: Chip,
    sendPick: () => Promise<PickReply | null>,
    {
      corner = false,
      fills = false,
      passkey = false,
      filled,
      flow,
      flowIdleMs,
      flowMaxMs,
    }: {
      corner?: boolean
      fills?: boolean
      passkey?: boolean
      filled?: () => boolean
      flow?: FlowChannel
      flowIdleMs?: number
      flowMaxMs?: number
    } = {},
  ) {
    let awaitingFlow = false
    const answered = ringIfSlow(chip.tile, chip.landed, () => !awaitingFlow && Boolean(filled?.()))
    const reply = await sendPick()
    const keepWaiting = Boolean(corner && reply?.ok && reply.continues && flow && !flow.peek())
    awaitingFlow = keepWaiting
    const ringed = keepWaiting ? null : answered()
    p.idle?.()
    if (corner && (!reply || (!reply.ok && !reply.message))) {
      flow?.cancel()
      ;(ringed ?? answered())?.stop()
      return p.done()
    }
    await chip.landed
    if (!chip.label.isConnected) {
      flow?.cancel()
      return void (ringed ?? answered())?.stop()
    }
    const showOk = (warning?: string) => {
      completePill(chip)
      if (!warning) {
        setTimeout(() => p.done(), corner ? FILLED_STAYS_MS + 450 : FILLED_RESTS_MS)
        return
      }
      p.say?.(warning)
      p.announce?.(`Filled. ${warning}`)
      console.info(`Deadbolt: ${warning}`)
      chip.label.title = warning
      let doneArmed = false
      const armDone = () => {
        if (doneArmed) return
        doneArmed = true
        setTimeout(() => p.done(), FAILED_STAYS_MS)
      }
      settle(chip.label, warning, true, armDone)
    }
    const succeed = (ring: Ring | null, warning?: string) =>
      ring ? ring.close(() => showOk(warning)) : showOk(warning)
    const showFailed = (raw?: string, activeRing: Ring | null = ringed) => {
      const message = raw || "Couldn't fill. Try again."
      activeRing?.stop()
      p.say?.(message)
      // The reason outlives the pill where someone debugging looks for it (no page data: the background's own words).
      console.info(`Deadbolt: couldn't fill. ${message}`)
      chip.label.title = message
      if (corner) lightFailure()
      // A failure needs an explicit next step. A retry only reopens the chooser.
      const retry = !corner && p.canRetry && !!p.retry
      chip.pill.setAttribute("role", "button")
      chip.pill.tabIndex = 0
      chip.pill.setAttribute("aria-label", `${message} ${retry ? "Choose again" : "Dismiss"}`)
      const recover = () => retry ? p.retry?.() : p.done()
      chip.pill.addEventListener("click", (e) => { if (e.isTrusted) recover() })
      chip.pill.addEventListener("keydown", (e) => {
        if (!e.isTrusted) return
        if (e.key === "Enter" || e.key === " ") recover()
      })
      settle(chip.label, retry ? "Failed · Retry" : "Failed · Dismiss", false)
    }
    if (reply?.ok) {
      // A passphrase prompt takes over the pick before the passkey is used.
      if (passkey && reply.continues) return ringed?.stop()
      p.relax()
      p.announce?.(passkey ? "Passkey used" : (corner && !fills) || reply.submitted === true ? "Continuing sign-in" : "Filled")
      if (corner && reply.continues && flow) {
        const early = flow.peek()
        if (early) {
          const r = ringed ?? answered()
          if (early.state === "done") return succeed(r)
          if (early.state === "failed") return showFailed(early.message, r)
          r?.stop()
          return p.done()
        }
        // Step 1 already submitted with another step pending: mount immediately once tile has non-zero layout.
        // Entry actions ("form"/"tile") let ringIfSlow hold off WAITS_MS so fast 1-step forms show zero ring.
        const stopEager = reply.submitted === true ? (() => {
          const started = answered()
          return started ? () => started : ringIfSlow(chip.tile, Promise.resolve(), () => false, 0)
        })() : null
        const end = await flow.wait(flowIdleMs, flowMaxMs)
        const activeRing = stopEager ? stopEager() : answered()
        if (!chip.label.isConnected) return void activeRing?.stop()
        if (end?.state === "done") return succeed(activeRing)
        if (end?.state === "failed") return showFailed(end.message, activeRing)
        activeRing?.stop()
        return p.done()
      }
      return succeed(ringed, reply.warning)
    }
    flow?.cancel()
    showFailed(reply?.message, ringed)
  }

  return { settlePick }
}

/** How long a pill waits to be drawn again before it says how it went anyway. */
const DRAWN_WAITS_MS = 1500

/** Runs `go` once `el` has a width (it's laid out again), or after DRAWN_WAITS_MS. */
export function whenDrawn(el: HTMLElement, go: () => void, ms = DRAWN_WAITS_MS) {
  let ran = false
  const finish = () => {
    if (ran) return
    ran = true
    observer?.disconnect()
    clearTimeout(timer)
    if (el.isConnected) go()
  }
  let observer: ResizeObserver | undefined
  try {
    observer = new ResizeObserver(() => el.getBoundingClientRect().width > 0 && finish())
    observer.observe(el)
  } catch {}
  const timer = setTimeout(finish, ms)
}
