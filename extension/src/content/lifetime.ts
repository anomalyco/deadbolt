// One content script's life in a document. A script outlives its extension:
// when the extension reloads (an update, `chrome.runtime.reload`), every
// script already in a page is cut off from it and keeps running, its
// listeners still on the page and its menu still drawn. The new build's
// script is injected beside it (bg/reinject.ts), into another isolated
// world, so the two can only meet through the DOM.
//
// So everything a script hangs on the page is tied to one signal (`life`,
// `scoped`, `atEnd`), and the script retires, taking all of it away, the
// moment it finds itself orphaned: when the new build says it has arrived
// (RETIRE, heard on window), or when it next tries to talk to an extension
// that is gone (inline/dom.ts send). Only an orphan retires on that event: a
// page that dispatches it at a live script changes nothing.

import { RETIRE } from "../messages"

const controller = new AbortController()
/** Aborted when this script retires: every listener it added goes with it. */
export const life = controller.signal

/** Listener options that end with this script. */
export const scoped = (capture = false, passive?: boolean): AddEventListenerOptions => ({ capture, ...(passive ? { passive } : {}), signal: life })

/** Runs `f` when this script retires (its observers, timers and surfaces). */
export function atEnd(f: () => void) {
  life.addEventListener("abort", () => {
    try {
      f()
    } catch {
      // One piece failing to tidy up mustn't keep the rest.
    }
  }, { once: true })
}

export const ended = () => life.aborted

/** Whether the extension this script belongs to has gone (reloaded, updated, disabled or removed). */
export function orphaned(): boolean {
  try {
    return !chrome.runtime?.id
  } catch {
    return true
  }
}

/** Takes everything this script put on the page away, once. */
export function retire() {
  controller.abort()
}

/** What a script leaves in its isolated world for the next one, and for bg/reinject.ts's probe (same shape there). */
interface Claim {
  alive(): boolean
}
type Mark = Claim | "late" | null | undefined
let late = false

/**
 * Claims this document for this script: false when a live one of this build
 * already has it, and this copy must do nothing. From then on it retires when
 * told a newer build has arrived, if it's orphaned by then.
 */
export function arrive(): boolean {
  const world = globalThis as { __deadbolt?: Mark }
  const was = world.__deadbolt
  if (was !== null && typeof was === "object" && was.alive()) return false
  late = was === "late"
  world.__deadbolt = { alive: () => !ended() && !orphaned() }
  window.addEventListener(RETIRE, () => orphaned() && retire(), scoped())
  return true
}

/**
 * Whether the background injected this script into a document that had
 * already loaded (bg/reinject.ts), rather than the browser at
 * document_start. Page scripts ran first there, so nothing that must beat
 * them (the passkey hook's port) is offered.
 */
export const arrivedLate = () => late