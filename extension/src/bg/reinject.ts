// Content scripts for the tabs that were open before this build started.
//
// Chromium runs a manifest's content scripts only in documents that load
// after the extension does. An install, an update, `chrome.runtime.reload`
// or turning the extension off and on leaves every open tab with no script,
// or with an orphan of the build before (content/lifetime.ts): no menu on a
// field, and nothing for the popup to fill, until the tab is reloaded.
//
// So each time the extension loads, once (chrome.storage.session is wiped
// when it unloads, and kept across the worker's own sleeps), every http(s)
// document without a live script gets one. Two steps a tab: a probe in each
// frame's isolated world says whether a live script is there, and tells an
// orphan to retire; then content.js goes into exactly the documents that
// said no, by document id, so a frame that navigated meanwhile (and got its
// script the usual way) isn't given a second.
//
// The passkey hook is not injected again: it must be in place before any
// page script to hold its port privately (content/passkeys.ts), and these
// pages' scripts already ran. A tab's passkey requests go to the browser
// until it reloads, as they do whenever the extension can't answer.

import { RETIRE, type Status } from "../messages"
import { refreshReports } from "./frames"

const PAGES = ["http://*/*", "https://*/*"]
/** Kept in chrome.storage.session once this load of the extension has injected. */
const DONE = "reinjected"

/**
 * Runs in a frame's isolated world: whether it needs a content script. A
 * live one answers for itself; without one, the world is marked as injected
 * late and an orphan of an earlier build is told to go. A document still
 * loading is left alone: the browser gives it its script itself, with the
 * passkey hook's port, and a late mark would take that from it.
 * Self-contained: the browser serializes it.
 */
export function claim(retire: string): boolean {
  const world = globalThis as { __deadbolt?: { alive(): boolean } | "late" | null }
  const was = world.__deadbolt
  if (was !== null && typeof was === "object" && was.alive()) return false
  if (document.readyState === "loading") return false
  world.__deadbolt = "late"
  window.dispatchEvent(new Event(retire))
  return true
}

/**
 * What became of a tab: still `loading` (left to the browser), `unscriptable`
 * (a PDF viewer, the browser's own pages, an error page: no script can run in
 * its top document), `live` (every document already had a script), or
 * `injected`.
 */
export type Reinjected = "loading" | "unscriptable" | "live" | "injected"

async function into(tab: chrome.tabs.Tab): Promise<{ state: Reinjected; count: number }> {
  // A discarded tab has no document: it loads, with its script, when shown.
  if (tab.id === undefined || tab.discarded) return { state: "unscriptable", count: 0 }
  if (tab.status === "loading") return { state: "loading", count: 0 }
  const tabId = tab.id
  const probes = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: claim, args: [RETIRE] }).catch(() => [])
  // No answer from the top document: nothing of ours runs in this tab.
  if (!probes.some((p) => p.frameId === 0)) return { state: "unscriptable", count: 0 }
  const documentIds = probes.flatMap((p) => (p.result === true && p.documentId ? [p.documentId] : []))
  if (!documentIds.length) return { state: "live", count: 0 }
  // An error page, a frame that went meanwhile: nothing to inject into.
  const injected = await chrome.scripting.executeScript({ target: { tabId, documentIds }, files: ["content.js"] }).catch(() => [])
  return { state: injected.length ? "injected" : "unscriptable", count: injected.length }
}

/** Gives one tab's documents a content script where they have none: the popup's, for the tab it opened over. Never another tab. */
export async function reinjectTab(tabId: number): Promise<Reinjected> {
  const tab = await chrome.tabs.get(tabId).catch(() => null)
  return tab ? (await into(tab)).state : "unscriptable"
}

/**
 * Whether the tab's page has no content script answering, even after being
 * given one: a tab open since before this build loaded is injected into
 * again here, this tab only (bg/reinject.ts), and its new script's reports
 * are in by the time this answers (refreshReports asks for them). Only a
 * page that still can't answer is the popup's to say (its "Refresh tab"),
 * and only where a reload would help: not while Deadbolt itself is away
 * (nothing fills then anyway), not a page still loading (its script is on
 * its way), and not one no script can run in (a PDF, the browser's own).
 */
export async function unreachableTab(tabId: number, state: Status["state"]): Promise<boolean> {
  if (state !== "ready" && state !== "locked") return false
  if ((await refreshReports(tabId)) !== false) return false
  const tab = await reinjectTab(tabId)
  if (tab === "loading" || tab === "unscriptable") return false
  return (await refreshReports(tabId)) === false
}

/**
 * Injects into every open http(s) document that has no live content script:
 * how many it gave one. A tab still loading is looked at once it has loaded.
 */
export async function reinject(): Promise<number> {
  const tabs = await chrome.tabs.query({ url: PAGES }).catch(() => [] as chrome.tabs.Tab[])
  const waiting = new Set<number>()
  const counts = await Promise.all(tabs.map(async (tab) => {
    const { state, count } = await into(tab)
    if (state === "loading" && tab.id !== undefined) waiting.add(tab.id)
    return count
  }))
  if (waiting.size) {
    // For as long as this worker stays awake: a tab it misses is given its script when the popup opens over it.
    const loaded = (tabId: number, change: { status?: string }) => {
      if (change.status !== "complete" || !waiting.delete(tabId)) return
      if (!waiting.size) chrome.tabs.onUpdated.removeListener(loaded)
      void reinjectTab(tabId)
    }
    chrome.tabs.onUpdated.addListener(loaded)
  }
  return counts.reduce((a, b) => a + b, 0)
}

/** Once per load of the extension, whichever worker start comes first. */
export async function reinjectOnce(): Promise<void> {
  try {
    if ((await chrome.storage.session.get(DONE))[DONE]) return
    await chrome.storage.session.set({ [DONE]: true })
  } catch {
    // No session store, no guard: better no injection than one per worker wake.
    return
  }
  await reinject()
}