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

import { RETIRE } from "../messages"

const PAGES = ["http://*/*", "https://*/*"]
/** Kept in chrome.storage.session once this load of the extension has injected. */
const DONE = "reinjected"

/**
 * Runs in a frame's isolated world: whether it needs a content script. A
 * live one answers for itself; without one, the world is marked as injected
 * late and an orphan of an earlier build is told to go. Self-contained: the
 * browser serializes it.
 */
export function claim(retire: string): boolean {
  const world = globalThis as { __deadbolt?: { alive(): boolean } | "late" }
  const was = world.__deadbolt
  if (typeof was === "object" && was.alive()) return false
  world.__deadbolt = "late"
  window.dispatchEvent(new Event(retire))
  return true
}

/** Injects into every open http(s) document that has no live content script: how many it gave one. */
export async function reinject(): Promise<number> {
  const tabs = await chrome.tabs.query({ url: PAGES }).catch(() => [] as chrome.tabs.Tab[])
  const counts = await Promise.all(tabs.map(async (tab) => {
    // A discarded tab has no document: it loads, with its script, when shown.
    if (tab.id === undefined || tab.discarded) return 0
    const tabId = tab.id
    const probes = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: claim, args: [RETIRE] }).catch(() => [])
    const documentIds = probes.flatMap((p) => (p.result === true && p.documentId ? [p.documentId] : []))
    if (!documentIds.length) return 0
    // An error page, a frame that went meanwhile: nothing to inject into.
    const injected = await chrome.scripting.executeScript({ target: { tabId, documentIds }, files: ["content.js"] }).catch(() => [])
    return injected.length
  }))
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