// Safari MV3 service worker for Deadbolt on iOS/iPadOS.
//
// Orchestrates lookup_site and fill between popup.ts, DeadboltSafari.appex
// (SafariWebExtensionHandler via sendNativeMessage), and content.ts.
//
// Security invariants:
// - The page origin ALWAYS comes from browser APIs (tabs.get via activeTab),
//   never from page content or popup claims.
// - Fills are restricted to the top frame (frameId 0): Safari lacks full
//   ancestor-iframe visibility/sandbox verification (boxesInTop), so subframes
//   are never probed or filled.
// - content.js is injected on demand via scripting.executeScript into frame 0
//   only after the user opens the popup (no permanent host permissions or
//   static content scripts).
// - Probe and fill carry expectedOrigin so content.ts refuses opaque ("null")
//   or mismatched origins.
// - Only fields actually present on the probed form are requested from native.
// - Secrets never return to the popup and never touch extension storage.
// - Before delivering filled secrets, the target frame's origin is re-verified
//   against the lookup origin without re-injecting content.js.

import { fillableOrigin, siteOf } from "../bg/site"
import { IDENTIFIER_ROLES, type FieldRole, type FillValues } from "../messages"
import {
  isSafariRef,
  type SafariContentFillReply,
  type SafariPopupFillReply,
  type SafariPopupLoadReply,
  type SafariProbeReply,
  type SafariToBackground,
  type SafariToContent,
  type SafariWantField,
} from "./protocol"
import { SafariNativeError, sendNative } from "./transport"

interface ResolvedFrame {
  tabId: number
  frameId: number
  url: URL
  origin: string
}

function fromPopup(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id || !sender.url) return false
  if (!sender.url.startsWith("safari-web-extension://") && !sender.url.startsWith("chrome-extension://")) {
    return false
  }
  try {
    return new URL(sender.url).pathname === "/popup.html"
  } catch {
    return false
  }
}

function parseWebUrl(raw: string | undefined): URL | null {
  if (!raw) return null
  try {
    const url = new URL(raw)
    return url.protocol === "https:" || url.protocol === "http:" ? url : null
  } catch {
    return null
  }
}

/** Resolves a tab's top frame from browser APIs only (never page content). */
async function resolveTopFrame(tabId: number): Promise<{ frame: ResolvedFrame | null; url: URL | null }> {
  const tab = await chrome.tabs.get(tabId).catch(() => null)
  const url = parseWebUrl(tab?.url)
  if (!url) return { frame: null, url: null }
  if (!fillableOrigin(url)) return { frame: null, url }
  return {
    frame: {
      tabId,
      frameId: 0,
      url,
      origin: url.origin,
    },
    url,
  }
}

function sendToFrame<T>(frame: ResolvedFrame, message: SafariToContent): Promise<T | null> {
  return chrome.tabs.sendMessage(frame.tabId, message, { frameId: frame.frameId }).then(
    (reply) => (reply ?? null) as T | null,
    () => null,
  )
}

/** Re-verifies that the target top frame still hosts the same fillable origin. */
async function frameStillMatches(target: ResolvedFrame): Promise<boolean> {
  if (target.frameId !== 0) return false
  const tab = await chrome.tabs.get(target.tabId).catch(() => null)
  const current = parseWebUrl(tab?.url)
  return !!current && fillableOrigin(current) && current.origin === target.origin
}

async function injectContentScript(frame: ResolvedFrame): Promise<boolean> {
  const execute = chrome.scripting?.executeScript
  if (typeof execute !== "function") return false
  try {
    await execute({
      target: { tabId: frame.tabId, frameIds: [frame.frameId] },
      files: ["content.js"],
    })
    return true
  } catch {
    return false
  }
}

async function probeTab(
  top: ResolvedFrame,
): Promise<{ target: ResolvedFrame | null; roles: FieldRole[]; reachable: boolean }> {
  const probeMsg: SafariToContent = {
    type: "db-safari:probe",
    expectedOrigin: top.origin,
  }
  let reply = await sendToFrame<SafariProbeReply>(top, probeMsg)
  if (!reply && (await injectContentScript(top))) {
    reply = await sendToFrame<SafariProbeReply>(top, probeMsg)
  }
  if (!reply) return { target: null, roles: [], reachable: false }
  return {
    target: reply.hasForm ? top : null,
    roles: reply.hasForm ? reply.roles : [],
    reachable: true,
  }
}

/** Least-privilege list of fields to request from DeadboltViewer for the probed form. */
function wantForRoles(roles: FieldRole[]): SafariWantField[] {
  const want: SafariWantField[] = []
  if (roles.some((r) => IDENTIFIER_ROLES.includes(r))) want.push("username")
  if (roles.includes("password")) want.push("password")
  if (roles.includes("otp")) want.push("totp")
  return want
}

async function handlePopupLoad(tabId: number): Promise<SafariPopupLoadReply> {
  const { frame: top, url } = await resolveTopFrame(tabId)
  if (!top) {
    if (!url) {
      return {
        state: "unfillable",
        reason: "Allow Deadbolt on this website in Safari, or open a webpage to fill logins.",
      }
    }
    return {
      state: "unfillable",
      site: siteOf(url.hostname) ?? url.hostname,
      reason: "Deadbolt only fills logins on HTTPS websites.",
    }
  }

  const probe = await probeTab(top)
  const site = siteOf(top.url.hostname) ?? top.url.hostname
  try {
    const reply = await sendNative({ type: "lookup_site", origin: top.origin })
    return {
      state: "ready",
      origin: top.origin,
      site: reply.site || site,
      accounts: reply.accounts,
      hasForm: probe.target !== null,
      reachable: probe.reachable,
    }
  } catch (err) {
    if (err instanceof SafariNativeError) {
      return { state: "error", origin: top.origin, site, code: err.code, message: err.message }
    }
    return { state: "error", origin: top.origin, site, code: "failed", message: "Couldn't load logins from Deadbolt." }
  }
}

async function handlePopupFill(
  tabId: number,
  ref: string,
  expectedOrigin: string,
): Promise<SafariPopupFillReply> {
  if (!isSafariRef(ref)) {
    return { ok: false, code: "bad_request", message: "Invalid login reference." }
  }
  const { frame: top } = await resolveTopFrame(tabId)
  if (!top || top.origin !== expectedOrigin) {
    return { ok: false, code: "domain_mismatch", message: "This page changed. Open Deadbolt again." }
  }

  const probe = await probeTab(top)
  if (!probe.reachable) {
    return {
      ok: false,
      code: "failed",
      message: "Reload this page or allow Deadbolt access in Safari to fill.",
    }
  }
  const want = wantForRoles(probe.roles)
  if (!probe.target || want.length === 0) {
    return { ok: false, code: "not_found", message: "No login form found on this page." }
  }
  const target = probe.target

  let secrets: { username?: string; password?: string; totp?: string }
  try {
    secrets = await sendNative({
      type: "fill",
      origin: target.origin,
      ref,
      want,
    })
  } catch (err) {
    if (err instanceof SafariNativeError) {
      return { ok: false, code: err.code, message: err.message }
    }
    return { ok: false, code: "failed", message: "Couldn't read that login from Deadbolt." }
  }

  if (!(await frameStillMatches(target))) {
    return { ok: false, code: "domain_mismatch", message: "The page navigated away before Deadbolt filled it." }
  }

  const values: FillValues = {
    ...(secrets.username !== undefined ? { username: secrets.username } : {}),
    ...(secrets.password !== undefined ? { password: secrets.password } : {}),
    ...(secrets.totp !== undefined ? { totp: secrets.totp } : {}),
  }
  const reply = await sendToFrame<SafariContentFillReply>(target, {
    type: "db-safari:fill",
    expectedOrigin: target.origin,
    values,
  })
  if (!reply) {
    return { ok: false, code: "failed", message: "Couldn't reach the login form on this page." }
  }
  if (!reply.ok || reply.filled.length === 0) {
    return { ok: false, code: "failed", message: reply.reason ?? "No visible login fields could be filled." }
  }
  return { ok: true, filled: reply.filled }
}

chrome.runtime.onMessage.addListener((message: SafariToBackground, sender, respond) => {
  if (!message || typeof message.type !== "string" || !message.type.startsWith("db-safari:")) return
  if (!fromPopup(sender)) {
    respond(null)
    return
  }
  const run = async () => {
    switch (message.type) {
      case "db-safari:popup-load":
        return handlePopupLoad(message.tabId)
      case "db-safari:popup-fill":
        return handlePopupFill(message.tabId, message.ref, message.expectedOrigin)
      default:
        return null
    }
  }
  run().then(
    (reply) => respond(reply),
    () => respond(null),
  )
  return true
})
