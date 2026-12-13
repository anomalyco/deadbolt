// Safari content script for Deadbolt on iOS/iPadOS.
//
// Reuses Deadbolt's form detector (content/detect.ts) and framework-aware
// visibility-checked fill engine (content/fill.ts) directly. Never calls
// native messaging and never talks to the page about credentials.

import { scanPage } from "../content/detect"
import { fillable, fillFields, rendered } from "../content/fill"
import type { FieldRole } from "../messages"
import {
  isExpectedTopOrigin,
  type SafariContentFillReply,
  type SafariProbeReply,
  type SafariToContent,
} from "./protocol"

const LOGIN_ROLES = new Set<FieldRole>(["username", "email", "phone", "password", "otp"])

function loginFields() {
  const scan = scanPage()
  return scan.fields.filter((f) => LOGIN_ROLES.has(f.role))
}

function handleProbe(): SafariProbeReply {
  const fields = loginFields().filter((f) => rendered(f.el))
  const roles = [...new Set(fields.map((f) => f.role))]
  return { hasForm: roles.length > 0, roles }
}

async function handleFill(message: Extract<SafariToContent, { type: "db-safari:fill" }>): Promise<SafariContentFillReply> {
  const fields = loginFields()
  if (!fields.length) {
    return { ok: false, filled: [], reason: "No login form found on this page." }
  }
  const result = await fillFields(fields, message.values, fillable)
  if (result.filled.length === 0) {
    if (result.tooLong) {
      return {
        ok: false,
        filled: [],
        reason: `Field accepts at most ${result.tooLong.maxLength} characters.`,
      }
    }
    return { ok: false, filled: [], reason: "The login fields aren't visible right now." }
  }
  return { ok: true, filled: result.filled }
}

// On-demand scripting.executeScript may run content.js more than once in the
// same document if the popup is reopened; keep listener registration idempotent.
const LOADED_KEY = "__deadboltSafariContentLoaded"
const isolatedGlobal = globalThis as Record<string, unknown>

if (!isolatedGlobal[LOADED_KEY]) {
  isolatedGlobal[LOADED_KEY] = true
  chrome.runtime.onMessage.addListener((message: SafariToContent, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return
    if (!message || typeof message.type !== "string" || !message.type.startsWith("db-safari:")) return
    if (message.type === "db-safari:probe") {
      if (!isExpectedTopOrigin(window.origin, message.expectedOrigin, window === window.top)) {
        respond(null)
        return
      }
      respond(handleProbe())
      return
    }
    if (message.type === "db-safari:fill") {
      if (!isExpectedTopOrigin(window.origin, message.expectedOrigin, window === window.top)) {
        respond({ ok: false, filled: [], reason: "Page origin does not match." } satisfies SafariContentFillReply)
        return
      }
      handleFill(message).then(
        (reply) => respond(reply),
        () => respond({ ok: false, filled: [], reason: "Couldn't fill this form." } satisfies SafariContentFillReply),
      )
      return true
    }
  })
}
