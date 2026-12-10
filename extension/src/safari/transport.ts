// Thin native messaging transport for Safari on iOS/iPadOS.
//
// On iOS there is no persistent native port (connectNative is macOS-only).
// Every request goes through browser.runtime.sendNativeMessage to
// DeadboltSafari.appex's SafariWebExtensionHandler, which runs Face ID and
// opens DeadboltViewer.xcframework per request.

import {
  parseNativeReply,
  SAFARI_NATIVE_APP,
  type SafariErrorCode,
  type SafariNativeReply,
  type SafariNativeRequest,
} from "./protocol"

/** Face ID prompts wait on the user; allow 90 seconds before timing out. */
const NATIVE_TIMEOUT_MS = 90_000

export class SafariNativeError extends Error {
  constructor(
    readonly code: SafariErrorCode,
    message: string,
  ) {
    super(message)
  }
}

type BrowserGlobal = {
  browser?: {
    runtime?: {
      sendNativeMessage?: (appId: string, message: unknown) => Promise<unknown>
    }
  }
}

function sendRaw(message: SafariNativeRequest): Promise<unknown> {
  const browserApi = (globalThis as unknown as BrowserGlobal).browser?.runtime?.sendNativeMessage
  if (typeof browserApi === "function") {
    return browserApi(SAFARI_NATIVE_APP, message)
  }
  const chromeApi = chrome?.runtime?.sendNativeMessage
  if (typeof chromeApi !== "function") {
    return Promise.reject(new SafariNativeError("failed", "Safari native messaging is unavailable."))
  }
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = chromeApi(SAFARI_NATIVE_APP, message, (reply: unknown) => {
        const err = chrome.runtime.lastError
        if (err) reject(new SafariNativeError("failed", err.message ?? "Native messaging failed."))
        else resolve(reply)
      }) as unknown as Promise<unknown> | undefined
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject)
      }
    } catch (err) {
      reject(err)
    }
  })
}

export async function sendNative<T extends SafariNativeRequest["type"]>(
  request: Extract<SafariNativeRequest, { type: T }>,
): Promise<Extract<SafariNativeReply, { type: T }>> {
  let timer: ReturnType<typeof setTimeout> | undefined
  let raw: unknown
  try {
    raw = await Promise.race([
      sendRaw(request),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new SafariNativeError("failed", "Deadbolt didn't answer in time.")),
          NATIVE_TIMEOUT_MS,
        )
      }),
    ])
  } catch (err) {
    if (err instanceof SafariNativeError) throw err
    const msg = err instanceof Error ? err.message : String(err)
    throw new SafariNativeError("failed", msg || "Couldn't reach Deadbolt.")
  } finally {
    clearTimeout(timer)
  }

  const reply = parseNativeReply(raw)
  if (!reply) {
    throw new SafariNativeError("failed", "Deadbolt returned an unexpected reply.")
  }
  if (reply.type === "error") {
    throw new SafariNativeError(reply.code, reply.message)
  }
  if (reply.type !== request.type) {
    throw new SafariNativeError("failed", `Expected ${request.type} reply, got ${reply.type}.`)
  }
  return reply as Extract<SafariNativeReply, { type: T }>
}
