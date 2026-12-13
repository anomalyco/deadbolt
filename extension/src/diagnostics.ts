// Isolated worlds report only structural facts. Browser-supplied sender
// information, never the message, determines the site in the worker.
import type { DiagReason } from "./protocol"
import { failure } from "./bg/diag"

export type DiagnosticMessage =
  | { type: "db:diag"; event: "content_error"; reason: DiagReason; line?: number }
  | { type: "db:diag"; event: "pick_refused" | "menu_failed"; reason: "settling" | "obscured" | "failed"; corner: boolean }

let next = 0
export function reportDiagnostic(message: DiagnosticMessage) {
  try {
    const now = performance.now()
    if (now < next) return
    next = now + 250
    void chrome.runtime.sendMessage(message).catch(() => {})
  } catch { /* The extension may have been reloaded. */ }
}

/** Never inspect a message or stack: even native errors quote input values.
 * The surface identifies the bundle, so only its own line number is needed. */
export function watchErrors(file: "content.js" | "background.js", report: (reason: DiagReason, line?: number) => void, options?: AddEventListenerOptions) {
  globalThis.addEventListener("error", (e: ErrorEvent) => {
    try {
      if (e.isTrusted && e.filename === chrome.runtime.getURL(file)) report(failure(e.error), e.lineno)
    } catch { /* retired */ }
  }, options)
  globalThis.addEventListener("unhandledrejection", (e: PromiseRejectionEvent) => {
    if (!e.isTrusted) return
    const reason = failure(e.reason)
    report(reason === "worker_error" ? "rejection" : reason)
  }, options)
}
