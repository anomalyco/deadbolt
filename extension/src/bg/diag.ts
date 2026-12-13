// Diagnostics never go through VaultBackend.send: it connects on demand,
// awaits a reply and can start the daemon. The ring contains only what
// could go on the wire, even in a standalone build or with no native port.
import { DIAG_EVENTS, DIAG_KINDS, DIAG_REASONS, DIAG_ROLES, DIAG_SURFACES, type Diagnostic, type DiagEvent, type DiagReason, type DiagSurface, type Notice } from "../protocol"
import { HostError } from "./backend"

const ROUTES = new Set(["login", "signin", "signup", "reset", "resetpassword.aspx", "change-password"])

function locationHint(raw?: string): Pick<Diagnostic, "origin" | "path_hint"> {
  if (!raw || raw.length > 8192 || /[\u0000-\u001f\u007f]/.test(raw)) return {}
  const url = new URL(raw)
  if (!/^https?:$/.test(url.protocol) || url.origin.length > 256) return {}
  // Even short segments may be names or codes. Never pass unknown text.
  const parts = url.pathname.split("/").filter(Boolean).slice(0, 4).map(s => ROUTES.has(s) ? s : ":id")
  return { origin: url.origin, ...(parts.length ? { path_hint: "/" + parts.join("/") } : {}) }
}

export function failure(err: unknown): DiagReason {
  try {
    if (err instanceof HostError && DIAG_REASONS.includes(err.code)) return err.code
    if (err instanceof TypeError) return "type_error"
    if (err instanceof RangeError) return "range_error"
    if (err instanceof ReferenceError) return "reference_error"
    if (err instanceof SyntaxError) return "syntax_error"
  } catch { /* A rejection can be any object, including a revoked proxy. */ }
  return "worker_error"
}

type Facts = Partial<Pick<Diagnostic, "roles" | "kind" | "line">>
export class Diagnostics {
  private ring: { at: number; data: Diagnostic }[] = []
  private tokens = 32
  private last = 0
  constructor(public post?: (notice: Notice) => void, private now = () => performance.now()) {}

  recent() {
    return structuredClone(this.ring)
  }

  reset() {
    this.ring = []
    this.tokens = 32
    this.last = 0
  }

  record(event: DiagEvent, surface: DiagSurface, reason: DiagReason, url?: string, facts?: Facts) {
    try {
      const now = this.now()
      this.tokens = Math.min(32, this.tokens + Math.max(0, now - this.last) / 250)
      this.last = now
      if (this.tokens < 1) return
      this.tokens--
      if (!DIAG_EVENTS.includes(event) || !DIAG_SURFACES.includes(surface) || !DIAG_REASONS.includes(reason)) return
      const roles = Array.isArray(facts?.roles) ? facts.roles.slice(0, 8).filter(role => DIAG_ROLES.includes(role)) : []
      const data: Diagnostic = { event, surface, reason, roles, ...locationHint(url) }
      if (facts?.kind && DIAG_KINDS.includes(facts.kind)) data.kind = facts.kind
      if (facts?.line && Number.isInteger(facts.line) && facts.line > 0 && facts.line <= 100_000) data.line = facts.line
      if (this.ring.length === 100) this.ring.shift()
      this.ring.push({ at: Date.now(), data })
      this.post?.({ type: "diag", data })
    } catch { /* A bad URL or closed port must never affect the action. */ }
  }
}

export const diagnostics = new Diagnostics()
export const diag = diagnostics.record.bind(diagnostics)
