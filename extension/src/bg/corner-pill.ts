// Tracks the single active corner-offer pill per tab so multi-step automatic
// sign-ins keep one quiet pill alive, skip redundant step notice pills, and
// finish with a single green check when the flow completes.

import type { FlowState } from "../messages"
import { sendToFrame, topTarget, type FrameTarget } from "./frames"

interface Entry {
  documentId: string
  token: string
}

export class CornerPills {
  private entries = new Map<number, Entry>()

  set(tabId: number, documentId: string, token: string) {
    this.entries.set(tabId, { documentId, token })
  }

  clear(tabId: number, token?: string) {
    const cur = this.entries.get(tabId)
    if (cur && (token === undefined || cur.token === token)) this.entries.delete(tabId)
  }

  clearAll() {
    this.entries.clear()
  }

  /** Token of the active corner pill in `top`, or null if none belongs to this document. */
  of(top: Pick<FrameTarget, "tabId" | "frameId" | "documentId">): string | null {
    if (top.frameId !== 0) return null
    const cur = this.entries.get(top.tabId)
    return cur && cur.documentId === top.documentId ? cur.token : null
  }

  /** Whether `tabId` currently holds a corner pill in its active top document. */
  async activeIn(tabId: number): Promise<boolean> {
    if (!this.entries.has(tabId)) return false
    const { target: top } = await topTarget(tabId)
    return !!top && this.of(top) !== null
  }

  /** Notifies the tab's corner pill of flow progress; clears the entry on terminal states. */
  async say(tabId: number, state: FlowState, message?: string, exceptToken?: string) {
    const cur = this.entries.get(tabId)
    if (!cur || (exceptToken && cur.token === exceptToken)) return
    if (state !== "step") this.entries.delete(tabId)
    const { target: top } = await topTarget(tabId)
    if (!top || top.documentId !== cur.documentId) return
    await sendToFrame(top, { type: "db:menu-flow", token: cur.token, state, ...(message ? { message } : {}) })
  }
}