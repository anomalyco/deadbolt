// One token, one extension frame, one ceremony. Reuses the menu's closed-shadow
// surface; losing that surface hands the still-live ceremony to the toolbar.
import type { MenuLoadReply, PasskeyChoice, PasskeyPrompt, PasskeyReply } from "../messages"
import { fromExtensionPage, menuFrameOf, newToken, sendToFrame, type FrameTarget } from "./frames"

interface Surface {
  token: string
  owner: FrameTarget
  prompt: PasskeyPrompt
  menu?: string
  fallback: () => void
}
export class CeremonySurface {
  private surfaces = new Map<string, Surface>()
  constructor(private choose: (tabId: number, id: string, choice: PasskeyChoice) => Promise<PasskeyReply>) {}

  owns(token: string) { return this.surfaces.has(token) }

  async open(owner: FrameTarget, prompt: PasskeyPrompt, fallback: () => void) {
    if (owner.frameId !== 0) return fallback()
    const s: Surface = { token: newToken(), owner, prompt, fallback }
    this.surfaces.set(s.token, s)
    const opened = await sendToFrame<boolean>(owner, { type: "db:passkey-surface", token: s.token }).catch(() => false)
    if (!opened && this.surfaces.get(s.token) === s) {
      this.surfaces.delete(s.token)
      fallback()
    }
  }

  async load(token: string, sender: chrome.runtime.MessageSender, parent: string): Promise<MenuLoadReply | null> {
    const s = this.surfaces.get(token)
    if (!s || !await menuFrameOf(sender, s.owner, parent) || this.surfaces.get(token) !== s) return null
    if (s.menu && s.menu !== sender.documentId) return null
    s.menu = sender.documentId
    return { kind: "passkey", prompt: s.prompt }
  }

  private bound(token: string, sender: chrome.runtime.MessageSender) {
    const s = this.surfaces.get(token)
    return s && s.menu && s.menu === sender.documentId && sender.tab?.id === s.owner.tabId && fromExtensionPage(sender, "menu.html") ? s : null
  }

  async answer(token: string, sender: chrome.runtime.MessageSender, choice: PasskeyChoice) {
    const s = this.bound(token, sender)
    return s ? this.choose(s.owner.tabId, s.prompt.id, choice) : { ok: false }
  }

  resize(token: string, sender: chrome.runtime.MessageSender, height: number) {
    const s = this.bound(token, sender)
    if (!s || !Number.isFinite(height)) return false
    void sendToFrame(s.owner, { type: "db:resize-menu", token, height: Math.min(600, Math.max(80, height)), width: 400 })
    return true
  }

  closed(token: string, sender: chrome.runtime.MessageSender, dismissed: boolean) {
    const s = this.surfaces.get(token)
    if (!s || sender.id !== chrome.runtime.id || sender.documentId !== s.owner.documentId || sender.tab?.id !== s.owner.tabId) return false
    this.surfaces.delete(token)
    if (dismissed) void this.choose(s.owner.tabId, s.prompt.id, { action: "cancel" })
    else s.fallback()
    return true
  }

  end(id: string) {
    for (const [token, s] of this.surfaces) if (s.prompt.id === id) {
      this.surfaces.delete(token)
      void sendToFrame(s.owner, { type: "db:close-menu", token })
    }
  }
}
