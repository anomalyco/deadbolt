// Manual provider sign-ins: remember only the provider and account, then let
// Saver's confirmed-outcome and per-site turn rules decide whether to offer a link.
import { isChooserPage, isSignInPage, pageAccountOf, providerForPage, providerOrigins, savedAtProvider, secure, type Provider } from "../signin"
import type { Account } from "../protocol"
import type { VaultBackend } from "./backend"
import { targetFor } from "./frames"
import type { ProviderChain } from "./provider-chain"
import type { Saver } from "./save"
import { siteOfUrl, userNavigation } from "./flow"
import { siteOf } from "./site"

export const SSO_TTL_MS = 3 * 60_000
interface SsoAttempt {
  provider: Provider
  providerVisitedAt: number
  account?: string
}

/** No page text, cookies or tokens; a name is accepted only on a verified provider sign-in page. */
export class ManualSso {
  private attempts = new Map<number, SsoAttempt>()
  private openers = new Map<number, number>()
  constructor(private host: VaultBackend, private providers: Pick<ProviderChain, "active">, private saver: Saver, private now = Date.now) {
    host.onChange((status) => {
      if (status.state !== "ready") { this.attempts.clear(); this.openers.clear() }
    })
  }

  navigated(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }) {
    if (d.frameId !== 0) return
    if (userNavigation(d)) this.forgetTab(d.tabId)
    if (this.host.status.state !== "ready" || this.providers.active(d.tabId)) { this.attempts.delete(d.tabId); return }
    const p = providerForPage(d.url)
    if (!p || !isSignInPage(p, d.url)) return
    const previous = this.current(d.tabId)
    if (previous?.provider.id === p.id) return
    if (this.attempts.size >= 100) this.attempts.delete(this.attempts.keys().next().value!)
    this.attempts.set(d.tabId, { provider: p, providerVisitedAt: this.now() })
  }

  opened(d: { sourceTabId: number; tabId: number; url: string }) {
    if (this.providers.active(d.sourceTabId)) return
    if (this.openers.size >= 100) this.openers.delete(this.openers.keys().next().value!)
    this.openers.set(d.tabId, d.sourceTabId)
    this.navigated({ ...d, frameId: 0 })
  }

  private current(tabId: number): SsoAttempt | undefined {
    const a = this.attempts.get(tabId)
    if (a && this.now() - a.providerVisitedAt < SSO_TTL_MS) return a
    this.attempts.delete(tabId)
  }

  notedFill(tabId: number, origin: string, account: Account) {
    const a = this.current(tabId)
    if (a && providerForPage(origin)?.id === a.provider.id && account.urls.some((u) => savedAtProvider(a.provider, u)))
      a.account = pageAccountOf(account.username)
  }

  async notedAccount(sender: chrome.runtime.MessageSender, raw: unknown, chooser = true) {
    const account = pageAccountOf(raw)
    const target = await targetFor(sender)
    if (!account || !target || target.frameId !== 0 || !sender.url || this.host.status.state !== "ready") return
    const a = this.current(target.tabId)
    if (!a || !isSignInPage(a.provider, sender.url) || chooser && !isChooserPage(a.provider, sender.url)) return
    a.account = account
  }

  async notedCapture(sender: chrome.runtime.MessageSender, raw: { username?: unknown }) {
    await this.notedAccount(sender, raw.username, false)
  }

  async settled(sender: chrome.runtime.MessageSender) {
    const target = await targetFor(sender)
    if (!target || target.frameId !== 0 || !secure(new URL(target.origin)) || this.host.status.state !== "ready") return
    const pageProvider = sender.url && providerForPage(sender.url)
    if (pageProvider && isSignInPage(pageProvider, sender.url!)) return
    const source = this.current(target.tabId) ? target.tabId : [...this.openers].find(([child, opener]) => opener === target.tabId && this.current(child))?.[0]
    if (source === undefined || this.providers.active(source)) return
    const a = this.current(source)
    if (!a) return
    const site = siteOfUrl(target.origin)
    if (!site) return
    if (savedAtProvider(a.provider, target.origin) || [...a.provider.hosts, ...(a.provider.savedHosts ?? []), ...providerOrigins(a.provider)].some((h) => (siteOfUrl(h) ?? siteOf(h)) === site)) {
      if (this.current(source) === a) this.attempts.delete(source)
      if (this.current(target.tabId) === a) this.attempts.delete(target.tabId)
      return
    }
    const active = () => (this.current(source) === a || this.current(target.tabId) === a) && !this.providers.active(source) && !this.providers.active(target.tabId)
    const found = new Map<string, Account>()
    for (const origin of providerOrigins(a.provider)) {
      const list = await this.host.send({ type: "list", origin }).catch(() => null)
      for (const account of list?.accounts ?? []) {
        if (account.hasPassword && !account.signIn && account.username && account.urls.some((u) => savedAtProvider(a.provider, u))) found.set(account.ref, account)
      }
    }
    if (!active()) return
    const matches = [...found.values()].filter((account) => !a.account || account.username?.trim().toLowerCase() === a.account.trim().toLowerCase())
    const match = matches.length === 1 ? matches[0] : undefined
    const done = await this.saver.offerSignInLink(target, a.provider, match, active, sender.url)
    if (done) {
      if (this.current(source) === a) this.attempts.delete(source)
      if (this.current(target.tabId) === a) this.attempts.delete(target.tabId)
    }
  }

  forgetTab(tabId: number) {
    this.attempts.delete(tabId)
    this.openers.delete(tabId)
    for (const [child, opener] of this.openers) if (opener === tabId) {
      this.openers.delete(child)
      this.attempts.delete(child)
    }
  }

  /** OAuth popups often close before their opener settles. Keep their bounded attempt on the opener. */
  closed(tabId: number) {
    const opener = this.openers.get(tabId)
    const a = this.current(tabId)
    if (opener !== undefined && a && !this.providers.active(tabId) && !this.providers.active(opener)) this.attempts.set(opener, a)
    this.forgetTab(tabId)
  }
}
