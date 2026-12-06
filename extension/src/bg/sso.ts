// Manual provider sign-ins: remember only the provider and account, then let
// Saver's confirmed-outcome and per-site turn rules decide whether to offer a link.
import { initiatesSso, isChooserPage, isSignInPage, listAtProvider, pageAccountOf, providerForPage, returnsTo, savedAtProvider, secure, type Provider } from "../signin"
import type { Account } from "../protocol"
import type { VaultBackend } from "./backend"
import { targetFor } from "./frames"
import type { ProviderChain } from "./provider-chain"
import type { Saver } from "./save"
import { siteOfUrl, userNavigation } from "./flow"
import { ownsProviderSite } from "./site"

export const SSO_TTL_MS = 3 * 60_000
interface ChildLink {
  opener: number
  openerSite?: string
  entrySite?: string
  returnedSite?: string
}
interface SsoAttempt {
  provider: Provider
  providerVisitedAt: number
  urls: string[]
  account?: string
  link?: ChildLink
}

/** No page text, cookies or tokens; a name is accepted only on a verified provider sign-in page. */
export class ManualSso {
  private attempts = new Map<number, SsoAttempt>()
  private openers = new Map<number, ChildLink>()
  private sites = new Map<number, string>()
  constructor(private host: VaultBackend, private providers: Pick<ProviderChain, "active">, private saver: Saver, private now = Date.now) {
    host.onChange((status) => {
      if (status.state !== "ready") { this.attempts.clear(); this.openers.clear(); this.sites.clear() }
    })
  }

  private rememberSite(tabId: number, url: string | undefined): string | null {
    const site = siteOfUrl(url)
    if (!site) return null
    this.sites.delete(tabId)
    if (this.sites.size >= 100) this.sites.delete(this.sites.keys().next().value!)
    this.sites.set(tabId, site)
    return site
  }

  private fitsSite(a: SsoAttempt, site: string, link = a.link): boolean {
    if (ownsProviderSite(a.provider, site)) return false
    if (link && ((link.openerSite && link.openerSite !== site) || (link.entrySite && link.entrySite !== site) || (link.returnedSite && link.returnedSite !== site))) return false
    if (a.urls.some((u) => returnsTo(a.provider, u, site) === "foreign")) return false
    return link?.returnedSite === site || a.urls.some((u) => initiatesSso(a.provider, u, site))
  }

  navigated(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }) {
    if (d.frameId !== 0) return
    if (userNavigation(d)) this.forgetTab(d.tabId)
    if (!d.url || d.url.startsWith("about:")) return
    const pageSite = this.rememberSite(d.tabId, d.url)
    if (this.host.status.state !== "ready" || this.providers.active(d.tabId)) { this.attempts.delete(d.tabId); this.openers.delete(d.tabId); return }
    const p = providerForPage(d.url)
    const signIn = !!p && isSignInPage(p, d.url)
    const link = this.openers.get(d.tabId)
    if (!signIn) {
      const prev = this.current(d.tabId)
      if (!prev) {
        if (link) {
          if (!pageSite || (link.openerSite && pageSite !== link.openerSite) || (link.entrySite && link.entrySite !== pageSite)) this.openers.delete(d.tabId)
          else link.entrySite = pageSite
        }
        return
      }
      if (!pageSite || savedAtProvider(prev.provider, d.url) || ownsProviderSite(prev.provider, pageSite)) {
        this.attempts.delete(d.tabId)
        this.openers.delete(d.tabId)
        return
      }
      if (link) {
        if ((link.openerSite && pageSite !== link.openerSite) || (link.entrySite && pageSite !== link.entrySite)) this.openers.delete(d.tabId)
        else link.returnedSite = pageSite
      }
      return
    }
    if (link?.openerSite && !initiatesSso(p, d.url, link.openerSite)) this.openers.delete(d.tabId)
    const previous = this.current(d.tabId)
    if (previous?.provider.id === p.id) {
      if (previous.urls.length < 8 && !previous.urls.includes(d.url)) previous.urls.push(d.url)
      return
    }
    if (this.attempts.size >= 100) this.attempts.delete(this.attempts.keys().next().value!)
    this.attempts.set(d.tabId, { provider: p, providerVisitedAt: this.now(), urls: [d.url] })
  }

  opened(d: { sourceTabId: number; tabId: number; url: string }) {
    if (this.providers.active(d.sourceTabId)) return
    const openerSite = this.sites.get(d.sourceTabId)
    if (d.url && !d.url.startsWith("about:")) {
      const p = providerForPage(d.url)
      const signIn = !!p && isSignInPage(p, d.url)
      if (!signIn) {
        const entrySite = siteOfUrl(d.url)
        if (!entrySite || (openerSite && entrySite !== openerSite)) return
      } else if (openerSite && !initiatesSso(p, d.url, openerSite)) return
    }
    if (this.openers.size >= 100) this.openers.delete(this.openers.keys().next().value!)
    this.openers.set(d.tabId, { opener: d.sourceTabId, openerSite })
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
    const site = this.rememberSite(target.tabId, sender.url ?? target.origin)
    if (!site) return
    const own = this.current(target.tabId)
    if (own && (savedAtProvider(own.provider, target.origin) || !this.fitsSite(own, site))) this.attempts.delete(target.tabId)
    const source = this.current(target.tabId)
      ? target.tabId
      : [...this.openers].find(([child, link]) => {
          const c = !this.providers.active(child) ? this.current(child) : undefined
          return link.opener === target.tabId && !!c && !savedAtProvider(c.provider, target.origin) && this.fitsSite(c, site, link)
        })?.[0]
    if (source === undefined || this.providers.active(source)) return
    const a = this.current(source)
    if (!a) return
    const active = () => (this.current(source) === a || this.current(target.tabId) === a) && !this.providers.active(source) && !this.providers.active(target.tabId)
    const found = await listAtProvider(a.provider, async (origin) => (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? [])
    if (!active()) return
    const matches = found.filter((account) => !a.account || account.username?.trim().toLowerCase() === a.account.trim().toLowerCase())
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
    this.sites.delete(tabId)
    for (const [child, link] of this.openers) if (link.opener === tabId) {
      this.openers.delete(child)
      this.attempts.delete(child)
    }
  }

  /** OAuth popups often close before their opener settles. Keep their bounded attempt on the opener. */
  closed(tabId: number) {
    const link = this.openers.get(tabId)
    const a = this.current(tabId)
    const site = link?.openerSite ?? link?.entrySite ?? link?.returnedSite
    const plausible = !!link && !!a && (site ? this.fitsSite(a, site, link) : a.urls.some((u) => initiatesSso(a.provider, u)))
    if (plausible && !this.providers.active(tabId) && !this.providers.active(link.opener)) {
      a.link = link
      this.attempts.set(link.opener, a)
    }
    this.forgetTab(tabId)
  }
}
