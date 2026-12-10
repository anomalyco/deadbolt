// Manual provider sign-ins: remember only the provider, causal redirect
// context, and verified provider-page account, then let Saver's outcome and
// per-site turn rules decide whether to offer a link.
import {
  initiatesSso,
  isChooserPage,
  isGsiSignInPath,
  isProviderPage,
  isProviderTransit,
  isSignInPage,
  listAtProvider,
  pageAccountOf,
  provider as providerById,
  providerForPage,
  returnsTo,
  returnsToProviderSite,
  savedAtProvider,
  secure,
  type Provider,
} from "../signin"
import type { Account } from "../protocol"
import type { VaultBackend } from "./backend"
import { frameChain, sendToFrame, targetFor, topTarget, type FrameTarget } from "./frames"
import type { ProviderChain } from "./provider-chain"
import type { Saver } from "./save"
import { siteOfUrl, userNavigation } from "./flow"
import { ownsProviderSite, siteOf } from "./site"

export const SSO_TTL_MS = 3 * 60_000
const INTENT_TTL_MS = 30_000
const MAX_BROKERS = 2

interface ChildLink {
  opener: number
  openerSite?: string
  entrySite?: string
  returnedSite?: string
  brokerSites: Set<string>
  hadIntent?: boolean
}

interface RpIntent {
  site: string
  providerId: string
  at: number
}

interface TransitChain {
  rpSite: string
  brokers: Set<string>
  at: number
}

interface SsoAttempt {
  provider: Provider
  providerVisitedAt: number
  urls: string[]
  account?: string
  link?: ChildLink
  /** Relying-party site where a causal provider click or redirect chain started. */
  rpSite?: string
  /** Verified intermediate auth-broker / sibling sites observed on this flow's redirect chain. */
  brokerSites: Set<string>
  /** Created from an interactive Google Identity Services subframe step. */
  fromGsi?: boolean
}

const isRedirect = (d: { transitionQualifiers?: string[] }) =>
  !!d.transitionQualifiers?.some((q) => q === "server_redirect" || q === "client_redirect")

const ownsProviderHost = (p: Provider, host: string) => {
  const s = siteOf(host)
  return !!s && ownsProviderSite(p, s)
}

/** No page text, cookies or tokens; a name is accepted only on a verified provider sign-in page. */
export class ManualSso {
  private attempts = new Map<number, SsoAttempt>()
  private openers = new Map<number, ChildLink>()
  private sites = new Map<number, string>()
  private intents = new Map<number, RpIntent>()
  private transits = new Map<number, TransitChain>()

  constructor(private host: VaultBackend, private providers: Pick<ProviderChain, "active">, private saver: Saver, private now = Date.now) {
    host.onChange((status) => {
      if (status.state !== "ready" && status.state !== "connecting") {
        this.attempts.clear()
        this.openers.clear()
        this.sites.clear()
        this.intents.clear()
        this.transits.clear()
      }
    })
  }

  /**
   * True while the vault is ready, or while an MV3 service worker is still
   * finishing its initial `hello` handshake after waking on a navigation/click.
   * If `hello` resolves to locked/stopped/unavailable, `onChange` clears all state.
   */
  private canTrack(): boolean {
    const s = this.host.status.state
    return s === "ready" || s === "connecting"
  }

  private rememberSite(tabId: number, url: string | undefined): string | null {
    const site = siteOfUrl(url)
    if (!site) return null
    this.sites.delete(tabId)
    if (this.sites.size >= 100) this.sites.delete(this.sites.keys().next().value!)
    this.sites.set(tabId, site)
    return site
  }

  private freshIntent(tabId: number): RpIntent | undefined {
    const i = this.intents.get(tabId)
    if (i && this.now() - i.at < INTENT_TTL_MS) return i
    this.intents.delete(tabId)
  }

  private freshTransit(tabId: number): TransitChain | undefined {
    const t = this.transits.get(tabId)
    if (t && this.now() - t.at < INTENT_TTL_MS) return t
    this.transits.delete(tabId)
  }

  private addBroker(set: Set<string>, site: string) {
    if (set.size < MAX_BROKERS) set.add(site)
  }

  private fitsSite(a: SsoAttempt, site: string, link = a.link): boolean {
    if (ownsProviderSite(a.provider, site)) return false
    // A bare provider login wall returning to the provider's own site (e.g. github.com/login?return_to=/org/repo) is never third-party SSO.
    if (a.urls.some((u) => returnsToProviderSite(a.provider, u, ownsProviderHost))) return false

    const allowedBrokers = new Set<string>()
    if (a.rpSite === site || link?.openerSite === site) {
      for (const b of a.brokerSites) if (b !== site && !ownsProviderSite(a.provider, b)) allowedBrokers.add(b)
      if (link) {
        for (const b of link.brokerSites) if (b !== site && !ownsProviderSite(a.provider, b)) allowedBrokers.add(b)
      }
    }
    const brokers = allowedBrokers.size > 0 ? allowedBrokers : undefined

    if (link) {
      if (link.openerSite && link.openerSite !== site) return false
      if (link.entrySite && link.entrySite !== site && !allowedBrokers.has(link.entrySite)) return false
      if (link.returnedSite && link.returnedSite !== site && !allowedBrokers.has(link.returnedSite)) return false
    }

    if (a.fromGsi) return a.rpSite === site
    if (a.urls.some((u) => returnsTo(a.provider, u, site, undefined, 0, brokers) === "foreign")) return false
    return (
      link?.returnedSite === site ||
      (!!link?.returnedSite && allowedBrokers.has(link.returnedSite)) ||
      a.urls.some((u) => initiatesSso(a.provider, u, site, brokers))
    )
  }

  /**
   * Observes top-frame navigations before HTTP 302 redirects resolve so
   * redirect-only auth brokers (Auth0, Clerk, WorkOS, Supabase, Firebase) that
   * never commit a DOM document are still captured on outbound and return legs.
   */
  beforeNavigate(d: { tabId: number; frameId: number; url: string }) {
    if (d.frameId !== 0 || !d.url || d.url.startsWith("about:")) return
    if (!this.canTrack() || this.providers.active(d.tabId)) return
    const pageSite = siteOfUrl(d.url)
    if (!pageSite) return
    const p = providerForPage(d.url)
    if (p && (isSignInPage(p, d.url) || isProviderTransit(p, d.url))) return
    const prev = this.current(d.tabId)
    const link = this.openers.get(d.tabId)
    if (!prev) {
      // Outbound 302 broker hop: RP (with fresh provider click intent or active transit) -> broker -> provider.
      const prevSite = this.sites.get(d.tabId)
      const intent = this.freshIntent(d.tabId)
      const transit = this.freshTransit(d.tabId)
      const rpSite = transit?.rpSite ?? (intent && (!prevSite || intent.site === prevSite) ? intent.site : undefined)
      if (rpSite && pageSite !== rpSite) {
        const brokers = transit ? new Set(transit.brokers) : new Set<string>()
        this.addBroker(brokers, pageSite)
        this.transits.set(d.tabId, { rpSite, brokers, at: this.now() })
      }
      if (link?.openerSite && pageSite !== link.openerSite && link.hadIntent) {
        this.addBroker(link.brokerSites, pageSite)
      }
      return
    }
    // Return-leg 302 broker hop: provider -> broker callback (302) -> RP.
    if (savedAtProvider(prev.provider, d.url) || ownsProviderSite(prev.provider, pageSite)) return
    const targetRp = prev.rpSite ?? link?.openerSite
    if (targetRp && pageSite !== targetRp) {
      this.addBroker(prev.brokerSites, pageSite)
      if (link) this.addBroker(link.brokerSites, pageSite)
    }
  }

  /** Records a trusted click on a relying party's "Sign in with <provider>" control (provider id only). */
  async notedIntent(sender: chrome.runtime.MessageSender, rawProvider: unknown) {
    if (typeof rawProvider !== "string" || !rawProvider || !this.canTrack()) return
    const target = await targetFor(sender)
    if (!target || target.frameId !== 0) return
    const site = this.rememberSite(target.tabId, sender.url ?? target.origin)
    if (!site) return
    const p = providerById(rawProvider)
    if (!p.hosts.length && p.id !== "okta") return
    if (ownsProviderSite(p, site)) return
    this.intents.set(target.tabId, { site, providerId: p.id, at: this.now() })
    this.transits.delete(target.tabId)
  }

  navigated(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }) {
    if (!d.url || d.url.startsWith("about:")) return
    if (d.frameId !== 0) {
      this.subframeNavigated(d)
      return
    }
    const prevSite = this.sites.get(d.tabId)
    if (userNavigation(d)) this.forgetTab(d.tabId)
    const pageSite = this.rememberSite(d.tabId, d.url)
    if (!this.canTrack() || this.providers.active(d.tabId)) {
      this.attempts.delete(d.tabId)
      this.openers.delete(d.tabId)
      return
    }
    const p = providerForPage(d.url)
    const signIn = !!p && isSignInPage(p, d.url)
    const link = this.openers.get(d.tabId)

    if (!signIn) {
      const prev = this.current(d.tabId)
      if (!prev) {
        // Track an intermediate auth-broker hop (e.g. claude.ai -> auth.anthropic.com / auth0.com -> accounts.google.com).
        const intent = this.freshIntent(d.tabId)
        const transit = this.freshTransit(d.tabId)
        if (pageSite && prevSite && pageSite !== prevSite) {
          const rpSite = transit?.rpSite ?? (intent?.site === prevSite ? prevSite : isRedirect(d) ? prevSite : undefined)
          if (rpSite && pageSite !== rpSite) {
            const brokers = transit ? new Set(transit.brokers) : new Set<string>()
            this.addBroker(brokers, pageSite)
            this.transits.set(d.tabId, { rpSite, brokers, at: this.now() })
          }
        }
        if (link) {
          if (!pageSite) {
            this.openers.delete(d.tabId)
          } else if (link.openerSite && pageSite !== link.openerSite) {
            if (link.hadIntent || isRedirect(d)) this.addBroker(link.brokerSites, pageSite)
            else this.openers.delete(d.tabId)
          } else if (!link.entrySite) {
            link.entrySite = pageSite
          }
        }
        return
      }
      // Intermediate Google cookie/session hops on accounts.google.com keep the attempt alive.
      if (isProviderTransit(prev.provider, d.url)) return
      if (!pageSite || savedAtProvider(prev.provider, d.url) || ownsProviderSite(prev.provider, pageSite)) {
        this.attempts.delete(d.tabId)
        this.openers.delete(d.tabId)
        return
      }
      // Track a return-leg auth broker hop (provider -> broker -> rpSite).
      const targetRp = prev.rpSite ?? link?.openerSite
      if (targetRp && pageSite !== targetRp) {
        this.addBroker(prev.brokerSites, pageSite)
        if (link) this.addBroker(link.brokerSites, pageSite)
      }
      if (link) {
        if (link.openerSite && pageSite !== link.openerSite && !link.brokerSites.has(pageSite)) {
          this.openers.delete(d.tabId)
        } else {
          link.returnedSite = pageSite
        }
      }
      return
    }

    const intent = this.freshIntent(d.tabId)
    const transit = this.freshTransit(d.tabId)
    const rpSite =
      link?.openerSite ??
      transit?.rpSite ??
      (intent ? intent.site : prevSite && !ownsProviderSite(p, prevSite) ? prevSite : undefined)

    const brokerSites = new Set<string>()
    if (transit) for (const b of transit.brokers) if (!ownsProviderSite(p, b)) this.addBroker(brokerSites, b)
    if (link) for (const b of link.brokerSites) if (!ownsProviderSite(p, b)) this.addBroker(brokerSites, b)

    if (link?.openerSite && returnsToProviderSite(p, d.url, ownsProviderHost)) this.openers.delete(d.tabId)
    else if (link?.openerSite && !link.hadIntent && !brokerSites.size && !initiatesSso(p, d.url, link.openerSite)) this.openers.delete(d.tabId)

    const previous = this.current(d.tabId)
    if (previous?.provider.id === p.id) {
      previous.providerVisitedAt = this.now()
      if (previous.urls.length < 8 && !previous.urls.includes(d.url)) previous.urls.push(d.url)
      for (const b of brokerSites) this.addBroker(previous.brokerSites, b)
      if (!previous.rpSite && rpSite) previous.rpSite = rpSite
      return
    }
    if (this.attempts.size >= 100) this.attempts.delete(this.attempts.keys().next().value!)
    this.attempts.set(d.tabId, {
      provider: p,
      providerVisitedAt: this.now(),
      urls: [d.url],
      ...(rpSite ? { rpSite } : {}),
      brokerSites,
    })
  }

  /** Interactive Google Identity Services subframe sign-in (One Tap / GIS select/transform/fedcm). */
  private subframeNavigated(d: { tabId: number; frameId: number; url: string }) {
    if (!this.canTrack() || this.providers.active(d.tabId)) return
    if (!isGsiSignInPath(d.url)) return
    const rpSite = this.sites.get(d.tabId)
    const google = providerById("google")
    if (!rpSite || ownsProviderSite(google, rpSite)) return
    const previous = this.current(d.tabId)
    if (previous?.provider.id === "google") {
      previous.providerVisitedAt = this.now()
      if (previous.urls.length < 8 && !previous.urls.includes(d.url)) previous.urls.push(d.url)
      return
    }
    if (this.attempts.size >= 100) this.attempts.delete(this.attempts.keys().next().value!)
    this.attempts.set(d.tabId, {
      provider: google,
      providerVisitedAt: this.now(),
      urls: [d.url],
      rpSite,
      brokerSites: new Set(),
      fromGsi: true,
    })
  }

  opened(d: { sourceTabId: number; tabId: number; url: string }) {
    if (this.providers.active(d.sourceTabId)) return
    const openerSite = this.sites.get(d.sourceTabId)
    const intent = this.freshIntent(d.sourceTabId)
    const hadIntent = !!intent && (!openerSite || intent.site === openerSite)
    const brokerSites = new Set<string>()
    if (d.url && !d.url.startsWith("about:")) {
      const p = providerForPage(d.url)
      const signIn = !!p && isSignInPage(p, d.url)
      if (!signIn) {
        const entrySite = siteOfUrl(d.url)
        if (!entrySite) return
        if (openerSite && entrySite !== openerSite) {
          if (!hadIntent) return
          this.addBroker(brokerSites, entrySite)
        }
      } else if (openerSite) {
        if (returnsToProviderSite(p, d.url, ownsProviderHost)) return
        if (!hadIntent && !initiatesSso(p, d.url, openerSite)) return
      }
    }
    if (this.openers.size >= 100) this.openers.delete(this.openers.keys().next().value!)
    this.openers.set(d.tabId, { opener: d.sourceTabId, openerSite, brokerSites, hadIntent })
    this.navigated({ ...d, frameId: 0 })
  }

  private current(tabId: number): SsoAttempt | undefined {
    const a = this.attempts.get(tabId)
    if (a && this.now() - a.providerVisitedAt < SSO_TTL_MS) return a
    this.attempts.delete(tabId)
  }

  /**
   * Whether `target` (at `senderUrl`) is either the provider's own top-frame
   * sign-in page, or a verified provider-inside-provider subframe (such as
   * `idmsa.apple.com` embedded in top-frame `appleid.apple.com/auth/authorize`).
   * Rejects any subframe hosted by a relying party or third party.
   */
  private async verifiedProviderFrame(target: FrameTarget, p: Provider, senderUrl?: string): Promise<boolean> {
    if (senderUrl && !isSignInPage(p, senderUrl)) return false
    if (!senderUrl && !isProviderPage(p, target.origin)) return false
    if (target.frameId === 0) return true
    const chain = await frameChain(target)
    if (!chain || !chain.every((f) => isProviderPage(p, f.origin))) return false
    const top = await chrome.webNavigation.getFrame({ tabId: target.tabId, frameId: 0 }).catch(() => null)
    return !!top?.url && isSignInPage(p, top.url)
  }

  async notedFill(target: FrameTarget, account: Account) {
    const a = this.current(target.tabId)
    if (!a || providerForPage(target.origin)?.id !== a.provider.id) return
    if (!account.urls.some((u) => savedAtProvider(a.provider, u))) return
    if (!(await this.verifiedProviderFrame(target, a.provider))) return
    a.account = pageAccountOf(account.username)
  }

  async notedAccount(sender: chrome.runtime.MessageSender, raw: unknown, chooser = true) {
    const account = pageAccountOf(raw)
    const target = await targetFor(sender)
    if (!account || !target || !sender.url || !this.canTrack()) return
    const a = this.current(target.tabId)
    if (!a) return
    if (chooser && (target.frameId !== 0 || !isChooserPage(a.provider, sender.url))) return
    if (!(await this.verifiedProviderFrame(target, a.provider, sender.url))) return
    a.account = account
  }

  async notedCapture(sender: chrome.runtime.MessageSender, raw: { username?: unknown }) {
    await this.notedAccount(sender, raw.username, false)
  }

  async settled(sender: chrome.runtime.MessageSender) {
    const target = await targetFor(sender)
    if (!target || target.frameId !== 0 || !secure(new URL(target.origin)) || this.host.status.state !== "ready") return
    const pageProvider = sender.url && providerForPage(sender.url)
    if (pageProvider && (isSignInPage(pageProvider, sender.url!) || isProviderTransit(pageProvider, sender.url!))) return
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
    // Include passwordless/passkey-backed provider logins so they can link too.
    const found = await listAtProvider(
      a.provider,
      async (origin) => (await this.host.send({ type: "list", origin }).catch(() => null))?.accounts ?? [],
      { password: false },
    )
    if (!active()) return
    const matches = a.account
      ? found.filter((account) => account.username?.trim().toLowerCase() === a.account!.trim().toLowerCase())
      : found
    const done = await this.saver.offerSignInLink(
      target,
      a.provider,
      matches,
      active,
      sender.url,
      a.account,
    )
    if (done) {
      if (this.current(source) === a) this.attempts.delete(source)
      if (this.current(target.tabId) === a) this.attempts.delete(target.tabId)
    }
  }

  forgetTab(tabId: number) {
    this.attempts.delete(tabId)
    this.openers.delete(tabId)
    this.sites.delete(tabId)
    this.intents.delete(tabId)
    this.transits.delete(tabId)
  }

  closed(tabId: number) {
    const link = this.openers.get(tabId)
    const a = this.current(tabId)
    this.forgetTab(tabId)
    if (!link || !a || this.providers.active(link.opener)) return
    if (link.openerSite && !this.fitsSite(a, link.openerSite, link)) return
    if (this.attempts.size >= 100) this.attempts.delete(this.attempts.keys().next().value!)
    for (const b of link.brokerSites) this.addBroker(a.brokerSites, b)
    a.link = link
    if (!a.rpSite && link.openerSite) a.rpSite = link.openerSite
    this.attempts.set(link.opener, a)
    // Nudge the opener SPA so an in-place modal/page that already emitted db:settled re-scans and settles.
    void topTarget(link.opener).then(({ target }) => target && sendToFrame(target, { type: "db:sso-check" })).catch(() => {})
  }
}
