// Pure offer construction and deduplication for manual SSO ("Sign in with ...")
// saves. Kept separate from bg/save.ts so Saver stays focused on turn budgets,
// surface lifecycle, and password/form saves.

import type { SaveOffer } from "../messages"
import type { Account, Entry } from "../protocol"
import { savedAtProvider, type Provider } from "../signin"
import { saveUrl, siteOfUrl } from "./site"

export interface SsoLinkPlan {
  offer: Omit<SaveOffer, "id">
  /** Builds the Entry to send to the daemon for the user's chosen accountRef (or default). */
  entryFor: (accountRef?: string | null) => Entry
  /** Allowed candidate refs when the offer shows an account picker. */
  allowedRefs: ReadonlySet<string>
}

export interface SsoOfferInput {
  site: string
  url: string
  provider: Provider
  /** Accounts saved at `provider` matching any verified provider-page observation (0, 1, or 2+). */
  candidates: readonly Account[]
  /** Existing logins saved on `site` (from host `list(origin)`). */
  own: readonly Account[]
}

const norm = (s: string | undefined) => s?.trim().toLowerCase() ?? ""

function sameSiteLink(a: Account, site: string, providerId: string): boolean {
  return (
    a.signIn?.provider === providerId &&
    a.urls.some((u) => siteOfUrl(u.includes("://") ? u : `https://${u}`) === site)
  )
}

/**
 * Builds the save offer for a manual SSO sign-in on `site`, or returns `null`
 * when the login is already linked.
 *
 * - 1 matching saved provider account: pre-linked (`Google · alex@gmail.com`).
 * - 2+ matching saved provider accounts: picker offer (`candidates` + `providerOnly`)
 *   with the top frecency account preselected, keeping compact pill geometry constant.
 * - 0 saved provider accounts: provider-only offer (`Apple` / `Google`) saving
 *   `signIn: { provider }` with no `account` ref.
 */
export function buildSsoOffer({ site, url, provider, candidates, own }: SsoOfferInput): SsoLinkPlan | null {
  const valid = candidates.filter((a) => !!a.username?.trim() && a.urls.some((u) => savedAtProvider(provider, u)))
  const existing = own.filter((a) => sameSiteLink(a, site, provider.id))
  const pageUrl = saveUrl(new URL(url))

  if (valid.length === 0) {
    // Any existing link for this provider on the site suppresses a redundant provider-only offer.
    if (existing.length > 0) return null
    const offer: Omit<SaveOffer, "id"> = {
      site,
      username: `Sign in with ${provider.name}`,
      update: false,
      what: "signin",
    }
    return {
      offer,
      allowedRefs: new Set(),
      entryFor: () => ({ title: site, url: pageUrl, signIn: { provider: provider.id } }),
    }
  }

  if (valid.length === 1) {
    const match = valid[0]
    const want = norm(match.username)
    if (existing.some((a) => norm(a.signIn?.account) === want)) return null
    const offer: Omit<SaveOffer, "id"> = {
      site,
      username: `${provider.name} · ${match.username!.trim()}`,
      update: false,
      what: "signin",
    }
    return {
      offer,
      allowedRefs: new Set([match.ref]),
      entryFor: () => ({ title: site, url: pageUrl, signIn: { provider: provider.id, account: match.ref } }),
    }
  }

  // 2+ candidate provider accounts: exclude any already linked on this site.
  const remaining = valid.filter((c) => !existing.some((a) => norm(a.signIn?.account) === norm(c.username)))
  if (remaining.length === 0) return null
  if (remaining.length === 1) {
    const match = remaining[0]
    const offer: Omit<SaveOffer, "id"> = {
      site,
      username: `${provider.name} · ${match.username!.trim()}`,
      update: false,
      what: "signin",
    }
    return {
      offer,
      allowedRefs: new Set([match.ref]),
      entryFor: () => ({ title: site, url: pageUrl, signIn: { provider: provider.id, account: match.ref } }),
    }
  }

  const choices = remaining.map((a) => ({ ref: a.ref, label: a.username!.trim() }))
  const allowedRefs = new Set(choices.map((a) => a.ref))
  const defaultRef = choices[0].ref
  const offer: Omit<SaveOffer, "id"> = {
    site,
    username: `${provider.name} · ${choices[0].label}`,
    update: false,
    what: "signin",
    candidates: choices,
    providerOnly: `${provider.name} only`,
  }
  return {
    offer,
    allowedRefs,
    entryFor: (accountRef?: string | null) => {
      if (accountRef === null) return { title: site, url: pageUrl, signIn: { provider: provider.id } }
      const chosen = typeof accountRef === "string" && allowedRefs.has(accountRef) ? accountRef : defaultRef
      return { title: site, url: pageUrl, signIn: { provider: provider.id, account: chosen } }
    },
  }
}
