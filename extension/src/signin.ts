import { exactSignInOrigin } from "./auth-state"
import type { Account } from "./protocol"

// "Sign in with Google" and the like: the providers Deadbolt knows by id
// (crates/client `sign_in_provider`), their names, the hosts their own
// sign-in pages are on, and the words a site's button for them uses. A
// provider Deadbolt doesn't know is its own name, with no hosts.

declare const DEADBOLT_E2E: boolean | undefined


export interface Provider {
  id: string
  name: string
  /** Hosts of the provider's own sign-in pages: the menu there narrows to the linked login. */
  hosts: string[]
  savedHosts?: string[]
  /**
   * The provider's account chooser has a reliable pattern (tiles carrying the
   * account in an attribute), on hosts that are only its own sign-in pages:
   * only then is the linked account sent to its page, to ring the tile.
   */
  chooser: boolean
  /**
   * The account the provider's own password step shows (its account chip,
   * or the hidden username its form carries) may narrow the menu there, on
   * hosts that are only its own sign-in pages (see isAccountPage).
   */
  pageAccount?: boolean
  /** How a site's button names it, lowercased. */
  words: string[]
}

const KNOWN: Record<string, Omit<Provider, "id">> = {
  google: { name: "Google", hosts: ["accounts.google.com"], savedHosts: ["google.com", "www.google.com", "mail.google.com"], words: ["google"], chooser: true, pageAccount: true },
  apple: { name: "Apple", hosts: ["appleid.apple.com", "idmsa.apple.com"], savedHosts: ["account.apple.com", "apple.com", "www.apple.com", "icloud.com", "www.icloud.com"], words: ["apple", "apple id"], chooser: false, pageAccount: true },
  github: { name: "GitHub", hosts: ["github.com"], savedHosts: ["www.github.com"], words: ["github"], chooser: false },
  microsoft: { name: "Microsoft", hosts: ["login.microsoftonline.com", "login.live.com"], savedHosts: ["microsoftonline.com", "live.com", "www.live.com", "outlook.live.com"], words: ["microsoft", "outlook"], chooser: true, pageAccount: true },
  facebook: { name: "Facebook", hosts: ["www.facebook.com", "m.facebook.com"], savedHosts: ["facebook.com"], words: ["facebook"], chooser: false },
  x: { name: "X", hosts: ["x.com", "twitter.com", "api.twitter.com"], savedHosts: ["www.x.com", "www.twitter.com"], words: ["x", "twitter"], chooser: false },
  amazon: { name: "Amazon", hosts: ["www.amazon.com"], savedHosts: ["amazon.com"], words: ["amazon"], chooser: false },
  discord: { name: "Discord", hosts: ["discord.com"], savedHosts: ["www.discord.com", "discordapp.com"], words: ["discord"], chooser: false },
  slack: { name: "Slack", hosts: ["slack.com"], savedHosts: ["www.slack.com"], words: ["slack"], chooser: false },
  okta: { name: "Okta", hosts: [], words: ["okta"], chooser: false },
  linkedin: { name: "LinkedIn", hosts: ["www.linkedin.com"], savedHosts: ["linkedin.com"], words: ["linkedin"], chooser: false },
  gitlab: { name: "GitLab", hosts: ["gitlab.com"], savedHosts: ["www.gitlab.com"], words: ["gitlab"], chooser: false },
}

export function providerForPage(url: string): Provider | undefined {
  return Object.keys(KNOWN).map(provider).find((p) => isProviderPage(p, url))
}

/**
 * The paths of each known provider's own sign-in and OAuth pages. A provider
 * chain (bg/provider-chain.ts) acts only on these: anything else on a
 * provider's host (its settings, re-authentication or sudo pages, the rest of
 * its product) is not a sign-in step, and stops the chain untouched.
 */
const SIGN_IN_PATHS: Record<string, RegExp> = {
  google: /^\/(?:o\/(?:oauth2|saml2)\/|signin\/|v3\/signin\/|gsi\/|ServiceLogin\/?$|AccountChooser\/?$)/,
  apple: /^\/(?:auth\/(?:authorize|oauth2\/)|appleauth\/auth\/(?:signin|authorize|verify\/))/,
  github: /^\/(?:login|session|login\/oauth\/authorize|sessions\/two-factor(?:\/(?:app|webauthn|sms))?)\/?$/,
  microsoft: /^\/(?:(?:common|consumers|organizations|[\w.-]+)\/(?:oauth2\/(?:v2\.0\/)?authorize|saml2)|login\.srf|oauth20_authorize\.srf|ppsecure\/post\.srf)\/?$/,
  facebook: /^\/(?:login(?:\.php)?|(?:v\d+\.\d+\/)?dialog\/oauth)\/?$/,
  x: /^\/(?:i\/oauth2\/authorize|oauth\/(?:authorize|authenticate)|i\/flow\/login|login)\/?$/,
  amazon: /^\/ap\/(?:signin|oa|mfa)\/?$/,
  discord: /^\/(?:login|oauth2\/authorize)\/?$/,
  slack: /^\/(?:signin|oauth\/(?:v2\/)?authorize|openid\/connect\/authorize)\/?$/,
  linkedin: /^\/(?:login|uas\/login|oauth\/v2\/authorization)\/?$/,
  gitlab: /^\/(?:users\/sign_in|oauth\/authorize)\/?$/,
}
/** Re-authentication, sudo and settings pages: never a sign-in step, even under an allowed prefix. */
const DENIED_PATH = /\/(?:settings|sudo|reauth|re-auth|confirm[-_]?access|security|myaccount|tokens?|personal_access_tokens|billing|password[-_]?(?:reset|change))(?:[/.]|$)/i
/** Federated / OAuth / dedicated-IdP entry paths; bare product-host login walls (/login, /i/flow/login) need an explicit return target or nested OAuth path. */
const FEDERATED_PATHS: Record<string, RegExp> = {
  google: SIGN_IN_PATHS.google,
  apple: SIGN_IN_PATHS.apple,
  microsoft: SIGN_IN_PATHS.microsoft,
  github: /^\/login\/oauth\/authorize\/?$/,
  facebook: /^\/(?:v\d+\.\d+\/)?dialog\/oauth\/?$/,
  x: /^\/(?:i\/oauth2\/authorize|oauth\/(?:authorize|authenticate))\/?$/,
  amazon: /^\/ap\/oa\/?$/,
  discord: /^\/oauth2\/authorize\/?$/,
  slack: /^\/(?:oauth\/(?:v2\/)?authorize|openid\/connect\/authorize)\/?$/,
  linkedin: /^\/oauth\/v2\/authorization\/?$/,
  gitlab: /^\/oauth\/authorize\/?$/,
}
/** Query parameters that name where a provider sends the person back, compared without case. */
const RETURN_PARAMS = new Set(["redirect_uri", "redirect_url", "return_to", "returnto", "return_url", "returnurl", "continue", "followup", "next", "session_redirect", "openid.return_to", "redirect_after_login"])
/** Intermediate cookie/session hops on a provider's own sign-in host that are transit rather than a product destination. */
const PROVIDER_TRANSIT: Record<string, RegExp> = {
  google: /^\/(?:CheckCookie|MergeSession|RotateCookiesPage|SetSID)(?:\/|$)/,
}

/** Google Identity Services interactive sign-in/credential paths (never passive /gsi/button or /gsi/iframe embeds). */
const GSI_SIGN_IN = /^\/gsi\/(?:select|transform|fedcm|intermediate)(?:\/|$)/

/** OAuth/OpenID URI identifiers that are never a return destination. */
const NOT_RETURN = new Set(["scope", "openid.ns", "openid.claimed_id", "openid.identity", "openid.assoc_handle", "openid.op_endpoint", "resource", "audience", "iss"])

/** Whether `url` is one of the provider's own sign-in or OAuth pages: its host (isProviderPage) and an allowed path. */
export function isSignInPage(p: Provider, url: string): boolean {
  const paths = SIGN_IN_PATHS[p.id]
  if (!paths || !isProviderPage(p, url)) return false
  const path = new URL(url).pathname
  return paths.test(path) && !DENIED_PATH.test(path)
}

/** Whether `url` is an intermediate session/cookie hop on the provider's sign-in host (not a sign-in into the provider's own product). */
export function isProviderTransit(p: Provider, url: string): boolean {
  const re = PROVIDER_TRANSIT[p.id]
  if (!re || !isProviderPage(p, url)) return false
  return re.test(new URL(url).pathname)
}

/** Whether `url` is an interactive Google Identity Services sign-in step on accounts.google.com. */
export function isGsiSignInPath(url: string): boolean {
  const g = provider("google")
  if (!isProviderPage(g, url)) return false
  return GSI_SIGN_IN.test(new URL(url).pathname)
}

function isFederatedSignInPage(p: Provider, url: string, depth = 0): boolean {
  if (!isSignInPage(p, url)) return false
  const u = new URL(url)
  if (FEDERATED_PATHS[p.id]?.test(u.pathname)) return true
  if (depth >= 3) return false
  for (const [name, value] of u.searchParams) {
    const key = name.toLowerCase()
    if (NOT_RETURN.has(key)) continue
    const named = RETURN_PARAMS.has(key)
    const unnamed = named ? null : urlLike(value)
    if (!named && unnamed === null) continue
    try {
      const back = new URL(named ? value : unnamed!, u)
      if (isFederatedSignInPage(p, back.href, depth + 1)) return true
    } catch {}
  }
  return false
}

/** Whether `url` can represent a relying-party SSO step for `site` (and any tracked broker sites): never a foreign return target or bare product login wall. */
export function initiatesSso(p: Provider, url: string, site?: string, allowedSites?: ReadonlySet<string>): boolean {
  if (!isSignInPage(p, url)) return false
  if (site) {
    const back = returnsTo(p, url, site, undefined, 0, allowedSites)
    if (back === "foreign") return false
    if (back === "home") return true
  }
  return isFederatedSignInPage(p, url)
}

/**
 * Where a provider page sends the person back, judged against `site`, the
 * chain's home (a registrable domain), or with `origins`, exactly one of
 * those (scheme, host and port): "home" when every return URL it carries
 * resolves there, directly or through another of the provider's own
 * sign-in pages that does; "none" when it carries none; otherwise
 * "foreign". A return URL is a parameter named like one (any case; relative
 * ones resolve against the page), or any other whose value, as is or
 * URL-decoded once, with `\` read as `/`, is an absolute or
 * scheme-relative http(s) URL, whatever it's called (`wreply`, `redir`),
 * except OAuth's `scope`.
 */
export function returnsTo(p: Provider, url: string, site: string, origins?: readonly string[], depth = 0, allowedSites?: ReadonlySet<string>): "home" | "none" | "foreign" {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return "foreign"
  }
  let found = false
  let anyHome = false
  let anyNone = false
  const matchesSite = (at: string, candidate: string) => at === candidate || at.endsWith(`.${candidate}`)
  for (const [name, value] of u.searchParams) {
    const key = name.toLowerCase()
    if (NOT_RETURN.has(key)) continue
    const named = RETURN_PARAMS.has(key)
    const unnamed = named ? null : urlLike(value)
    if (!named && unnamed === null) continue
    found = true
    let back: URL
    try {
      back = new URL(named ? value : unnamed!, u)
    } catch {
      return "foreign"
    }
    const at = back.hostname.toLowerCase()
    const allowed =
      site &&
      secure(back) &&
      (origins
        ? origins.some((o) => back.origin === o.toLowerCase())
        : matchesSite(at, site) || (allowedSites ? [...allowedSites].some((s) => matchesSite(at, s)) : false))
    if (allowed) { anyHome = true; continue }
    if (depth < 3 && isSignInPage(p, back.href)) {
      const inner = returnsTo(p, back.href, site, origins, depth + 1, allowedSites)
      if (inner === "foreign") return "foreign"
      anyHome ||= inner === "home"
      anyNone ||= inner === "none"
      continue
    }
    return "foreign"
  }
  return !found || anyNone ? "none" : anyHome ? "home" : "none"
}

/** Whether any return URL in `url` points back to the provider's own product site (e.g. a bare GitHub/X login wall). */
export function returnsToProviderSite(p: Provider, url: string, ownsHost: (p: Provider, host: string) => boolean, depth = 0): boolean {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return false
  }
  for (const [name, value] of u.searchParams) {
    const key = name.toLowerCase()
    if (NOT_RETURN.has(key)) continue
    const named = RETURN_PARAMS.has(key)
    const unnamed = named ? null : urlLike(value)
    if (!named && unnamed === null) continue
    let back: URL
    try {
      back = new URL(named ? value : unnamed!, u)
    } catch {
      continue
    }
    if (depth < 3 && isSignInPage(p, back.href)) {
      if (returnsToProviderSite(p, back.href, ownsHost, depth + 1)) return true
      continue
    }
    if (ownsHost(p, back.hostname.toLowerCase())) return true
  }
  return false
}

/** A parameter value that is a URL to somewhere (absolute or `//host`), as is or URL-decoded once, `\` read as `/`: that URL, else null. */
function urlLike(value: string): string | null {
  let decoded = value
  try {
    decoded = decodeURIComponent(value)
  } catch {}
  for (const v of [value, decoded]) {
    const norm = v.trim().replace(/\\/g, "/")
    if (/^(?:https?:)?\/\//i.test(norm)) return norm
  }
  return null
}

/** https, or in an e2e build its http `.test` stand-ins too (see isProviderPage). */
export function secure(u: URL): boolean {
  if (u.protocol === "https:") return true
  return typeof DEADBOLT_E2E !== "undefined" && DEADBOLT_E2E === true && u.protocol === "http:" && u.hostname.endsWith(".test")
}

export function provider(id: string): Provider {
  const known = KNOWN[id.toLowerCase()]
  return known ? { id: id.toLowerCase(), ...known } : { id, name: id, hosts: [], words: [id.toLowerCase()], chooser: false }
}

/**
 * Whether `url` is one of the provider's own sign-in pages: on one of its
 * hosts, over https. An e2e build also takes a `.test` host for the same
 * `.com` one, over http (e2e/run.ts maps them to its own server).
 */
export function isProviderPage(p: Provider, url: string): boolean {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return false
  }
  const host = u.hostname.toLowerCase()
  if (u.protocol === "https:" && !u.port && p.hosts.includes(host)) return true
  // DEADBOLT_E2E is true only in an e2e build (scripts/build.ts --e2e); every
  // other build defines it false, and this branch drops out of its code.
  if (typeof DEADBOLT_E2E !== "undefined" && DEADBOLT_E2E === true)
    return (u.protocol === "https:" || u.protocol === "http:") && host.endsWith(".test") && p.hosts.includes(`${host.slice(0, -5)}.com`)
  return false
}

/** Whether the linked account may be sent to `url` to ring its tile: the provider's own page, with a reliable chooser. */
export const isChooserPage = (p: Provider, url: string) => p.chooser && isProviderPage(p, url)

/**
 * Whether `url` is the sign-in page of a provider whose page-set account may
 * narrow the menu (Provider.pageAccount): one of its exact hosts, over https.
 * Anywhere else, a username the page put there itself is ignored.
 */
export const isAccountPage = (url: string) => Object.entries(KNOWN).some(([id, p]) => p.pageAccount === true && isProviderPage(provider(id), url))

/** The account a provider's page names, if it looks like one: an email address or a plain username, at most 500 characters. */
export function pageAccountOf(raw: unknown): string | undefined {
  if (typeof raw !== "string" || raw.length > 500) return undefined
  const v = raw.trim()
  return /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(v) || /^[\w.+-]{1,64}$/.test(v) ? v : undefined
}

/**
 * Whether a saved URL names one of the provider's own sign-in hosts exactly
 * (isProviderPage: https, no port): a login saved there is an account at
 * the provider itself, which a site's "Sign in with …" can use.
 */
/** Every first-party host a provider's own logins may be saved at. */
export const providerHosts = (p: Provider): string[] => [...p.hosts, ...(p.savedHosts ?? [])]

export function savedAtProvider(p: Provider, saved: string): boolean {
  try {
    return isProviderPage({ ...p, hosts: providerHosts(p) }, new URL(saved.includes("://") ? saved : `https://${saved}`).href)
  } catch {
    return false
  }
}

/** Where the provider's own logins are listed from: its hosts over https (an e2e build also asks for their http `.test` stand-ins). */
export function providerOrigins(p: Provider): string[] {
  const e2e = typeof DEADBOLT_E2E !== "undefined" && DEADBOLT_E2E === true
  return p.hosts.flatMap((h) => [`https://${h}`, ...(e2e && h.endsWith(".com") ? [`http://${h.slice(0, -4)}.test`] : [])])
}

/** First-party origin at which an unlinked provider account is saved, for local usage recording. */
export function providerOriginOf(p: Provider, urls: readonly string[]): string {
  for (const raw of urls) {
    if (!savedAtProvider(p, raw)) continue
    try { return new URL(raw.includes("://") ? raw : `https://${raw}`).origin } catch {}
  }
  return providerOrigins(p)[0] ?? `https://${p.hosts[0]}`
}

/** Deduplicated first-party accounts saved at `p` across its sign-in origins. */
export async function listAtProvider(
  p: Provider,
  listOrigin: (origin: string) => Promise<Account[]>,
  { password = true }: { password?: boolean } = {},
): Promise<Account[]> {
  const found = new Map<string, Account>()
  for (const origin of providerOrigins(p)) {
    for (const a of await listOrigin(origin)) {
      if (!a.signIn && a.username?.trim() && (!password || a.hasPassword) && a.urls.some((u) => savedAtProvider(p, u)) && !found.has(a.ref))
        found.set(a.ref, a)
    }
  }
  return [...found.values()]
}

/** Ordinary sites keep exact origins; provider accounts use only explicit first-party saved hosts. */
export function savedForSignInOrigin(saved: string, origin: string): boolean {
  const p = providerForPage(origin)
  return exactSignInOrigin(saved, origin) || !!p && savedAtProvider(p, saved)
}
