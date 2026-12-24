// Which frames may ask for logins, decided from the browser's record of the
// sender. senderOrigin and fillableOrigin are ported from Foyer
// (github.com/R44VC0RP/foyer, src/autofill/origin.ts, by Ryan Vogel).
//
// The daemon makes the real decision: it works out the page's site from the
// origin and refuses another site's login. The extension's job is to pass the
// right origin, and to give a frame nothing unless the page around it passes
// the login-frame policy (same-site or an explicit first-party auth embed).

import { getDomain } from "tldts"
import { providerHosts, providerOrigins, type Provider } from "../signin"

/**
 * The sender's real origin. Sandboxed frames report the site's URL but have an
 * opaque origin ("null"); sites sandbox exactly the content they don't trust,
 * so those get nothing.
 */
export function senderOrigin(sender: Pick<chrome.runtime.MessageSender, "url" | "origin">): URL | null {
  if (!sender.url || !sender.origin || sender.origin === "null") return null
  let url: URL
  try {
    url = new URL(sender.url)
  } catch {
    return null
  }
  return url.origin === sender.origin ? url : null
}

function isLocalHost(hostname: string): boolean {
  const h = hostname.replace(/\.$/, "")
  return h === "localhost" || h === "127.0.0.1" || h.endsWith(".localhost") || h.endsWith(".test")
}

/** Only https pages, and http on local development hosts, get logins (docs/autofill.md). */
export function fillableOrigin(url: URL): boolean {
  if (url.protocol === "https:") return true
  return url.protocol === "http:" && isLocalHost(url.hostname)
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/

/**
 * Whether `rpId`, as a page gave it, names `host` or a parent domain of it:
 * the relying party id a page on that host may ask for, whatever the site
 * list makes of the host itself.
 */
export function namesHost(host: string, rpId?: string): boolean {
  if (rpId === undefined) return true
  const h = host.toLowerCase().replace(/\.$/, "")
  const rp = rpId.toLowerCase().replace(/\.$/, "")
  // An IP literal is no parent domain of anything: "0.0.1" doesn't name 127.0.0.1.
  return !!rp && (rp === h || (!IPV4.test(h) && !h.startsWith("[") && h.endsWith(`.${rp}`)))
}

/** A host Deadbolt can name no relying party id of its own for: an IP address, a single label that isn't localhost, or a host with no site (a public suffix, a name the list doesn't know). */
export function noRpId(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "")
  return IPV4.test(h) || h.startsWith("[") || (h !== "localhost" && !h.includes(".")) || !siteOf(h)
}

/**
 * The registrable domain of a host under the full Public Suffix List, private
 * section included, as the daemon computes it. An IP address, localhost and a
 * single label are their own site; a public suffix itself has none.
 */
export function siteOf(hostname: string): string | null {
  const host = hostname.toLowerCase().replace(/\.$/, "")
  if (!host) return null
  if (IPV4.test(host) || host.startsWith("[") || !host.includes(".")) return host
  return getDomain(host, { allowPrivateDomains: true }) ?? null
}

/** A subframe gets logins only when it's on the same site as the top page. */
export function sameSite(frame: URL, top: URL): boolean {
  const site = siteOf(frame.hostname)
  return site !== null && site === siteOf(top.hostname)
}

/**
 * A login frame's relationship to the page around it. Cross-site permission
 * is directional and exact-origin: only Apple's auth widget in iCloud, on
 * HTTPS's default port. Credential sharing (including moved domains) never
 * grants embedding permission. Identity/card forms don't use it, and no
 * passkey is offered through it (an autofill sign-in there is held for its
 * logins alone, see Passkeys.conditional).
 */
export function loginFrame(frame: URL, top: URL): boolean {
  return sameSite(frame, top) || trustedAuthEmbed(frame, top)
}

/** Every ancestor must be trusted; an allowed outer page cannot bless an intervening third party. */
export function loginFrameChain(chain: URL[]): boolean {
  if (sameSiteChain(chain)) return true
  if (chain.length < 2 || !trustedAuthEmbed(chain[0], chain[chain.length - 1])) return false
  // In the cross-site exception, every frame is one of the exact HTTPS
  // origins, even an intermediate frame on apple.com or icloud.com.
  // Going outward, an iCloud ancestor can never return to the auth origin.
  const firstParent = chain.findIndex((url) => url.origin !== chain[0].origin)
  return firstParent >= 1 && chain.slice(0, firstParent).every((url) => url.protocol === "https:") &&
    chain.slice(firstParent).every((url) => trustedAuthEmbed(chain[0], url))
}

export function trustedAuthEmbed(frame: URL, top: URL): boolean {
  return frame.protocol === "https:" && top.protocol === "https:" && frame.origin === "https://idmsa.apple.com" &&
    (top.origin === "https://www.icloud.com" || top.origin === "https://icloud.com")
}

/**
 * Whether a login field in a frame may open the inline menu: `chain` is the
 * frame, then each frame above it, ending with the top page. Every one has
 * to be on the frame's site and https (http only on local development hosts,
 * see fillableOrigin): a cross-site page anywhere on the way could place,
 * size and cover the frame to steer the user's pick (docs/autofill.md,
 * Frames).
 */
/** The registrable site of a URL string, or null for non-http(s) / invalid URLs. */
export function siteOfUrl(url: string | undefined): string | null {
  if (!url) return null
  try {
    const parsed = new URL(url)
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? siteOf(parsed.hostname) : null
  } catch {
    return null
  }
}

/** The registrable site of a saved URL, read as https when stored without a scheme. */
export const siteOfSaved = (url: string): string | null => siteOfUrl(url.includes("://") ? url : `https://${url}`)

/** Whether registrable domain `site` belongs to one of `p`'s own sign-in or saved hosts. */
export const ownsProviderSite = (p: Provider, site: string | null): boolean =>
  !!site && (providerHosts(p).some((h) => siteOf(h) === site) || providerOrigins(p).some((o) => siteOfUrl(o) === site))

export function sameSiteChain(chain: URL[]): boolean {
  if (chain.length < 2) return false
  const site = siteOf(chain[0].hostname)
  return site !== null && chain.every((url) => fillableOrigin(url) && siteOf(url.hostname) === site)
}

const MAX_TITLE = 128
const MAX_URL_BYTES = 2048

/** What sites put between a page's own words and their name: "Sign in · GitHub", "Log in | Linear". */
const TITLE_SEPARATOR = /\s+[|·•–—-]\s+/
/** A page's action around a name: "Sign in to Acme", "Create your account", "Amazon Sign-In". */
const ACTION_BEFORE = /^(?:(?:sign|log)[ -]?(?:in|on|up)|login|register|create (?:an |your |a new )?account|welcome(?: back)?)\b(?:\s+(?:to|with|for|on|at))?\s*/i
const ACTION_AFTER = /\s+(?:(?:sign|log)[ -]?(?:in|on|up)|login)$/i

/**
 * A new login's name, from the title of the page it was saved on: the part
 * that names the site ("GitHub" of "Sign in to GitHub · GitHub", "Acme" of
 * "Create your account · Acme"), without the page's action around it, with
 * runs of spaces and control characters made one space, trimmed and capped
 * at 128 characters, as the daemon wants it. Without one, the site.
 */
export function saveTitle(raw: unknown, site: string): string {
  const clean = typeof raw === "string" ? raw.replace(/[\s\p{Cc}]+/gu, " ").trim() : ""
  const parts = clean.split(TITLE_SEPARATOR).map((p) => p.trim()).filter(Boolean)
  // The part with the site's name in it (the shortest, so "GitHub" over "Sign in to GitHub"), else the last part.
  const label = site.split(".")[0]?.toLowerCase() ?? ""
  const named = label ? parts.filter((p) => p.toLowerCase().includes(label)) : []
  const pick = named.length ? named.reduce((a, b) => (b.length < a.length ? b : a)) : (parts.at(-1) ?? "")
  const name = pick.replace(ACTION_BEFORE, "").replace(ACTION_AFTER, "").trim()
  const title = Array.from(name).slice(0, MAX_TITLE).join("").trim()
  return title || site
}

/** A new login's URL: the sign-in page without its query or fragment, or just the origin. */
export function saveUrl(page: URL): string {
  const url = `${page.origin}${page.pathname}`
  return new TextEncoder().encode(url).length <= MAX_URL_BYTES ? url : page.origin
}

/** A path segment holding a random token: 16 or more word characters in a row, a digit among them, or a UUID. */
const LINK_TOKEN = /(?=\w*\d)\w{16}|[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}/i
/** A base64url token its hyphens cut short: 20 or more characters, both cases, and a letter next to a digit, as words and years rarely have. */
const HYPHENATED_TOKEN = /^(?=.*[a-z])(?=.*[A-Z])(?=.*(?:[A-Za-z]\d|\d[A-Za-z]))[\w-]{20,}$/

/**
 * `url` (a saveUrl) up to the first token in its path. A page that sets a new
 * password may be a one-time reset or invite link ("/reset/<token>"): the
 * token lets whoever holds it in, and the link is dead once used.
 */
export function withoutLinkToken(url: string): string {
  const { origin, pathname } = new URL(url)
  const parts = pathname.split("/")
  const at = parts.findIndex((p) => LINK_TOKEN.test(p) || HYPHENATED_TOKEN.test(p))
  return at < 0 ? url : origin + parts.slice(0, at).join("/")
}
