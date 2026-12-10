// Frames that may receive logins, and delivery to exactly the document that
// asked. Ported from Foyer (github.com/R44VC0RP/foyer,
// src/autofill/service.ts, by Ryan Vogel).

import { toHex } from "../hex"
import { cleanRoles, FIELD_ROLES, type Approved, type Box, type FieldRole, type FrameBoxes, type ToContent } from "../messages"
import { providerForPage, savedForSignInOrigin } from "../signin"
import { fillableOrigin, loginFrame, loginFrameChain, sameSite, sameSiteChain, senderOrigin, siteOf, trustedAuthEmbed } from "./site"

export interface FrameTarget {
  tabId: number
  frameId: number
  /** The exact document that asked; fills are delivered to it and nothing else. */
  documentId: string
  origin: string
}

/**
 * The frame a content-script message came from, if it may have logins. The
 * origin always comes from the browser's record of the sender, never from
 * anything the page or content script says.
 */
export async function targetFor(sender: chrome.runtime.MessageSender): Promise<FrameTarget | null> {
  const tabId = sender.tab?.id
  if (tabId === undefined || sender.tab?.incognito || sender.id !== chrome.runtime.id) return null
  const url = senderOrigin(sender)
  if (!url || !fillableOrigin(url)) return null
  const frameId = sender.frameId ?? 0
  if (!sender.documentId) return null
  const target = { tabId, frameId, documentId: sender.documentId, origin: url.origin }
  // Same-site endpoints cannot bless a third-party frame between them.
  if (frameId !== 0 && !(await loginFrameTop(target))) return null
  return target
}

/**
 * The top frame of a tab, for the popup's list. Only a content script's own
 * report (with the browser's sender origin) is good enough to fill.
 */
export async function topTarget(tabId: number): Promise<{ target: FrameTarget | null; url?: URL }> {
  const frame = await chrome.webNavigation.getFrame({ tabId, frameId: 0 }).catch(() => null)
  if (!frame?.url) return { target: null }
  let url: URL
  try {
    url = new URL(frame.url)
  } catch {
    return { target: null }
  }
  if (!fillableOrigin(url) || !frame.documentId) return { target: null, url }
  return { target: { tabId, frameId: 0, documentId: frame.documentId, origin: url.origin }, url }
}

/**
 * Deliver to the exact document that was checked. The host can take a moment,
 * and a frame can be navigated elsewhere in the meantime; a frameId alone
 * would follow it to the new page.
 */
export async function sendToFrame<T = unknown>(target: FrameTarget, message: ToContent): Promise<T | null> {
  if (!target.documentId) return null
  const frame = await chrome.webNavigation.getFrame({ tabId: target.tabId, frameId: target.frameId }).catch(() => null)
  if (!frame?.url || frame.documentId !== target.documentId) return null
  try {
    if (new URL(frame.url).origin !== target.origin) return null
  } catch {
    return null
  }
  return chrome.tabs.sendMessage(target.tabId, message, { documentId: target.documentId }).then(
    (reply) => (reply ?? null) as T | null,
    () => null,
  )
}

/** Refresh reports after a worker wake, including login widgets below a form-less top page.
 * These requests discover forms; only page()'s browser-authenticated sender may report one.
 * Return the top document, null for an unfillable/unscriptable page, or false
 * only when a current document is missing its content script and none answered.
 */
export async function refreshReports(tabId: number, known?: Map<number, { documentId: string }>): Promise<FrameTarget | false | null> {
  const { target: top, url } = await topTarget(tabId)
  if (!top || !url) return null
  if (url.hostname === "chromewebstore.google.com" || (url.hostname === "chrome.google.com" && url.pathname.startsWith("/webstore"))) return null
  const frames = await chrome.webNavigation.getAllFrames({ tabId }).catch(() => null)
  if (frames && known) {
    const live = new Set(frames.flatMap((f) => (f.documentId ? [f.documentId] : [])))
    for (const [id, p] of known) if (!live.has(p.documentId)) known.delete(id)
  }
  if (frames?.find((f) => f.frameId === 0)?.errorOccurred) return null
  const targets = [top]
  for (const frame of frames ?? []) {
    if (frame.frameId === 0 || !frame.documentId || frame.errorOccurred) continue
    try {
      const frameUrl = new URL(frame.url)
      if (!fillableOrigin(frameUrl) || !loginFrame(frameUrl, url)) continue
      targets.push({ tabId, frameId: frame.frameId, documentId: frame.documentId, origin: frameUrl.origin })
    } catch { /* A non-web frame cannot report a login. */ }
  }
  type State = "answered" | "missing" | "skipped"
  const states = await Promise.all(targets.map(async (target): Promise<State> => {
    let timer: ReturnType<typeof setTimeout> | undefined
    const current = async () => {
      const frame = await chrome.webNavigation.getFrame({ tabId, frameId: target.frameId }).catch(() => null)
      return frame?.documentId === target.documentId && !frame.errorOccurred && new URL(frame.url).origin === target.origin
    }
    try {
      return await Promise.race<State>([
        (async () => {
          if (target.frameId !== 0 && !(await loginFrameTop(target))) return "skipped"
          if (!(await current())) return "skipped"
          try {
            const reply = await chrome.tabs.sendMessage(tabId, { type: "db:report" }, { documentId: target.documentId })
            return reply != null && (await current()) ? "answered" : "skipped"
          } catch (err) {
            return /Receiving end does not exist/i.test(String(err)) && (await current()) ? "missing" : "skipped"
          }
        })(),
        new Promise<State>((resolve) => { timer = setTimeout(() => resolve("skipped"), 2000) }),
      ])
    } catch {
      return "skipped"
    } finally {
      clearTimeout(timer)
    }
  }))
  return !states.includes("answered") && states.includes("missing") ? false : top
}

/**
 * The inline menu and the popup are extension pages; content scripts report
 * the web page's URL. The menu loads from the per-session dynamic id
 * (`use_dynamic_url`), so the URL's host isn't always the extension id.
 * `page` is the file, such as "menu.html".
 */
export function fromExtensionPage(sender: chrome.runtime.MessageSender, page?: string): boolean {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith("chrome-extension://")) return false
  if (!page) return true
  try {
    return new URL(sender.url).pathname === `/${page}`
  } catch {
    return false
  }
}

/**
 * A menu frame claiming `owner`'s token. webNavigation doesn't report
 * extension frames, so the frame tree can't be read here. The token reaches the
 * menu only by postMessage from the owner document's content script into its
 * own child frame (never in the URL), and the menu reports the origin of the
 * parent window that sent it. So: the extension's menu page, in the owner's tab,
 * handed the token by a parent on the owner's origin, while the owner document
 * is still the frame's current one.
 */
export async function menuFrameOf(sender: chrome.runtime.MessageSender, owner: FrameTarget, parent: string): Promise<boolean> {
  if (!fromExtensionPage(sender, "menu.html") || !sender.documentId || sender.tab?.id !== owner.tabId || parent !== owner.origin) return false
  const frame = await chrome.webNavigation.getFrame({ tabId: owner.tabId, frameId: owner.frameId }).catch(() => null)
  return frame?.documentId === owner.documentId
}

/** Frames nested deeper than this are never verified. */
const MAX_DEPTH = 8

export const isBoxes = (boxes: unknown): boxes is Box[] =>
  Array.isArray(boxes) && boxes.length > 0 && boxes.every((b: Box) => b && [b.left, b.top, b.right, b.bottom].every(Number.isFinite))

export const cleanBox = (box: unknown): Box | null => (isBoxes([box]) ? (box as Box) : null)

/**
 * Which fields of form `form` in frame `target` may be filled, if the user can
 * see every one of them through every frame above it, now. The frame's
 * content script fixes the fields that pass the checks a field gets before a
 * fill and says where they show in its own viewport (with a fresh
 * Intersection Observer v2 reading); see boxesInTop for the rest. The
 * fill then asks for and writes only those fields.
 *
 * `sameSite`: the login-frame policy passed for every ancestor (see
 * loginFrameTop, including its explicit auth embed). Fields get the checks
 * a top page's fields get, and each
 * frame above takes the visibility reading of the element the frame below
 * sits in instead. A field whose own label floats over it (Apple's) reads
 * as covered from inside its frame; a cover in a page above still counts.
 */
export async function shownInPage(target: FrameTarget, form: number, sameSite = false): Promise<Approved | null> {
  if (sameSite && !(await loginFrameTop(target))) return null
  const approved = cleanApproved(await sendToFrame(target, { type: "db:approve", form, measure: true, ...(sameSite ? { sameSite } : {}) }))
  if (!approved?.boxes || !(await boxesInTop(target, approved.boxes, sameSite ? LOGIN_FRAME : UNSANDBOXED_FRAME))) return null
  if (sameSite && !(await loginFrameTop(target))) return null
  return { ...approved, ...(sameSite ? { sameSite } : {}) }
}

/** Whether the fields `approved` fixed still all show, through every frame above (measured as shownInPage did). */
export async function stillShown(target: FrameTarget, approved: Approved): Promise<boolean> {
  const sameSite = approved.sameSite === true
  if (!(await loginFrameTop(target))) return false
  const boxes = (await sendToFrame<FrameBoxes>(target, { type: "db:approved", approval: approved.approval, ...(sameSite ? { sameSite } : {}) }))?.boxes
  return isBoxes(boxes) && !!(await boxesInTop(target, boxes, sameSite ? LOGIN_FRAME : UNSANDBOXED_FRAME))
}

/**
 * The fields a content script approved (see Approved), if its answer makes
 * sense: an id, known roles and, if it measured, boxes.
 */
export function cleanApproved(reply: unknown): Approved | null {
  const a = reply as Partial<Approved> | null
  if (!a || typeof a.approval !== "string" || !a.approval || !Array.isArray(a.roles)) return null
  const roles = cleanRoles<FieldRole>(a.roles, FIELD_ROLES)
  if (!roles.length || (a.boxes !== undefined && !isBoxes(a.boxes))) return null
  return { approval: a.approval, roles, boxes: a.boxes }
}

/**
 * Where `boxes`, where fields show in frame `target`'s viewport, show in
 * the top page, if they do. One frame up at a time, the parent's content script finds the
 * element that embeds the frame below (that frame names it by posting a
 * one-time nonce to its parent), gives it the checks a field gets (always
 * refusing an element with a `sandbox` attribute; with `track`, a fresh
 * visibility reading too) and passes the boxes up in its own coordinates. A
 * frame that can't answer, such as an ancestor without the content script,
 * means no. `how` is required: every caller says which checks its frames get
 * (LOGIN_FRAME, LOGIN_FRAME_PLACE or UNSANDBOXED_FRAME), so none can drop them
 * by omission.
 */
export async function boxesInTop(target: FrameTarget, first: Box[], how: FramePolicy): Promise<Box[] | null> {
  const chain = await frameChain(target)
  if (!chain) return null
  let boxes: Box[] | undefined = first
  let child = target
  for (const parent of chain.slice(1)) {
    if (!isBoxes(boxes)) return null
    const nonce = newToken()
    // Ask the parent first, so it's listening when the child speaks up.
    const answer: Promise<FrameBoxes | null> = sendToFrame<FrameBoxes>(parent, { type: "db:frame-child", nonce, boxes, ...(how.track ? { track: true } : {}), unsandboxed: true, ...(how.place ? { place: true } : {}), ...(how.allowTopLayer ? { allowTopLayer: true } : {}) })
    if (!(await sendToFrame(child, { type: "db:frame-announce", nonce }))) return null
    boxes = (await answer)?.boxes
    child = parent
  }
  return isBoxes(boxes) ? boxes : null
}

/**
 * Frame `target` and every frame above it up to the top page, by the
 * browser's record, each with the origin of its URL. Null unless `target` is
 * still its frame's document and every parent is named, with a document, at
 * most MAX_DEPTH of them.
 */
export async function frameChain(target: FrameTarget): Promise<FrameTarget[] | null> {
  const frames = await chrome.webNavigation.getAllFrames({ tabId: target.tabId }).catch(() => null)
  if (!frames) return null
  const byId = new Map(frames.map((f) => [f.frameId, f]))
  const seen = new Set<number>()
  const chain: FrameTarget[] = []
  for (let id: number | undefined = target.frameId; ; id = byId.get(id)?.parentFrameId) {
    const info = id === undefined ? undefined : byId.get(id)
    if (id === undefined || seen.has(id) || !info?.documentId || chain.length > MAX_DEPTH) return null
    seen.add(id)
    if (chain.length === 0 && info.documentId !== target.documentId) return null
    let origin: string
    try {
      const url = new URL(info.url)
      // Don't turn an inherited blob origin into an HTTPS ancestor when
      // checkedTop later examines the chain's origins.
      if (!fillableOrigin(url)) return null
      origin = url.origin
    } catch {
      return null
    }
    chain.push({ tabId: target.tabId, frameId: id, documentId: info.documentId, origin })
    if (id === 0) return chain
  }
}

/**
 * The top page above frame `target`, if a login field in the frame may open
 * the inline menu there: the frame and every frame above it on one site, over
 * https (see sameSiteChain), by the browser's own frame records. No frame on
 * the way may be sandboxed, which the browser's records don't say: a frame
 * sandboxed without allow-same-origin has an opaque origin and never gets
 * this far (see senderOrigin), and every frame above checks the element the
 * frame below sits in for a `sandbox` attribute as the boxes go up
 * (LOGIN_FRAME, see boxesInTop).
 */
export async function sameSiteTop(target: FrameTarget): Promise<FrameTarget | null> {
  return checkedTop(target, sameSiteChain)
}

/** Login-only counterpart of sameSiteTop, including the explicit first-party auth embed. */
export async function loginFrameTop(target: FrameTarget): Promise<FrameTarget | null> {
  return checkedTop(target, loginFrameChain)
}

async function checkedTop(target: FrameTarget, accepts: (chain: URL[]) => boolean): Promise<FrameTarget | null> {
  if (target.frameId === 0) return null
  const chain = await frameChain(target)
  if (!chain || chain[0].origin !== target.origin) return null
  let urls: URL[]
  try {
    urls = chain.map((f) => new URL(f.origin))
  } catch {
    return null
  }
  return accepts(urls) ? chain[chain.length - 1] : null
}

/**
 * What boxesInTop checks of each frame element on the way up (see there).
 * Never a sandboxed one: every policy refuses it.
 */
export interface FramePolicy {
  readonly track?: boolean
  readonly unsandboxed: true
  readonly place?: boolean
  readonly allowTopLayer?: boolean
}
/** How a login frame's boxes go up to the top page: no sandboxed frame on the way, and each frame element unobscured (unrelated top-layer popover allowed). */
export const LOGIN_FRAME = { track: true, unsandboxed: true, allowTopLayer: true } as const satisfies FramePolicy
/** How a payment/address form frame's boxes go up to the top page: strict IOv2 tracking with no top-layer fallback. */
export const FORM_FRAME = { track: true, unsandboxed: true } as const satisfies FramePolicy
/**
 * The same, for where a field shows (the menu's place, a pill's): no
 * visibility reading, and Deadbolt's own surface in the top page isn't taken
 * for something over the field (it may be the list the field is moving
 * under, or the one for the field before). A pick checks again with LOGIN_FRAME.
 */
export const LOGIN_FRAME_PLACE = { unsandboxed: true, place: true } as const satisfies FramePolicy
/** Only that the boxes show through each frame element, none of them sandboxed: shownInPage's checks without `sameSite`. */
export const UNSANDBOXED_FRAME = { unsandboxed: true } as const satisfies FramePolicy

/** Delay before one strict retry when a framed login's first-pick check hits a mid-transition fade-in. */
export const SHOWN_RETRY_MS = 300

/**
 * Runs a strict visibility check (`measure`) for a framed first pick, retrying
 * once after `delayMs` if a transient fade-in returns `null` while `stillValid()`
 * remains true. Never relaxes visibility or occlusion checks.
 */
export async function shownWithRetry(measure: () => Promise<Approved | null>, stillValid: () => boolean, delayMs = SHOWN_RETRY_MS): Promise<Approved | null> {
  if (!stillValid()) return null
  const first = await measure()
  if (!stillValid()) return null
  if (first) return first
  await new Promise((resolve) => setTimeout(resolve, delayMs))
  if (!stillValid()) return null
  const second = await measure()
  return stillValid() ? second : null
}

/**
 * Whether a login saved at `saved` may sign in on `origin`: the same host
 * over the same scheme and port, whatever the path; its `www.` twin; or an
 * explicit first-party saved host of a provider's sign-in page (`google.com`
 * on accounts.google.com, `icloud.com` on idmsa.apple.com). Never a
 * user-content or sibling subdomain.
 */
export function signInHost(saved: string, origin: string): boolean {
  try {
    const s = new URL(saved.includes("://") ? saved : `https://${saved}`)
    const o = new URL(origin)
    const bare = (host: string) => host.toLowerCase().replace(/^www\./, "")
    if (s.protocol === o.protocol && s.port === o.port && bare(s.hostname) === bare(o.hostname)) return true
    return savedForSignInOrigin(saved, origin)
  } catch {
    return false
  }
}

/**
 * Multi-tenant SaaS and user-content platforms whose customer subdomains are
 * not listed in the Public Suffix List's private section (`siteOf` collapses
 * them to the shared platform root). Cross-subdomain `browser-fill` is refused
 * on these sites; exact-host matches (`acme.okta.com` -> `acme.okta.com`) and
 * `savedForSignInOrigin` (`google.com` -> `accounts.google.com`) still pass via
 * `signInHost`.
 */
const MULTI_TENANT_SITES = new Set([
  "atlassian.net",
  "auth0.com",
  "force.com",
  "freshdesk.com",
  "ghost.io",
  "google.com",
  "okta-emea.com",
  "okta.com",
  "oktapreview.com",
  "salesforce.com",
  "sharepoint.com",
  "slack.com",
  "squarespace.com",
  "substack.com",
  "tumblr.com",
  "weebly.com",
  "wordpress.com",
  "zendesk.com",
])

/**
 * Human-approved `deadbolt browser-fill` host match: `signInHost`, plus sibling
 * subdomains over HTTPS on the default port that share the same non-null
 * registrable domain (`siteOf`, keeping PSL public suffixes like `github.io`,
 * `pages.dev`, `herokuapp.com`, and `workers.dev` as well as non-PSL
 * `MULTI_TENANT_SITES` apart).
 */
export function agentSignInHost(saved: string, origin: string): boolean {
  if (signInHost(saved, origin)) return true
  try {
    const s = new URL(saved.includes("://") ? saved : `https://${saved}`)
    const o = new URL(origin)
    if (s.protocol !== "https:" || o.protocol !== "https:" || s.port !== "" || o.port !== "") return false
    const site = siteOf(s.hostname)
    return site !== null && !MULTI_TENANT_SITES.has(site) && site === siteOf(o.hostname)
  } catch {
    return false
  }
}

/** Whether saved URL `url` names exactly the host (and scheme, and port if it has one) of `origin`. */
export function sameHost(url: string, origin: string): boolean {
  try {
    const u = new URL(url.includes("://") ? url : `https://${url}`)
    const o = new URL(origin)
    return u.protocol === o.protocol && u.hostname === o.hostname && (!u.port || u.port === o.port)
  } catch {
    return false
  }
}

/**
 * Top frame for an automatic framed sign-in: passes loginFrameChain and has no
 * third intermediate origin between `target` and `top` (monotonic outward; for
 * the iCloud cross-site exception, every outer ancestor passes trustedAuthEmbed).
 */
export async function framedSignInTop(target: FrameTarget): Promise<FrameTarget | null> {
  if (target.frameId === 0) return null
  const chain = await frameChain(target)
  if (!chain || chain[0].origin !== target.origin) return null
  let urls: URL[]
  try {
    urls = chain.map((f) => new URL(f.origin))
  } catch {
    return null
  }
  if (!loginFrameChain(urls)) return null
  const top = chain[chain.length - 1]
  const firstOuter = chain.findIndex((f) => f.origin !== target.origin)
  if (firstOuter !== -1 && !urls.slice(firstOuter).every((u) => u.origin === top.origin || trustedAuthEmbed(urls[0], u))) return null
  return top
}

/**
 * Whether a login with saved `urls` may auto-submit inside verified login frame
 * `target`: same-origin embeds match `target.origin`; known auth provider frames
 * (e.g. idmsa.apple.com) match `target.origin` or same-site same-protocol `top.origin`;
 * non-provider cross-origin same-site embeds require saved URLs matching BOTH origins.
 */
export async function framedSignInHost(target: FrameTarget, urls: readonly string[], siblingSite = false): Promise<boolean> {
  const top = await framedSignInTop(target)
  if (!top) return false
  let targetUrl: URL
  let topUrl: URL
  try {
    targetUrl = new URL(target.origin)
    topUrl = new URL(top.origin)
  } catch {
    return false
  }
  const match = siblingSite ? agentSignInHost : signInHost
  const same = targetUrl.protocol === topUrl.protocol && sameSite(targetUrl, topUrl)
  if (target.origin === top.origin) return urls.some((u) => match(u, target.origin))
  if (providerForPage(target.origin)) return urls.some((u) => signInHost(u, target.origin) || (same && match(u, top.origin)))
  return same && urls.some((u) => match(u, target.origin)) && urls.some((u) => match(u, top.origin))
}

export function newToken(): string {
  return toHex(crypto.getRandomValues(new Uint8Array(16)))
}
