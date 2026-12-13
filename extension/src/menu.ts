// Deadbolt's surface in the page: the account list under a login field, the
// chip a pick tucks into while it fills (menu/curtain-view.ts), and the save offer after a
// confirmed sign-in. It runs as an extension page inside an iframe on the
// page, so the page can neither read nor click it. The account list is
// ported from Foyer (github.com/R44VC0RP/foyer, src/menu.ts, by Ryan Vogel).
//
// One object: the frame never swaps for another. Its parent (content/inline.ts)
// springs the frame to the size each mode asks for; inside, only the
// surface's clip and radius change, what stays travels, what goes fades, and
// labels morph. Every pick and button waits for the visibility guard and the
// dwell (see ui/dom.ts) before it does anything.


import { reportDiagnostic } from "./diagnostics"
import { passkeyCard, passkeyFocus } from "./ui/passkey"
import type { FieldRole, MenuLoadReply, MenuRefresh, PasskeyReply, PickReply, SignInReply, Status, StatusChanged, SurfaceMode, UnlockReply } from "./messages"
import { provider as providerOf } from "./signin"
import type { Account } from "./protocol"
import { avatar, confirmPick, Dwell, Entry, h, icon, send, svg, watchVisibility } from "./ui/dom"
import type { CurtainPlan, FoldPlan } from "./ui/curtain"
import { animateTo, epochNow, MENU_MOTION, MORPH_CSS, reducedMotion, spring, Spring, timing } from "./ui/motion"
import { iconKey, onIconSettings, type StoredIcon } from "./ui/icon-store"
import { chipLabelMax, onFold, pillBox, placePill, setPillGeometry } from "./ui/pill-frame"
import { repaintTile, siteTile } from "./ui/site-icon"
import { FILLED_STAYS_MS, renderOffer, REPLAY_MS, ROW, type OfferState } from "./menu/offer"
import { lift, onCurtain, onCurtainEnd, type LiftHost } from "./menu/curtain-view"
import { ARROW, CORNER_ROW, CORNER_WIDTH, cornerWords, dismissButton, LISTED_HEIGHT, ROW_GAP, type Dismiss } from "./menu/corner"
import { foldInto } from "./menu/fold-view"
import { createFlowChannel, createPillController, type FlowChannel } from "./menu/pill"
import { cardLine, matches, notice, pillName, providerMark, type Row } from "./menu/rows"

// Set once the background accepts a token from the parent window.
let token = ""
let parentOrigin = ""
/** The content script's channel: ↓ into the menu one way, "done" the other. */
let port: MessagePort | undefined
let activeFlow: FlowChannel | undefined
const surface = document.getElementById("surface")!
const rowsEl = document.getElementById("rows")!
const highlightEl = document.getElementById("highlight")!
/** The shell's band: Deadbolt, the site, and on the corner offer its ×. */
const band = document.getElementById("band")!
/** A quiet line under the list for errors and notices. */
const foot = document.getElementById("foot")!
/** The band's right end: where a pick goes ("On shop.com"), or the site the logins are for. */
const siteEl = document.getElementById("site")!
/** What the list tucks behind as it goes under its field (menu/curtain-view.ts). */
const stage = document.getElementById("stage")!
/**
 * What a screen reader says as it happens: "Filled", "Saved", why a pick
 * didn't go ahead. Inside this frame like the rest, so the page hears none of it.
 */
const live = document.getElementById("live")!
let accounts: Row[] = []
/**
 * The logins' site icons, with "Site icons in the fill menu" on (see
 * MenuLoadReply); null with it off, and the logins' rows show only their
 * title and username (every login here is the page's own site's).
 */
let siteIcons: Record<string, StoredIcon | null> | null = null
/** Whether this list's logins go without their sites' own icons (icons off): each keeps its letter tile, or a known brand's bundled mark. */
let bare = false
/** A pick's values reached the page (db:filling): only Deadbolt's own writing is left, which is no wait to show. */
let filling = false
/** Whether the logins listed come from more than one vault: then each row names its own. */
let manyVaults = false
/** A site icon resolving after this long since the list showed just appears: the user may be about to pick. */
const REVEAL_WITHIN_MS = 250
let focused: FieldRole = "username"
/** The site signs in username first and has one login: its row says "Continue as …". */
let continueAs = false
let active = 0
let busy = false
let mode: SurfaceMode = "accounts"
let universal = false
/** The corner offer only fills (a sign-in framed in the page): its rows and words say so. */
let fillsOnly = false
/** The logins whose pick here signs in (MenuLoadReply `signsIn`), not only fills. */
let signsIn = new Set<string>()
/** The page a locked corner offer is on: its one row names it. */
let lockedSite = ""
/** When the user last pressed a key or pointer in the menu: what a pick is judged at. */
let pressedAt = -Infinity
// Keep the rows legible for the entire pre-press dwell. An early press
// must never be queued, nor resize the frame and restart its own wait.
let readyTimer: number | undefined
function waiting(until: number | null) {
  clearTimeout(readyTimer)
  rowsEl.setAttribute("aria-busy", "true")
  if (until !== null) readyTimer = window.setTimeout(() => {
    if (dwell.settled(performance.now())) rowsEl.removeAttribute("aria-busy")
  }, Math.max(0, until - performance.now()) + 1)
}
const dwell = new Dwell(500, waiting)
waiting(null)
watchVisibility(dwell)
/** The intended viewport and the parent's post-layout scale verdict, over its private channel. */
let geometry: { offerMax: number; width: number; height: number; dpr: number; visible: boolean; version: number } | null = null
let pressedScale = false

// A page's ResizeObserver on a deeper element can change the host after
// its observer ran; the browser defers the shallower observation. Our own
// document is outside that loop. Its physical/CSS ratio changes as Chromium
// syncs the restored layout and the scaled paint, even when IO v2 stays true.
let paintedScale = 0
let paintedPixels = 0
let scaleChangedAt = -Infinity
const readScale: ResizeObserverCallback = (entries) => {
  // Each observer watches only documentElement, so its batch has at most this one entry.
  const e = entries[0]
  const css = e?.contentBoxSize[0]?.inlineSize
  const pixels = e?.devicePixelContentBoxSize[0]?.inlineSize
  if (!css || !pixels) return
  paintedPixels = pixels
  const scale = pixels / css
  // One physical pixel of rounding isn't a change in rendered scale.
  if (paintedScale && Math.abs(scale - paintedScale) > 1 / css) {
    scaleChangedAt = performance.now()
    dwell.moved(scaleChangedAt)
  }
  paintedScale = scale
}
// Separate observers: observing the same target twice on one replaces the
// first box. Compensating zoom with width/height can keep device pixels
// unchanged, but then its CSS size changes instead.
for (const box of ["content-box", "device-pixel-content-box"] as const)
  new ResizeObserver(readScale).observe(document.documentElement, { box })

function scaleMatches(): boolean {
  // innerWidth/Height round to integral CSS px. Never replace the parent's
  // painted verdict with click-time layout, which a page can have restored.
  // The absolute physical width also refuses a steady scaled paint: it
  // doesn't depend on the child seeing the restored/scaled alternation.
  // Two device pixels allow for the measured physical box snapping to pixels.
  // Keep a scale change a "covered" refusal, not an invitation to pick again.
  return !!geometry?.visible && paintedScale > 0 && performance.now() - scaleChangedAt >= dwell.ms &&
    Math.abs(innerWidth - geometry.width) <= 2 && Math.abs(innerHeight - geometry.height) <= 2 &&
    Math.abs(paintedPixels - geometry.width * geometry.dpr) <= 2
}

let placementCheck = 0
const placementChecks = new Map<number, (ok: boolean) => void>()

/** A fresh answer from the parent, without letting it restore layout first. */
function confirmPlacement(version: number): Promise<boolean> {
  if (!port) return Promise.resolve(false)
  const check = ++placementCheck
  return new Promise((resolve) => {
    const timer = setTimeout(() => finish(false), 1000)
    const finish = (ok: boolean) => {
      clearTimeout(timer)
      placementChecks.delete(check)
      resolve(ok)
    }
    placementChecks.set(check, finish)
    port!.postMessage({ type: "db:menu-check", check, version })
  })
}

async function confirmScale(at: number): Promise<boolean> {
  const version = geometry?.version
  if (version === undefined || !pressedScale || !scaleMatches()) return false
  for (const a of surface.getAnimations({ subtree: true })) a.cancel()
  if (!(await confirmPick(dwell, at))) return false
  return (await confirmPlacement(version)) && geometry?.version === version && scaleMatches() && dwell.settled(at)
}

/** Whether the keyboard may pick: see Entry. */
const entry = new Entry()
const COVERED = "This menu is covered. Nothing was filled."
/** How long narrowing's row animations run: the dwell starts again after. */
const NARROW_SETTLES_MS = 480

document.head.append(h("style", {}, MORPH_CSS))

/** The surface is done: the content script fades it out (or, `travel`, sends it to the toolbar button). */
const done = (travel = false) => port?.postMessage({ type: "db:surface-done", travel })
/**
 * The save offer leaves the way a saved login does, toward the toolbar
 * button, whether it was saved, put away, turned off or timed out: the page
 * sees the same exit. (A save folds into its pill first; see the threat model.)
 */
const leaveLikeSave = () => done(true)

// ---- Size --------------------------------------------------------------------

let reported = ""
let ready = false
/** Tells the parent the size this mode needs, whenever it changes. */
function report(grow = 0) {
  if (!token || !ready) return
  // Nothing loaded yet: the band alone has a height now, but the page shows
  // the menu only once it has its rows, a notice or a message (see content/inline.ts reveal).
  if (mode === "accounts" && !rowsEl.childElementCount && foot.hidden) return
  const height = Math.ceil(mode === "pill" ? pillBox.height : mode === "save" ? offerSize().height : universal ? cornerHeight() : surface.offsetHeight || surface.getBoundingClientRect().height)
  const pill = document.querySelector<HTMLElement>(".pill")
  // The pill hugs its content: it is the whole pill, padding included.
  const offer = mode === "save" ? offerSize() : null
  const width = mode === "pill" && pill ? Math.ceil(pill.getBoundingClientRect().width + grow) : offer ? offer.width : universal ? CORNER_WIDTH : undefined
  // A pill not laid out (its host put away a moment, see menu/pill.ts settle) has no width to say: the frame keeps its size till it does.
  if (mode === "pill" && pill && !(width! > 0)) return
  const key = `${mode}:${height}:${width}`
  if (key === reported) return
  reported = key
  void send({ type: "db:menu-resize", token, height, ...(width ? { width } : {}), ...(mode === "pill" ? { mode } : {}) })
}
/**
 * The corner offer's height: what its parts need, not what it is. It fills
 * its frame (menu.css), so its shell's corners and bottom ride the frame's
 * edge as the frame springs to this size, never cut off by it. One row (a
 * login, or Unlock) is its own height; two logins or more are always two
 * rows' (LISTED_HEIGHT), scrolling inside past the second.
 */
function cornerHeight(): number {
  const list = rowsEl.parentElement!
  const box = getComputedStyle(list)
  const rows = accounts.length > 1 ? LISTED_HEIGHT : rowsEl.offsetHeight + parseFloat(box.paddingTop) + parseFloat(box.paddingBottom)
  const footStyle = getComputedStyle(foot)
  const footBlock = foot.hidden ? 0 : foot.offsetHeight + parseFloat(footStyle.marginTop) + parseFloat(footStyle.marginBottom)
  const card = getComputedStyle(surface)
  return band.offsetHeight + rows + footBlock + parseFloat(card.paddingTop) + parseFloat(card.paddingBottom)
}

// A pill's size is said once per change (fold, settle), from where it will
// end up: the frame resizing around it mustn't report it mid-animation and
// pull the frame back.
new ResizeObserver(() => {
  if (mode !== "pill") report()
  fadeEdges()
}).observe(surface)

// ---- The account list ----------------------------------------------------------

const { fold, settle, settlePick } = createPillController({
  surface,
  setMode: (next) => { mode = next },
  report,
  done,
  relax,
  idle,
  say,
  announce,
})

const liftHost: LiftHost = {
  surface,
  stage,
  highlight: highlightEl,
  setMode: (next) => { mode = next },
  report: () => report(),
  port: () => port,
}

/** A row's tile, title and line: what each kind of row says. */
function rowWords(item: Row, i: number): [HTMLElement, string, string] {
  if ("identity" in item) {
    const { identity } = item
    const wrote = fills[identity.ref]?.length ? `Fills ${fills[identity.ref].join(", ")}` : ""
    const line = [wrote, identity.summary].filter(Boolean).join(" · ") || "Fill this address"
    return [avatar(identity.title), identity.title, line]
  }
  if ("card" in item) {
    const { card } = item
    const line = card.brand && card.title !== card.brand ? card.title : card.cardholder || card.title
    return [avatar(card.brand || card.title, icon("card")), cardLine(card), line]
  }
  if ("generate" in item) return [avatar("", icon("key")), "Use a strong password", "You choose whether to save it"]
  if ("unlock" in item) {
    const { unlock } = item
    // The corner offer's one row while locked: Deadbolt's keyhole for its tile (it has no band to say Deadbolt), what's locked, and where (its Unlock button says the rest, see row).
    if (unlock.enroll) {
      const how = unlock.touchId ? "Touch ID approves it" : "Approve it in Deadbolt"
      if (universal) return [avatar("", icon("keyhole")), "Connect this browser", lockedSite || how]
      return [avatar("", icon("lock")), unlock.touchId ? "Connect this browser · Touch ID" : "Connect this browser", `${how}, then pick a login here`]
    }
    if (universal) return [avatar("", icon("keyhole")), "Deadbolt is locked", lockedSite || (unlock.touchId ? "Touch ID unlocks it" : "Deadbolt unlocks it")]
    return [
      avatar("", icon("lock")),
      unlock.touchId ? "Unlock Deadbolt · Touch ID" : "Unlock Deadbolt",
      unlock.touchId ? "Then pick a login here" : unlock.device ? "Type your passphrase in Deadbolt’s menu" : "Opens Deadbolt to type your passphrase",
    ]
  }
  if ("passkey" in item) return [avatar("", icon("passkey")), item.passkey.username || "Passkey", `Passkey · ${item.passkey.vault}`]
  if ("provider" in item) {
    // "Sign in with Google · alex@gmail.com": the provider's mark and name, then the account it uses.
    // The corner offer leads with the account, as its logins' rows do.
    const { signIn, title } = item.provider
    const how = `Sign in with ${providerOf(signIn!.provider).name}`
    return universal ? [providerMark(signIn!.provider), signIn!.account || title, how] : [providerMark(signIn!.provider), how, signIn!.account || title]
  }
  if (universal) {
    const { account } = item
    // A row that fills where the others sign in says so, and the vault when the list spans several.
    const [title, sub] = cornerWords(account, { fillsOnly: fillsOnly || (signsIn.size > 0 && !signsIn.has(account.ref)), vault: manyVaults })
    return [loginTile(account, i), title, sub]
  }
  if (continueAs && item.account.username) {
    return [loginTile(item.account, i), `Continue as ${item.account.username}`, item.account.title]
  }
  const { account } = item
  return [loginTile(account, i), account.title, focused === "otp" ? "Fill the current code" : account.username || "No username"]
}

function row(item: Row, i: number): HTMLElement {
  const [tile, title, sub] = rowWords(item, i)
  // Quiet facts at the row's end: a login with a 2FA code, and its vault when the list spans several (the corner offer's says it under its name).
  const tags = "account" in item ? [item.account.hasTotp ? "2FA" : "", manyVaults && !universal ? item.account.vault : ""].filter(Boolean) : []
  // The corner offer's rows end in where a click goes: an arrow, or the locked row's Unlock.
  const end = !universal ? null : "unlock" in item ? h("span", { class: "unlock-chip" }, "Unlock") : "account" in item || "provider" in item ? h("span", { class: "go", "aria-hidden": "true" }, svg(ARROW)) : null
  const r = h(
    "button",
    // Rows aren't tab stops: the list is, and says which row is active (see listbox).
    { class: `row${i === active ? " active" : ""}`, type: "button", role: "option", id: `row-${i}`, tabindex: "-1", "aria-selected": String(i === active) },
    tile,
    h("span", { class: "text" }, h("span", { class: "title" }, title), h("span", { class: "sub" }, sub)),
    tags.length ? h("span", { class: "tags" }, ...tags.map((t) => h("span", { class: "tag" }, t))) : null,
    end,
  )
  // A pointer's click only: Enter or Space on a focused row clicks it too (detail 0).
  r.addEventListener("click", (e) => e.isTrusted && e.detail > 0 && void pick(i))
  // The press shows at once, inside the frame (which doesn't move, so the
  // dwell isn't disturbed); the pick itself waits for its checks.
  r.addEventListener("pointerdown", (e) => {
    if (!e.isTrusted || e.button !== 0 || busy || mode !== "accounts") return
    active = i
    // Held first, so nothing the highlight lights on its way starts to animate while the press is checked.
    press(r)
    highlight()
  })
  const hover = (e: PointerEvent) => {
    // The corner offer's rows light only for the person's own pointer moving, not one resting where it came in, nor replayed as the frame grew.
    if (universal) {
      if (!moving(e)) return
      pointerHere()
    }
    if (active === i && !highlightEl.hidden) return
    active = i
    // The pointer is the user's own hand: the highlight lands under it at once.
    highlight()
  }
  r.addEventListener("pointerenter", hover)
  r.addEventListener("pointermove", hover)
  return r
}

/** When the list last showed, and which sites' icons may still reveal in it (see revealable). */
let listedAt = 0
let revealable = new Set<string>()

/**
 * A login's tile with its site's icon (see ui/site-icon.ts). The icon
 * dithers in only the first time this browser session a menu shows it, and
 * only if it's ready within moments of the list showing; it never moves
 * anything, and a press stops it at once: nothing in the frame may animate
 * while a press is checked (see press).
 */
function loginTile(account: Account, i: number): HTMLElement {
  const url = account.urls.find(Boolean) ?? ""
  // Site icons off: a known brand still shows its bundled mark (nothing kept, nothing read from the site), else the letter.
  if (bare) return siteTile(account.title, url, { reveal: false, brandOnly: true })
  let key = ""
  try {
    key = url ? iconKey(new URL(url.includes("://") ? url : `https://${url}`).hostname) : ""
  } catch {}
  const reveal = revealable.has(key)
  return siteTile(account.title, url, {
    reveal,
    once: key,
    delay: Math.min(i, 6) * 30,
    stored: siteIcons?.[key] ?? null,
    revealBy: listedAt + REVEAL_WITHIN_MS,
    stop: () => document.body.classList.contains("held") || busy,
  })
}


/** Says `text` to a screen reader, once, politely. */
function announce(text: string) {
  live.textContent = ""
  if (text) setTimeout(() => (live.textContent = text), 50)
}

/**
 * The rows as a listbox named `label` (null: not a list, a notice or the
 * unlock row). The list itself takes focus, so Tab lands on it, and points
 * at the active row (aria-activedescendant), as the highlight shows it.
 */
function listbox(label: string | null) {
  if (label) {
    rowsEl.setAttribute("role", "listbox")
    rowsEl.setAttribute("aria-label", label)
    rowsEl.tabIndex = 0
  } else {
    for (const a of ["role", "aria-label", "aria-activedescendant", "tabindex"]) rowsEl.removeAttribute(a)
  }
}

/** Says something under the list, or (empty) nothing at all. */
function say(text: string) {
  foot.textContent = text
  foot.hidden = !text
  announce(text)
  // The corner offer fills its frame, so nothing in it resizes by itself: it says its new size.
  if (universal) report()
}

/** The band's right end: the site the list is for, or where a pick goes. */
function setSite(text: string) {
  siteEl.textContent = text
}

/**
 * The one highlight. A key or the pointer puts it on the active row at once,
 * in the same frame as the row's own colour; as the list narrows it rides on
 * its row, on the rows' spring, retargeting mid-flight.
 */
const hl = { y: new Spring(0), height: new Spring(0), raf: 0, shown: false }

function stepHighlight() {
  highlightEl.style.transform = `translateY(${hl.y.value}px)`
  highlightEl.style.height = `${hl.height.value}px`
  hl.raf = hl.y.done && hl.height.done ? 0 : requestAnimationFrame(stepHighlight)
}

/** Puts the highlight on the active row: at once, or riding along as rows reflow with `slide`. */
function highlight(slide = false) {
  const rows = Array.from(rowsEl.querySelectorAll<HTMLElement>("button.row"))
  rows.forEach((el, i) => {
    el.classList.toggle("active", i === active)
    el.setAttribute("aria-selected", String(i === active))
  })
  const el = rows[active]
  highlightEl.hidden = !el
  if (el && rowsEl.getAttribute("role") === "listbox") rowsEl.setAttribute("aria-activedescendant", el.id)
  else rowsEl.removeAttribute("aria-activedescendant")
  if (!el) return
  // Layout positions, not what's on screen: rows may be sliding.
  const y = rowsEl.offsetTop + el.offsetTop
  const height = el.offsetHeight
  if (slide && hl.shown) {
    hl.y.to(y, MENU_MOTION.reflow)
    hl.height.to(height, MENU_MOTION.reflow)
    if (!hl.raf) hl.raf = requestAnimationFrame(stepHighlight)
  } else {
    hl.y.jump(y)
    hl.height.jump(height)
    cancelAnimationFrame(hl.raf)
    stepHighlight()
  }
  hl.shown = true
  el.scrollIntoView({ block: "nearest" })
}

/** The row (or button) being pressed: a darker highlight, until the pick goes ahead or doesn't. */
function press(el: HTMLElement) {
  relax()
  // Nothing in the frame animates while the press is checked: running
  // animations pause the visibility readings the check relies on.
  for (const a of surface.getAnimations({ subtree: true })) a.cancel()
  document.body.classList.add("held")
  el.classList.add("pressed")
  if (el.classList.contains("row")) highlightEl.classList.add("pressing")
}

function relax() {
  document.body.classList.remove("held")
  highlightEl.classList.remove("pressing")
  for (const el of Array.from(document.querySelectorAll(".pressed"))) el.classList.remove("pressed")
}

// A press that didn't become a click (dragged off, or refused) lets go.
addEventListener("pointerup", () => requestAnimationFrame(() => !busy && relax()), true)
addEventListener("pointercancel", () => !busy && relax(), true)

// ---- Narrowing as the user types ----------------------------------------------------

/** What the user has typed in the field, lowercased; the list shows the rows it matches. */
let query = ""


const visible = () => accounts.flatMap((a, i) => (matches(a, query) ? [i] : []))

/**
 * Narrows the list to the rows that match `text`, typed in the field below
 * (it comes from the content script over the private channel and goes no
 * further). Rows that stop matching fade where they are while their
 * neighbours slide into the gap; rows that match again come back. The
 * frame's height follows (see report), and the content script hears how
 * many still match: none puts the menu away.
 */
function narrow(text: string) {
  query = text.trim().toLowerCase().slice(0, 200)
  if (mode !== "accounts" || !accounts.length) return
  const rows = Array.from(rowsEl.querySelectorAll<HTMLElement>("button.row"))
  const shown = (r: HTMLElement) => !r.hidden && !r.classList.contains("leaving")
  // Filtering without changing the visible rows moves nothing. In particular,
  // a prefilled username mustn't add an animation delay to the pick guard.
  if (rows.every((r, i) => shown(r) === matches(accounts[i], query))) return
  const before = new Map(rows.filter(shown).map((r) => [r, r.getBoundingClientRect().top]))
  const reduced = reducedMotion()
  rows.forEach((r, i) => {
    const want = matches(accounts[i], query)
    if (shown(r) && !want) {
      // Out of the flow at once, so the rest slide up, while it fades where it was.
      const top = r.offsetTop
      r.classList.add("leaving")
      r.style.cssText = `position:absolute;top:${top}px;left:0;right:0;pointer-events:none`
      const finish = () => {
        if (!r.classList.contains("leaving")) return
        r.classList.remove("leaving")
        r.hidden = true
        r.style.cssText = ""
      }
      const anim = animateTo(r, reduced ? { opacity: "0" } : { opacity: "0", transform: "scale(0.96)" }, MENU_MOTION.rowOut, { fill: false })
      if (anim) anim.finished.then(finish, finish)
      else finish()
    } else if (!shown(r) && want) {
      for (const a of r.getAnimations()) a.cancel()
      r.classList.remove("leaving")
      r.hidden = false
      r.style.cssText = ""
      if (typeof r.animate === "function")
        r.animate(reduced ? [{ opacity: 0 }, { opacity: 1 }] : [{ opacity: 0, transform: "scale(0.96)" }, { opacity: 1, transform: "none" }], timing(MENU_MOTION.rowIn))
    }
  })
  const slid = new Map<HTMLElement, number>()
  if (!reduced)
    for (const [r, top] of before) {
      if (!shown(r)) continue
      const dy = top - r.getBoundingClientRect().top
      if (Math.abs(dy) > 0.5) r.animate([{ transform: `translateY(${dy}px)` }, { transform: "none" }], spring(MENU_MOTION.reflow))
      slid.set(r, dy)
    }
  const left = visible()
  const was = active
  if (left.length && !left.includes(active)) active = left[0]
  // The highlight stays on its row: a row it moves to (its own went) it
  // takes from where that row is on screen, then rides along with it.
  const to = rows[active]
  if (left.length && active !== was && to) {
    const dy = slid.get(to)
    if (dy !== undefined) hl.y.jump(rowsEl.offsetTop + to.offsetTop + dy)
    hl.height.jump(to.offsetHeight)
    highlight(dy !== undefined)
  } else if (left.length) highlight(true)
  else highlightEl.hidden = true
  // The rows' own animations pause the frame's visibility readings, so the
  // dwell counts from when they're over, as if the menu had moved.
  dwell.moved(performance.now())
  setTimeout(() => dwell.moved(performance.now()), NARROW_SETTLES_MS)
  port?.postMessage({ type: "db:matches", count: left.length })
}

/** Why the unlock this menu asked for didn't happen: kept across the status pushes that follow it, until the next ask or the vault is ready. */
let unlockSaid = ""
/** The status this menu last showed, if it showed one. */
let shownState: Status["state"] | undefined

function showStatus(status: Status, unlock = false, corner = false, site = "") {
  // Locked again after being something else (stopped for an update, then back): what an unlock before that said is about another moment.
  if (status.state === "locked" && shownState !== undefined && shownState !== "locked") unlockSaid = ""
  shownState = status.state
  universal = corner
  fillsOnly = false
  surface.classList.toggle("universal", universal)
  lockedSite = site
  surface.classList.toggle("locked", universal && status.state === "locked" && unlock)
  // Locked, with a host that unlocks from here: one row that does it, a pick like any other.
  if (status.state === "locked" && unlock) {
    accounts = [{ unlock: { touchId: status.touchId === true, ...(status.enroll ? { enroll: true as const } : {}), ...(status.device ? { device: true as const } : {}) } }]
    active = 0
    bare = false
    listbox("Deadbolt")
    rowsEl.replaceChildren(...accounts.map(row))
    setSite("")
    say(unlockSaid)
    highlight()
    if (universal) showUniversal()
    return
  }
  accounts = []
  listbox(null)
  highlightEl.hidden = true
  if (status.state === "locked") {
    rowsEl.replaceChildren(notice(icon("lock"), "Deadbolt is locked", "Unlock it in the app, then come back"))
    say(unlockSaid)
  } else if (status.state === "ready") {
    reportDiagnostic({ type: "db:diag", event: "menu_failed", reason: "failed", corner: universal })
    // Deadbolt is fine and the list still didn't load: the load itself failed, so say that, not that it's gone.
    rowsEl.replaceChildren(notice(icon("plug"), "Couldn't load logins", "Try again."))
    say("")
  } else if (status.state === "stopped") {
    // Quit, or restarting for an update: nothing here is locked, so nothing offers to unlock.
    rowsEl.replaceChildren(notice(icon("plug"), "Deadbolt isn't running", "Open it from the toolbar button"))
    say(unlockSaid)
  } else {
    rowsEl.replaceChildren(notice(icon("plug"), "Deadbolt isn't available", "Open the toolbar button to see why"))
    say(unlockSaid)
  }
  setSite("")
}

/**
 * A pick counts only if the menu had been fully visible and still for half a
 * second when the key or pointer went down, and stays so for a moment after
 * (see confirmPick). Mouse and keyboard alike. Enter counts only once the
 * user entered the menu themselves (see Entry). Only then does the list fold
 * into a pill on the field: moving the frame before that would itself break
 * the check.
 */
async function pick(i: number) {
  const a = accounts[i]
  if (!a || busy || mode !== "accounts" || !matches(a, query)) return
  if (!pressedScale || !dwell.settled(pressedAt)) {
    reportDiagnostic({ type: "db:diag", event: "pick_refused", reason: !pressedScale || !dwell.visible ? "obscured" : "settling", corner: universal })
    relax()
    if (!pressedScale || !dwell.visible) return say(COVERED)
    // Announce without adding a line below the menu: expanding over a
    // neighbouring field would itself move the next pick.
    return announce("The menu just opened. Choose again when it’s ready.")
  }
  busy = true
  const passkey = "passkey" in a
  const rowFillsOnly = fillsOnly || (universal && signsIn.size > 0 && "account" in a && !signsIn.has(a.account.ref))
  const signing = passkey || (universal && !rowFillsOnly) || ("account" in a && signsIn.has(a.account.ref))
  const pendingRow = !("provider" in a) && !("unlock" in a) ? rowsEl.querySelectorAll<HTMLElement>("button.row")[i] : undefined
  const pendingSub = pendingRow?.querySelector<HTMLElement>(".sub")
  const prevSub = pendingSub?.textContent ?? null
  if (pendingSub && universal) pendingSub.textContent = signing ? "Signing in…" : "Filling…"
  if (!(await confirmScale(pressedAt))) {
    reportDiagnostic({ type: "db:diag", event: "pick_refused", reason: "obscured", corner: universal })
    if (pendingSub && prevSub !== null) pendingSub.textContent = prevSub
    idle()
    relax()
    return say(COVERED)
  }
  // "Sign in with …" fills nothing: the page's own button for it gets a ring, and the user clicks it.
  if ("provider" in a) return signInWith(i, a.provider)
  if ("unlock" in a) return unlock(i, a.unlock.touchId, a.unlock.enroll === true)
  // Checked: now it may move.
  document.body.classList.remove("held")
  highlightEl.classList.remove("pressing")
  const rowEl = rowsEl.querySelectorAll<HTMLElement>("button.row")[i]
  if (!rowEl) return idle()
  const tile = rowEl.querySelector<HTMLElement>(".avatar")
  // The chip names what was picked (its title, never the username) and keeps that name.
  const name = pillName(a)
  announce(signing ? "Signing in…" : "Filling…")
  const ref = "identity" in a ? a.identity.ref : "card" in a ? a.card.ref : passkey ? a.passkey.ref : "account" in a ? a.account.ref : ""
  filling = false
  // Said only once the surface has started to move: the pick's own size
  // reaches the content script first, so a fast answer can't land on a list that hasn't moved yet.
  activeFlow?.cancel()
  const flow = universal ? (activeFlow = createFlowChannel()) : undefined
  const sendPick = () => send<PickReply>("generate" in a ? { type: "db:menu-generate", token } : { type: "db:menu-pick", token, ref })
  const chip = universal ? foldInto(liftHost, rowEl, tile, name) : lift(liftHost, rowEl, tile, name)
  return settlePick(chip, sendPick, { corner: universal, fills: rowFillsOnly, passkey, filled: () => filling, flow })
}

/**
 * "Unlock Deadbolt" picked: Touch ID comes up, or Deadbolt's window, and the
 * row says which to answer. The menu stays; once the vault is ready, it
 * lists the site's logins in place (db:menu-refresh).
 */
async function unlock(i: number, touchId: boolean, enroll = false) {
  unlockSaid = ""
  relax()
  const sub = rowsEl.querySelectorAll<HTMLElement>("button.row")[i]?.querySelector<HTMLElement>(".sub")
  const was = sub?.textContent ?? ""
  if (sub) sub.textContent = touchId ? "Waiting for Touch ID…" : enroll ? "Approve it in Deadbolt…" : "Opening Deadbolt…"
  const reply = await send<UnlockReply>({ type: "db:menu-unlock", token })
  idle()
  relax()
  if (!reply?.ok) {
    if (sub) sub.textContent = was
    // Kept: the host is asked how Deadbolt stands next, and its answer repaints this menu (see showStatus).
    unlockSaid = reply?.message || "Couldn't unlock. Try again."
    return say(unlockSaid)
  }
  if (reply.app && sub) sub.textContent = "Type your passphrase in Deadbolt"
  announce(reply.app ? "Type your passphrase in Deadbolt" : enroll ? "Connected" : "Unlocked")
}

/**
 * A "Sign in with …" row picked: the page's content script rings the site's
 * own button for the provider and the menu goes; with no such button, the
 * row says what to look for, and the menu stays.
 */
async function signInWith(i: number, account: Account) {
  // The list may have been rebuilt by an answer that overtook this one: keep the row's line now.
  const sub = rowsEl.querySelectorAll<HTMLElement>("button.row")[i]?.querySelector<HTMLElement>(".sub")
  const reply = await send<SignInReply>({ type: "db:menu-signin", token, ref: account.ref })
  idle()
  relax()
  if (!reply?.ok) return say(reply?.message || "Couldn't do that. Try again.")
  if (reply.found) return
  const name = providerOf(reply.provider).name
  if (sub) sub.textContent = `Look for “Continue with ${name}”`
  say(`Deadbolt couldn't find the page's ${name} button.`)
}


// ---- Keys and presses ----------------------------------------------------------

let passphrasePress: { input: HTMLInputElement; press: number } | undefined
addEventListener("pointerdown", (e) => {
  if (!e.isTrusted) return
  // Any press ends what the keyboard was allowed; only the main button's can earn it back.
  const press = entry.pressed()
  passphrasePress = undefined
  if ((e as PointerEvent).button !== 0) return
  if (mode === "passkey" && e.target instanceof HTMLInputElement && e.target.matches("input.passphrase"))
    passphrasePress = { input: e.target, press }
  pressedAt = e.timeStamp
  pressedScale = scaleMatches()
  // The keyboard may pick after a press only if the press itself would have,
  // and only with focus still in the menu: a press takes none (see below), so
  // one that ended in no pick (dragged off its row, on the caption) leaves
  // nothing for a later Tab in to pick with.
  if (pressedScale && dwell.settled(e.timeStamp)) void confirmScale(e.timeStamp).then((ok) => ok && document.hasFocus() && entry.confirmed(press))
}, true)
// A press leaves focus where it was, in the page's field. Taking it would
// tell the page the moment of the press (its field blurs), and many fields
// redraw on blur (a floating label drops back, an outlined border thins, the
// box changes width): the field moves at the very press, the menu with it,
// and the move cancels the pick (see Dwell). Tab and the user's ↓ in the
// field still bring focus in.
addEventListener("mousedown", (e) => void (e.isTrusted && mode !== "passkey" && e.preventDefault()), true)
addEventListener("focus", (e) => {
  if (e.target !== window) return
  if (e.isTrusted) entry.focused(performance.now())
  // Focus that came in with the keyboard (↓ in the field, or Tab) goes to the
  // list, so a screen reader reads it and its active row. A click brings no
  // focus in (see the mousedown handler above).
  setTimeout(() => {
    if (document.hasFocus() && document.activeElement === document.body && rowsEl.getAttribute("role") === "listbox" && mode === "accounts") rowsEl.focus({ preventScroll: true })
    else if (document.hasFocus() && mode === "passkey" && entry.entered) passkeyFocus(surface)?.focus({ preventScroll: true })
  }, 0)
})
addEventListener("blur", (e) => {
  if (e.target !== window) return
  passphrasePress = undefined
  entry.blurred()
})
// Typing after an early, genuine click may enter once the surface has settled.
// Focus alone (including a page's frame.focus()) grants no keyboard authority.
addEventListener("input", (e) => {
  if (e.isTrusted && mode === "passkey" && passphrasePress?.input === e.target &&
      document.hasFocus() && dwell.settled(e.timeStamp)) entry.confirmed(passphrasePress.press)
})

document.addEventListener("keydown", (e) => {
  if (e.isTrusted) {
    pressedAt = e.timeStamp
    pressedScale = scaleMatches()
  }
  if (mode === "passkey" && e.key !== "Escape") return
  if (e.key === "Escape") {
    e.preventDefault()
    return void send({ type: "db:menu-dismiss", token })
  }
  if (mode === "save") return
  // Tab leaves the list as Escape does: focus goes back to the field, never on into the end of the page.
  if (e.key === "Tab" && mode === "accounts") {
    e.preventDefault()
    return void send({ type: "db:menu-dismiss", token })
  }
  if (e.key === "Enter" || e.key === " ") e.preventDefault()
  const rows = visible()
  if (!rows.length || mode !== "accounts") return
  const at = Math.max(0, rows.indexOf(active))
  if (e.key === "ArrowDown") active = rows[Math.min(at + 1, rows.length - 1)]
  else if (e.key === "ArrowUp") active = rows[Math.max(at - 1, 0)]
  else if (e.key === "Enter") {
    if (!entry.entered) return say("Press ↓ in the field to choose.")
    const el = rowsEl.querySelectorAll<HTMLElement>("button.row")[active]
    if (el && !busy) press(el)
    return void pick(active)
  } else return
  e.preventDefault()
  highlight()
})

function show(reply: MenuLoadReply) {
  if (reply.kind !== "status") {
    unlockSaid = ""
    shownState = undefined
  }
  if (reply.kind === "passkey") {
    mode = "passkey"
    document.body.dataset.mode = mode
    surface.replaceChildren(passkeyCard(reply.prompt, undefined, {
      authorize: async (event) => {
        if (!event.isTrusted || (event instanceof KeyboardEvent || (event instanceof MouseEvent && event.detail === 0)) && !entry.entered) return false
        if (event instanceof KeyboardEvent) { pressedAt = event.timeStamp; pressedScale = scaleMatches() }
        return confirmScale(pressedAt)
      },
      answer: (choice) => send<PasskeyReply>({ type: "pk:surface-choose", token, choice }),
      chosen: () => done(),
      ended: () => done(),
    }))
    return
  }
  if (reply.kind === "offer") return showOffer(reply)
  if (reply.kind === "notice") return showNotice(reply)
  if (mode !== "accounts") return
  dismiss?.el.remove()
  dismiss = null
  if (reply.kind === "status") return showStatus(reply.status, reply.unlock === true, reply.universal === true, reply.site)
  surface.classList.remove("locked")
  if (reply.kind === "forms") return showForms(reply)
  universal = reply.kind === "accounts" && reply.universal === true
  fillsOnly = universal && reply.kind === "accounts" && reply.fillsOnly === true
  signsIn = new Set(reply.kind === "accounts" ? (reply.signsIn ?? []) : [])
  surface.classList.toggle("universal", universal)
  // A new-password box offers one row, a generated password; otherwise the logins.
  // A "Sign in with …" login shows as that; one with a password too gets its fill row first.
  accounts =
    reply.kind === "generate"
      ? [{ generate: true }]
      : [
          ...(reply.passkeys ?? []).map((passkey) => ({ passkey })),
          ...reply.accounts.flatMap((account): Row[] =>
            account.signIn ? [...(account.hasPassword && reply.focused !== "otp" ? [{ account }] : []), { provider: account }] : [{ account }],
          ),
        ]
  focused = reply.kind === "generate" ? "new-password" : reply.focused
  continueAs = reply.kind === "accounts" && reply.continueAs === true && !reply.passkeys?.length
  active = Math.min(active, Math.max(accounts.length - 1, 0))
  if (!accounts.length) {
    listbox(null)
    highlightEl.hidden = true
    rowsEl.replaceChildren(notice(icon("keyhole"), "No logins here", `Nothing saved for ${reply.site}`))
    setSite(reply.site)
    return say("")
  }
  // A screen reader hears what the corner offer's rows do, which its arrows show.
  listbox(reply.kind === "generate" ? "Passwords" : !universal ? "Logins" : fillsOnly ? `Fill on ${reply.site}` : `Sign in to ${reply.site}`)
  siteIcons = reply.kind === "accounts" ? (reply.icons ?? null) : null
  // With site icons off (no icons map from background), show only bundled brand marks (including on corner offers).
  bare = reply.kind === "accounts" && !siteIcons
  revealable = new Set(reply.kind === "accounts" ? (reply.reveal ?? []) : [])
  listedAt = performance.now()
  manyVaults = new Set(accounts.flatMap((a) => ("account" in a ? [a.account.vault] : []))).size > 1
  rowsEl.replaceChildren(...accounts.map(row))
  setSite(reply.site)
  // Fields the user asked to fill by hand: the pick teaches Deadbolt the form (bg/recipes.ts).
  say(reply.kind === "accounts" && reply.teach ? "Your pick teaches Deadbolt this form" : "")
  // The list is already at rest when it opens: no slide on the first paint.
  if (query) for (const [i, r] of Array.from(rowsEl.querySelectorAll<HTMLElement>("button.row")).entries()) r.hidden = !matches(accounts[i], query)
  const left = visible()
  if (left.length && !left.includes(active)) active = left[0]
  highlight()
  if (universal) showUniversal()
  if (query) port?.postMessage({ type: "db:matches", count: left.length })
}

// Into the corner offer, or out of it to the band or the page: the rows only go quiet (see quiet).
surface.addEventListener("pointerenter", (e) => {
  if (e.isTrusted && (universal || mode === "save") && e.timeStamp - resizedAt > REPLAY_MS) port?.postMessage({ type: "db:here" })
})
surface.addEventListener("pointermove", (e) => {
  if (!universal || !moving(e)) return
  pointerHere()
})
/** The pointer is inside the frame: cancel any trailing db:away queued as it approached across the page. */
function pointerHere() {
  if (!pointerAway) return
  pointerAway = false
  port?.postMessage({ type: "db:here" })
}

/** The corner offer's ×, while it shows (menu/corner.ts). */
let dismiss: Dismiss | null = null

/**
 * The pointer is in the page, not on the corner offer (db:away). The frame
 * hears nothing when the pointer leaves it that way, so its own idea of
 * where the pointer is goes stale: the × and the rows go quiet.
 */
function cornerAway() {
  pointerAway = true
  lastPointer = null
  dismiss?.away()
  quiet()
}

/** The pointer isn't on a row (it's in the page, or on the band): the corner offer's rows go quiet again, unless the keyboard is in the list. */
function quiet() {
  if (universal && !(document.hasFocus() && document.activeElement === rowsEl)) highlightEl.hidden = true
}
const quietBand = (e: PointerEvent) => {
  if (!moving(e)) return
  pointerHere()
  quiet()
}
band.addEventListener("pointerenter", quietBand)
band.addEventListener("pointermove", quietBand)
rowsEl.addEventListener("pointerleave", (e) => e.isTrusted && quiet())
// Keyboard focus coming into the list (Tab, or ↓ in the field) lights its active row; a press takes none (see the mousedown handler).
rowsEl.addEventListener("focus", (e) => e.isTrusted && universal && highlight())

/** Last pointer coordinates seen in the corner offer, so OOPIF events with movementX/Y === 0 still register real moves. */
let lastPointer: { x: number; y: number } | null = null
/** When the corner offer opened: suppresses initial stationary pointer replays on open (paired with resizedAt). */
let cornerOpenedAt = -Infinity

/**
 * The person's own pointer moving, not the browser replaying where it was
 * after the frame changed size, nor a pointer resting where the offer came
 * in (see the save offer's real()).
 */
function moving(e: PointerEvent): boolean {
  if (!e.isTrusted) return false
  const sameSpot = lastPointer !== null && e.clientX === lastPointer.x && e.clientY === lastPointer.y
  const moved = e.movementX !== 0 || e.movementY !== 0 || (lastPointer !== null && !sameSpot)
  if (!pointerAway) {
    lastPointer = { x: e.clientX, y: e.clientY }
    return true
  }
  const settled = e.timeStamp - Math.max(resizedAt, cornerOpenedAt) > REPLAY_MS
  const ok = moved || (settled && !sameSpot)
  lastPointer = { x: e.clientX, y: e.clientY }
  return ok
}

/** Where a corner list that scrolls is in its logins: a thin thumb at the tray's edge (see fadeEdges). */
const thumb = h("div", { class: "scroll-thumb", "aria-hidden": "true", hidden: "" })
rowsEl.parentElement!.after(thumb)

/**
 * A corner list that scrolls inside (three logins or more in two rows'
 * room, see cornerHeight): a thin thumb shows where it is, and while it's
 * between rows (it comes to rest on whole ones, menu.css) the edge a row is
 * cut at fades out. Nothing of it reaches the frame's size.
 */
function fadeEdges() {
  const list = rowsEl.parentElement!
  const { scrollTop: top, scrollHeight: all, clientHeight: shown } = list
  const scrolls = universal && mode === "accounts" && shown > 0 && all - shown > 1
  const step = CORNER_ROW + ROW_GAP
  const off = top % step
  const between = off > 0.5 && off < step - 0.5
  list.classList.toggle("more-below", scrolls && between && top + shown < all - 1)
  list.classList.toggle("more-above", scrolls && between && top > 1)
  thumb.hidden = !scrolls
  if (!scrolls) return
  // Inset as the highlight is from the tray's corners, so it never meets their curve.
  const room = Math.max(0, shown - 2 * THUMB_INSET)
  thumb.style.height = `${Math.round((room * shown) / all)}px`
  thumb.style.transform = `translateY(${Math.round(THUMB_INSET + (room * top) / all)}px)`
}
const THUMB_INSET = 6
rowsEl.parentElement!.addEventListener("scroll", fadeEdges, { passive: true })

/**
 * The corner offer: the list's own shell with every login up front, each
 * one click (with every check a pick has) away. One login is one row; more
 * take two rows' room whatever their number (see cornerHeight). The rows
 * stay quiet until the pointer is on one, and its band ends in a × that
 * puts it away for this page load (menu/corner.ts).
 */
function showUniversal() {
  cornerOpenedAt = performance.now()
  lastPointer = null
  // Quiet until the pointer is on a row (its own pointerenter/pointermove lights it), or the keyboard is in the list.
  quiet()
  // It fills its frame, so its rows changing (an unlock listing the logins) resize nothing by themselves: it says its size.
  report()
  fadeEdges()
  dismiss = dismissButton({
    busy: () => busy,
    real: moving,
    press,
    // As a pick: the person's own press, on an offer that had been fully visible and still, and still is.
    async dismiss(e) {
      if (busy) return false
      if (!e.isTrusted || (e.detail === 0 && !entry.entered) || !pressedScale || !dwell.settled(pressedAt)) {
        relax()
        return false
      }
      busy = true
      if (!(await confirmScale(pressedAt))) {
        idle()
        relax()
        return false
      }
      await send({ type: "db:menu-dismiss", token })
      return true
    },
  })
  // At the band's end, or beside the locked row, which has no band.
  const home = surface.classList.contains("locked") ? surface : band
  home.append(dismiss.el)
}

// ---- Addresses and cards ------------------------------------------------------------

/**
 * An identity or card field's menu: the identities ("Home · 123 Main St")
 * or cards ("Visa ••4242 · 08/28") to fill the whole section with. A card
 * says where it goes when that's a payment provider's frame ("Into Stripe
 * on shop.com"), and that Deadbolt may ask for Touch ID first (or, in the
 * browser-only Deadbolt under Strict, for the passphrase).
 */
/** For each identity listed, what of the section it fills (see fillsWords). */
let fills: Record<string, string[]> = {}

function showForms(reply: Extract<MenuLoadReply, { kind: "forms" }>) {
  fills = reply.fills ?? {}
  accounts = reply.form === "card" ? reply.cards.map((card) => ({ card })) : reply.identities.map((identity) => ({ identity }))
  continueAs = false
  active = Math.min(active, Math.max(accounts.length - 1, 0))
  if (!accounts.length) {
    listbox(null)
    highlightEl.hidden = true
    rowsEl.replaceChildren(notice(icon(reply.form === "card" ? "card" : "keyhole"), reply.form === "card" ? "No cards saved" : "No addresses saved", "Add one in Deadbolt"))
    setSite("")
    return say("")
  }
  listbox(reply.form === "card" ? "Cards" : "Addresses")
  bare = false
  rowsEl.replaceChildren(...accounts.map(row))
  // Where a pick goes, always: a payment provider's frames on the site, or the site itself.
  setSite(reply.into ? `Into ${reply.into} on ${reply.site}` : `On ${reply.site}`)
  say(reply.passphrase ? "Deadbolt asks for your passphrase first." : reply.verify ? "Deadbolt may ask for Touch ID." : "")
  if (query) for (const [i, r] of Array.from(rowsEl.querySelectorAll<HTMLElement>("button.row")).entries()) r.hidden = !matches(accounts[i], query)
  const left = visible()
  if (left.length && !left.includes(active)) active = left[0]
  highlight()
}

// ---- A step filled without a pick -----------------------------------------------------

/**
 * "Password filled", "Code filled": a sign-in session filled the next step
 * (see bg/autofill.ts Session), and this pill on the field says so, then goes.
 */
/** Applies field geometry (height/scale, max width, light/dark ground) and updates any mounted resting chip (e.g. showNotice). */
function applyPillGeometry(data: Parameters<typeof setPillGeometry>[0]) {
  setPillGeometry(data)
  const pill = document.querySelector<HTMLElement>(".pill.chip:not(.lifting)")
  if (!pill) return
  pill.classList.toggle("tone-light", pillBox.tone === "light")
  pill.classList.toggle("tone-dark", pillBox.tone === "dark")
  const chipTile = pill.querySelector(".avatar.site")
  if (chipTile) repaintTile(chipTile)
  const label = pill.querySelector<HTMLElement>(".pill-label")
  if (label) label.style.maxWidth = chipLabelMax(!!pill.querySelector(".pill-mark"))
  placePill()
  if (ready) report()
}

function showNotice(notice: Extract<MenuLoadReply, { kind: "notice" }>) {
  mode = "pill"
  surface.classList.add("folded")
  surface.style.visibility = "hidden"
  for (const el of Array.from(surface.children) as HTMLElement[]) el.hidden = true
  const label = h("span", { class: "pill-label" }, notice.label)
  label.dataset.text = notice.label
  label.style.maxWidth = chipLabelMax(true)
  // A chip like a pick's: its own ground, the field's where it has one (db:pill-geometry).
  const pill = h("div", { class: `pill ok chip${pillBox.tone ? ` tone-${pillBox.tone}` : ""}` }, avatar(notice.title), label, h("span", { class: "pill-mark", "aria-hidden": "true" }, icon("check")))
  document.body.append(pill)
  announce(notice.label)
  // Laid out at its place on the field before its size goes: the frame springs onto the chip, not off it.
  placePill()
  report()
  setTimeout(() => done(), FILLED_STAYS_MS + 600)
}


// ---- The save offer --------------------------------------------------------------

let getOfferState: () => OfferState = () => "compact"
/** Re-measures the offer and tells the parent its size (see report). */
let offerSize: () => { width: number; height: number } = () => ({ width: 0, height: 0 })

function showOffer(offer: Extract<MenuLoadReply, { kind: "offer" }>) {
  const handles = renderOffer(
    {
      surface,
      dwell,
      entry,
      send,
      token: () => token,
      port: () => port,
      report,
      done,
      leaveLikeSave,
      fold,
      settle,
      press,
      relax,
      announce,
      confirmScale,
      isBusy: () => busy,
      setBusy: (value) => { busy = value },
      getMode: () => mode,
      setMode: (next) => { mode = next },
      isPressedScale: () => pressedScale,
      getPressedAt: () => pressedAt,
      isPointerAway: () => pointerAway,
      setPointerAway: (value) => {
        if (!value) pointerHere()
        else pointerAway = true
      },
      getResizedAt: () => resizedAt,
    },
    offer,
  )
  getOfferState = handles.state
  offerSize = handles.size
  tuck = handles.tuck
  away = handles.away
}

/** The offer's answer to a click elsewhere in the page, once it's showing. */
let tuck = () => {}
/** The offer's answer to the pointer moving in the page (see db:away). */
let away = () => {}
/** Whether the pointer was last seen in the page, not here (see showOffer). */
let pointerAway = true
/** When the frame last changed size: the browser replays the last pointer position just after. */
let resizedAt = -Infinity
addEventListener("resize", (e) => (resizedAt = e.timeStamp))

// ---- The token ---------------------------------------------------------------------

/**
 * Each load is numbered: only the newest may show, and never over a pick or a
 * press in flight (a late answer would rebuild the list under it). A load
 * asked for while busy (an unlock's Touch ID, a pick) is held, not dropped:
 * it runs the moment the list is free again (see idle).
 */
let loadSeq = 0
let loadPending = false

/** Not busy any more: run the load a busy list held back, if any (see load). */
function idle() {
  busy = false
  if (!loadPending) return
  loadPending = false
  void load()
}

async function load() {
  const seq = ++loadSeq
  if (busy || !token || mode !== "accounts") {
    // Unlocking lists the site's logins the moment it settles (db:menu-refresh).
    if (busy && token && mode === "accounts") loadPending = true
    return
  }
  const reply = await send<MenuLoadReply>({ type: "db:menu-load", token, parent: parentOrigin })
  if (!reply) return
  // A pick began while the answer was in flight: it shows when the pick is done.
  if (busy) return void (loadPending = true)
  if (seq === loadSeq) show(reply)
}

/**
 * The content script that opened this surface posts its token from the parent
 * window. The page is that window too and can post first, so every offer is
 * tried and the first the background accepts wins.
 */
async function claim(offered: string, origin: string, channel: MessagePort | undefined) {
  const reply = await send<MenuLoadReply>({ type: "db:menu-load", token: offered, parent: origin })
  if (token) return
  if (!reply) return say("This menu has expired.")
  token = offered
  parentOrigin = origin
  // Wire the content script's channel before mounting so the queued
  // db:pill-geometry arrives before a notice chip reports its first size.
  let gotPillGeometry: (() => void) | undefined
  const pillReady = reply.kind === "notice" && channel ? new Promise<void>((r) => (gotPillGeometry = r)) : null
  if (channel) {
    port = channel
    channel.onmessage = (e: MessageEvent<{ type?: unknown }>) => {
      const data = e.data as { type?: unknown; query?: unknown; near?: unknown; origin?: unknown; corner?: unknown; geometry?: typeof geometry; check?: number; ok?: boolean }
      if (data?.type === "db:menu-checked" && typeof data.check === "number") placementChecks.get(data.check)?.(data.ok === true)
      else if (data?.type === "db:menu-enter") entry.offered(performance.now(), document.hasFocus())
      else if (data?.type === "db:reveal") {
        const corner = data.corner === true
        applyPillGeometry(data as Parameters<typeof setPillGeometry>[0])
        const origin = typeof data.origin === "string" ? data.origin : "top left"
        for (const el of [surface, ...Array.from(document.querySelectorAll<HTMLElement>(".pill"))].filter((e) => e.style.visibility !== "hidden")) {
          // The surface grows from its corner by the field, a corner offer from
          // its own corner, in place, so nothing of it ever crosses the frame's
          // edge; a pill keeps its own (100% 0, menu.css .pill), so it never grows
          // across the field from its far end.
          if (el === surface) el.style.transformOrigin = corner ? "100% 0" : origin
          if (corner && mode === "save" && getOfferState() === "compact") el.style.borderRadius = `${ROW / 2}px`
          const anim = el.animate(
            reducedMotion()
              ? [{ opacity: 0 }, { opacity: 1 }]
              : corner
                ? [
                    { opacity: 0, transform: "scale(0.96)" },
                    { opacity: 1, transform: "none" },
                  ]
                : [
                    { opacity: 0, transform: "scale(0.96)" },
                    { opacity: 1, transform: "none" },
                  ],
            timing(corner ? MENU_MOTION.openCorner : MENU_MOTION.open),
          )
          // In step with the shadow the content script draws round it, from when it started.
          const at = (data as { at?: unknown }).at
          if (corner && typeof at === "number") anim.currentTime = Math.max(0, Math.min(epochNow() - at, Number(anim.effect?.getTiming().duration) || 0))
          if (corner && mode === "save") {
            const clear = () => { el.style.borderRadius = "" }
            anim.finished.then(clear, clear)
          }
        }
        watchVisibility(dwell, performance.now() + 60)
      } else if (data?.type === "db:menu-geometry" && data.geometry) {
        const was = geometry
        const now = data.geometry
        geometry = now
        if (Number.isFinite(now.offerMax)) {
          if (now.offerMax !== was?.offerMax) document.documentElement.style.setProperty("--offer-max", `${now.offerMax}px`)
          if (mode === "save" && now.visible) report()
        }
        // Only "visible" coming back isn't a move: the parent restarted the
        // wait (a new version) when it changed, not again on recovery.
        if (!was || !now.visible || was.width !== now.width || was.height !== now.height ||
            was.dpr !== now.dpr || was.version !== now.version) dwell.moved(performance.now())
      } else if (data?.type === "db:pill-geometry") {
        applyPillGeometry(data as Parameters<typeof setPillGeometry>[0])
        gotPillGeometry?.()
        gotPillGeometry = undefined
      } else if (data?.type === "db:fold" && mode === "pill") onFold(e.data as Parameters<typeof onFold>[0])
      else if (data?.type === "db:filling") filling = true
      else if (data?.type === "db:menu-flow") {
        const f = data as { state?: unknown; message?: unknown }
        if (f.state === "step" || f.state === "done" || f.state === "stop" || f.state === "failed")
          activeFlow?.push({ state: f.state, ...(typeof f.message === "string" ? { message: f.message } : {}) })
      }
      else if (data?.type === "db:curtain" && mode === "pill") onCurtain((e.data as { plan: CurtainPlan | FoldPlan }).plan)
      else if (data?.type === "db:curtain-end") onCurtainEnd()
      else if (data?.type === "db:filter" && typeof data.query === "string") narrow(data.query)
      // The pointer near the offer pauses its bar, as being on it does.
      else if (data?.type === "db:near") document.body.classList.toggle("near", data.near === true)
      else if (data?.type === "db:tuck") tuck()
      else if (data?.type === "db:away") universal && mode === "accounts" ? cornerAway() : away()
    }
  }
  if (pillReady) await Promise.race([pillReady, new Promise((r) => setTimeout(r, 16))])
  show(reply)
  // Mounting the offer's text starts its font load; measure once it's ready so
  // the compact pill lands at its real width instead of springing from fallback.
  if (reply.kind === "offer" && document.fonts) await Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 50))])
  // Keep the frame exactly as big as the content (fonts load late and change
  // sizes): the visibility guard only trusts a fully visible surface.
  ready = true
  report()
}

addEventListener("message", (e: MessageEvent<{ type?: unknown; token?: unknown }>) => {
  if (window.parent === window || e.source !== window.parent) return
  // The page can send this too, but it only ever makes the menu wait longer.
  if (e.data?.type === "db:menu-moved") return dwell.moved(performance.now())
  if (!token && e.data?.type === "db:menu-token" && typeof e.data.token === "string") void claim(e.data.token, e.origin, e.ports[0])
})
if (window.parent !== window) window.parent.postMessage({ type: "db:menu-ready" }, "*")

// Turning site icons on or off shows in the open menu at once.
onIconSettings(() => void load())

// Unlocking in the app, or a sync, updates the open menu in place; so does
// the unlock this menu asked for, once its site's logins are in hand.
chrome.runtime.onMessage.addListener((message: StatusChanged | MenuRefresh) => {
  if (message?.type === "db:status" || (message?.type === "db:menu-refresh" && !!token && message.token === token)) void load()
})

