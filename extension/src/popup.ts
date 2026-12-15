// Toolbar popup: how Deadbolt is doing, an offer to save or update the login
// just used, this site's logins with Fill and Copy username, and the vault's
// cards and addresses for a checkout (ui/forms.ts). Passwords are never
// copied: anything on the clipboard can be read by every app, and clipboard
// managers keep it. A card's number, expiry and security code can be, for the
// pages whose fields can't be filled: the host copies those itself, marked as
// a secret and cleared after a while.

import { signInEnabled } from "./auth-state"
import { displayIdentity, intent, verbs } from "./ui/intent"
import { ownVault, type FormsChanged, type PickReply, type PopupForms, type PopupReply, type Status, type StatusChanged } from "./messages"
import type { Account } from "./protocol"
import { provider } from "./signin"
import { h, icon, monogram, send } from "./ui/dom"
import { offerCard } from "./ui/offer"
import { passkeyCard } from "./ui/passkey"
import { recordControl, savingOffLine } from "./ui/site-notes"
import { cardRow, identityRow, noAddressesRow, type FormRowHost } from "./ui/forms"
import { MENU_MOTION, MORPH_CSS, reducedMotion, timing } from "./ui/motion"
import { appearanceRows } from "./ui/appearance"
import { signInRow } from "./ui/signin-setting"
import { iconSettings, onIconSettings, type IconSettings } from "./ui/icon-store"
import { siteTile } from "./ui/site-icon"
import { deviceBody, deviceFooter } from "./ui/device-popup"

/**
 * A build-time constant (scripts/build.ts): true only in the fake-host e2e
 * build, whose vault is behind a native host. Every other build's vault is
 * this extension's own, and the native host's screens drop out of it.
 */
declare const DEADBOLT_NATIVE: boolean

const root = document.getElementById("app")!
document.head.append(h("style", {}, MORPH_CSS))
let tabId: number | undefined
let rendered = ""
/** Where rows show site icons; the popup's settings change them. */
let icons: IconSettings = { menu: false, vault: true }
/** The settings show in place of the site's logins. */
let settingsOpen = false
let automatic = false
let revision = 0
/** Restore focus by stable key when the corresponding body control changes. */
let refocus: string | null = null
/** Settings just opened: its first control takes focus on the next paint. */
let focusSettings = false
/** What a screen reader says as it happens ("Copied the username"); outside #app, so a repaint keeps it. */
const live = h("p", { class: "sr-only", role: "status", "aria-live": "polite" })
document.body.append(live)
let liveTimer: ReturnType<typeof setTimeout> | undefined
function announce(text: string) {
  clearTimeout(liveTimer)
  live.textContent = ""
  liveTimer = setTimeout(() => (live.textContent = text), 50)
}
/** Record: a row in Settings, and a bar under the header while the tab records or has a recording waiting (see ui/site-notes.ts). */
const record = recordControl(() => tabId, announce)
/** A login's tile: its site's icon, dithered in the first time this popup shows it, or its letter (see ui/site-icon.ts). */
function tileFor(a: Account, index: number): HTMLElement {
  const url = a.urls.find(Boolean) ?? ""
  if (!icons.vault || !url) return monogram(a.title)
  return siteTile(a.title, url, { reveal: true, once: url, delay: Math.min(index, 8) * 28 })
}

/** The build's readable version, naming the host's too only when they differ. */
function versionText(status: Status): string {
  const manifest = chrome.runtime.getManifest() as chrome.runtime.Manifest & { version_name?: string }
  const extVer = manifest.version_name || manifest.version || ""
  const hostVer = status.state === "ready" ? status.version.split("+")[0] : ""
  if (extVer && hostVer && extVer !== hostVer) return `${extVer} · host ${hostVer}`
  return hostVer || extVer
}

/** The popup's settings: signing in, Appearance, Record, quiet version caption, and Done. */
function settingsBody(status: Status): HTMLElement {
  const done = h("button", { class: "btn", type: "button" }, "Done")
  done.addEventListener("click", () => {
    settingsOpen = false
    refocus = "settings"
    void showView(true)
  })
  const ver = versionText(status)
  return h(
    "section",
    { class: "site settings" },
    group("Signing in", "", [signInRow(automatic, announce)]),
    group("Appearance", "", [
      ...appearanceRows(icons, announce),
      h("p", { class: "hint" }, "Well-known sites' marks come from Simple Icons, bundled; they're their owners' trademarks."),
    ]),
    group("Troubleshooting", "", [record.row]),
    h("div", { class: "buttons settings-foot" }, ver ? h("span", { class: "mono faint settings-version" }, ver) : h("span"), done),
  )
}

const code = (text: string) => h("code", {}, text)

function commandBlock(command: string): HTMLElement {
  const copy = h("button", { class: "icon-button", type: "button", title: "Copy command", "aria-label": "Copy command" }, icon("copy"))
  copy.addEventListener("click", async () => {
    if (!(await writeClipboard(command))) return announce("Couldn't copy.")
    swapIcon(copy, "check")
    announce("Copied the command")
  })
  return h("div", { class: "command" }, h("code", {}, command), copy)
}

/** Writes `text` to the clipboard: whether it could. */
const writeClipboard = (text: string) => navigator.clipboard.writeText(text).then(() => true, () => false)

function swapIcon(button: HTMLElement, name: "check" | "copy") {
  button.replaceChildren(icon(name))
  button.classList.add("confirmed")
  setTimeout(() => {
    button.replaceChildren(icon("copy"))
    button.classList.remove("confirmed")
  }, 1400)
}

// "Open Deadbolt" asks the host to bring the app's window forward, starting
// it when it isn't running (the host's `open-app`). Only a headless or older
// helper says no: then the popup says where to find it instead.
/** A click that is still asking: a second one would start a second request. */
let openingApp = false

async function openApp() {
  if (openingApp) return
  openingApp = true
  announce("Opening Deadbolt.")
  try {
    const opened = await send<boolean>({ type: "db:open-app" })
    if (opened) {
      window.close()
      return
    }
    if (DEADBOLT_NATIVE) showOpenHelp()
  } finally {
    openingApp = false
  }
}

async function unlockFromPopup() {
  if (openingApp) return
  openingApp = true
  // The next ask: what the last one said goes.
  // Taken off in place: a repaint would take the button's focus mid-click.
  openHelp = null
  document.getElementById("open-help")?.remove()
  announce("Unlocking Deadbolt.")
  try {
    const res = await send<{ ok: boolean; app: boolean; cancelled?: boolean; message?: string }>({ type: "db:popup-unlock" })
    if (res?.ok && res.app) {
      window.close()
      return
    }
    if (res?.ok) {
      void render(true)
      return
    }
    if (res?.cancelled) {
      announce("Unlock cancelled.")
      return
    }
    showOpenHelp(res?.message)
  } finally {
    openingApp = false
  }
}

/**
 * Where to find Deadbolt, and `why` it's being said (bg/unlock.ts
 * unlockFailure), for as long as the status it was said in lasts. Part of
 * what's painted: a failed unlock is followed by a status push (the host is
 * asked how Deadbolt stands), and that repaint keeps the note.
 */
let openHelp: { why?: string; state: Status["state"] } | null = null

function showOpenHelp(why?: string) {
  announce(`${why ? `${why} ` : ""}Open Deadbolt from Applications or Spotlight, or run deadbolt unlock.`)
  openHelp = { ...(why ? { why } : {}), state: paintedState }
  paint(painted, false)
}

function openHelpNote(why?: string): HTMLElement {
  return h(
    "section",
    { class: "open-help", id: "open-help" },
    why ? para(why) : null,
    para("Open ", h("strong", {}, "Deadbolt"), " from Applications or Spotlight. From a terminal, ", code("deadbolt unlock"), " unlocks it too."),
  )
}

/** A screen for a status that isn't ready: its title says the status (the header doesn't repeat it), a line, and its one action. */
function state(title: string, ...body: Array<Node | string | null>): HTMLElement {
  return h("section", { class: "state tray" }, h("h2", {}, title), ...body.filter((b): b is Node | string => b !== null))
}

function para(...parts: Array<Node | string>): HTMLElement {
  const p = h("p", { class: "muted" })
  p.append(...parts)
  return p
}

function statusBody(status: Status): HTMLElement | null {
  if (DEADBOLT_NATIVE && !ownVault(status)) return nativeStatusBody(status)
  // This extension's own vault: set up and unlocked here.
  if (status.state === "connecting") return h("div", { role: "status", "aria-label": "Loading vault", "aria-busy": "true" })
  return deviceBody(status, () => void render(true)) ?? null
}

/** The fake-host e2e build's screens: a vault behind `deadbolt browser-host`. */
function nativeStatusBody(status: Status): HTMLElement | null {
  switch (status.state) {
    case "connecting":
      return state("Connecting to Deadbolt…")
    case "not-installed":
      return state(
        "Connect Deadbolt to this browser",
        para("Deadbolt's browser helper isn't installed. Run this in a terminal, then open this menu again:"),
        commandBlock("deadbolt browser install"),
      )
    case "disconnected":
      return state(
        "Reconnecting to Deadbolt…",
        para(status.message || "Deadbolt is restarting or not reachable right now."),
        para("If you moved Deadbolt and this doesn't recover, run:"),
        commandBlock("deadbolt browser install"),
      )
    case "unavailable":
      return state("Deadbolt couldn't start", para(status.detail || "The daemon didn't answer."))
    // Quit, or restarting for an update: nothing to unlock, one thing to do.
    case "stopped":
      return state("Deadbolt isn't running", para("If it's updating, it'll be back in a moment. Otherwise, open it to start it again."), openButton(true))
    case "not-set-up":
      return state("Set up Deadbolt first", para("Create your vault in the Deadbolt app, or run ", code("deadbolt init"), "."), openButton(true))
    // Said once each: the title is the status, the line is how, the button acts.
    case "locked": {
      const unlockBtn = h("button", { class: "btn primary", type: "button" }, status.enroll ? "Connect this browser" : "Unlock")
      unlockBtn.addEventListener("click", () => void unlockFromPopup())
      if (status.enroll) {
        return state(
          "This browser is new to Deadbolt",
          para(status.touchId ? "Approve it once with Touch ID" : "Approve it once in the Deadbolt app", ". Until then, nothing fills here."),
          unlockBtn,
        )
      }
      return state(
        "Deadbolt is locked",
        // `touchId` is quick unlock: Touch ID, or "With this Mac" on a Mac without it.
        para(status.touchId ? "Quick unlock works here, or open the Deadbolt app." : "Deadbolt opens for your passphrase. The browser never asks for it."),
        unlockBtn,
      )
    }
    case "ready":
      return null
  }
}

function openButton(primary: boolean): HTMLElement {
  const b = h("button", { class: `btn${primary ? " primary" : ""}`, type: "button" }, "Open Deadbolt")
  b.addEventListener("click", () => void openApp())
  return b
}

function accountRow(a: Account, reply: PopupReply, primary: () => boolean, index = 0, multiVault = false): HTMLElement {
  // One that signs in with another account and has no password has nothing to fill.
  const fillable = a.hasPassword || !a.signIn
  const action = intent(fillable ? { account: a } : { provider: a }, new Set(reply.signsIn))
  const expected = reply.documentId && reply.origin ? { documentId: reply.documentId, origin: reply.origin, submit: action === "signIn" } : undefined
  const fill = h("button", { class: `btn${primary() ? " primary" : ""}`, type: "button" }, verbs[action])
  const copy = h(
    "button",
    {
      class: "icon-button",
      type: "button",
      title: a.username ? "Copy username" : "No username",
      "aria-label": a.username ? `Copy username ${a.username}` : "No username",
    },
    icon("copy"),
  )
  copy.dataset.focus = `copy-${a.ref}`
  fill.dataset.focus = `pick-${a.ref}`
  fill.setAttribute("aria-label", `${verbs[action]} · ${displayIdentity(a)}`)
  // "Sign in with Google · alex@gmail.com" for a login that signs in with another account.
  const via = a.signIn ? `Sign in with ${provider(a.signIn.provider).name}${a.signIn.account ? ` · ${a.signIn.account}` : ""}` : ""
  const vault = multiVault ? a.vault : ""
  const sub = via && !a.hasPassword ? [vault, via].filter(Boolean).join(" · ") : [a.username ? a.title : "No username", vault, a.hasTotp ? "2FA" : "", via].filter(Boolean).join(" · ")
  const row = h(
    "div",
    { class: "account" },
    tileFor(a, index),
    h("div", { class: "account-text" }, h("div", { class: "account-title", title: displayIdentity(a) }, displayIdentity(a)), h("div", { class: "account-sub", title: sub }, sub)),
    a.username ? copy : null,
    fill,
  )
  copy.addEventListener("click", async () => {
    if (!a.username) return
    if (!(await writeClipboard(a.username))) return announce("Couldn't copy.")
    swapIcon(copy, "check")
    announce("Copied the username")
  })
  fill.addEventListener("click", async () => {
    if (tabId === undefined) return
    fill.setAttribute("disabled", "")
    fill.textContent = action === "fill" ? "Filling…" : "Signing in…"
    const reply = await send<PickReply>(fillable ? { type: "db:popup-fill", tabId, ref: a.ref, expected } : { type: "db:popup-signin", tabId, ref: a.ref })
    fill.textContent = verbs[action]
    if (reply?.ok) return window.close()
    fill.removeAttribute("disabled")
    showError(reply?.message || "Couldn't fill.")
    const error = document.getElementById("error")
    if (error && row.isConnected) row.after(error)
  })
  return row
}

function showError(message: string) {
  const el = document.getElementById("error")
  if (!el) return
  el.textContent = message
  el.hidden = false
  announce(message)
}

const formRows: FormRowHost = {
  tab: () => tabId,
  announce,
  error: showError,
  filled: () => window.close(),
  copied(text) {
    const aside = document.getElementById("cards-aside")
    if (!aside) return
    const before = aside.dataset.rest ?? ""
    aside.textContent = text
    aside.classList.add("copied")
    clearTimeout(copiedTimer)
    copiedTimer = setTimeout(() => {
      aside.textContent = before
      aside.classList.remove("copied")
    }, 4000)
  },
  write: (text) => writeClipboard(text),
}
let copiedTimer: ReturnType<typeof setTimeout> | undefined

let filter = ""
let filterScope = ""
function loginGroup(reply: PopupReply, primary: () => boolean, multiVault: boolean) {
  const rows = reply.accounts.map((a, i) => accountRow(a, reply, primary, i, multiVault))
  const section = group("Logins", "", rows)
  if (rows.length <= 5) return section
  const search = h("input", { type: "search", class: "site-filter", placeholder: "Filter this site", "aria-label": "Filter this site", "data-focus": "filter" })
  const empty = h("p", { class: "empty", role: "status" }, "No matching logins")
  const primaryRow = rows.some(row => row.querySelector(".primary"))
  const update = () => {
    filter = search.value
    const query = filter.trim().toLowerCase()
    let found = false
    for (const row of rows) {
      row.hidden = !row.querySelector(".account-text")?.textContent?.toLowerCase().includes(query)
      row.querySelector(".btn")?.classList.toggle("primary", primaryRow && !row.hidden && !found)
      if (!row.hidden) found = true
    }
    empty.hidden = found
  }
  section.querySelector(".list")!.before(search)
  section.querySelector(".tray")!.append(empty)
  search.value = filter
  search.addEventListener("input", update)
  update()
  return section
}

/** A named list of rows; `aside`: what its head says on the right ("Into Stripe"). */
function group(label: string, aside: string, rows: HTMLElement[], asideId?: string): HTMLElement {
  const showAside = Boolean(aside || asideId)
  return h(
    "div",
    { class: "group" },
    h(
      "div",
      { class: "section-head" },
      h("span", { class: "label" }, label),
      showAside ? h("span", { class: "mono muted", ...(asideId ? { id: asideId, "data-rest": aside } : {}) }, aside) : null,
    ),
    h("div", { class: "tray" }, h("div", { class: "list" }, ...rows)),
  )
}

/**
 * The site's logins, and the vault's cards and addresses. Logins come first
 * unless the page is a checkout with no login form showing: then what the
 * page asks for does. Cards and addresses list on any page, as what the
 * vault has (a card's copy needs no fields); each gets Fill where the page
 * has fields for it. A page with an address form and no address saved says
 * so, with a way to add one. With an offer showing, its Save is the one
 * primary button; else the first Fill is.
 */
function siteBody(reply: PopupReply): HTMLElement | null {
  if (reply.unfillable === "scheme") return state("Nothing to fill here", para("Open a website to see its logins."))
  if (reply.unfillable === "insecure")
    return state("Not a secure page", para(`Deadbolt fills only on https pages and local dev hosts. ${reply.host ?? "This page"} uses plain http.`))
  const error = h("p", { class: "error", id: "error", role: "status" })
  error.hidden = !reply.error
  if (reply.error) error.textContent = reply.error
  const forms: PopupForms | undefined = reply.forms
  const cardFill = !!forms?.cardFill && forms.cards.length > 0
  // The page has an address form, with or without an address saved to fill it.
  const identityFill = !!forms?.identityFill
  const checkout = cardFill || identityFill
  const hasForms = Boolean(forms?.cards.length || forms?.identities.length)
  const multiVault = new Set(reply.accounts.map((a) => a.vault).filter(Boolean)).size > 1
  let free = !reply.offer
  const primary = () => {
    const mine = free
    free = false
    return mine
  }
  const logins = () =>
    reply.accounts.length
      ? [loginGroup(reply, primary, multiVault), reply.accounts.some((a) => a.recipe) ? resetLearnedButton() : null]
      : // A checkout's cards or an active first-login save offer say enough on their own.
        checkout || reply.offer
        ? []
        : [
            h(
              "div",
              { class: "group group-empty" },
              h("div", { class: "section-head" }, h("span", { class: "label" }, "Logins")),
              h("div", { class: "tray" },
                h("span", { class: "empty" }, "None saved"),
                hasForms ? null : h("p", { class: "empty-hint" }, "Sign in and Deadbolt offers to save it."),
              ),
            ),
          ]
  const cards = () =>
    forms?.cards.length
      ? [group("Cards", forms.cardFill?.into ? `Into ${forms.cardFill.into}` : "", forms.cards.map((c) => cardRow(formRows, c, { fill: cardFill, primary: cardFill && primary() })), "cards-aside")]
      : []
  const addresses = () =>
    forms?.identities.length
      ? [group("Addresses", "", forms.identities.map((i) => identityRow(formRows, i, { fill: identityFill, primary: identityFill && primary() })))]
      : identityFill
        ? [group("Addresses", "", [noAddressesRow(() => void openApp())])]
        : []
  // Built in the order shown, so the first Fill down the popup is the primary one.
  // On a checkout with no login form, what the page asks for goes first; what it has no fields for stays under the logins.
  const first = checkout && !forms?.loginForm
  const sections = first
    ? [...(cardFill ? cards() : []), ...(identityFill ? addresses() : []), ...logins(), ...(cardFill ? [] : cards()), ...(identityFill ? [] : addresses())]
    : [...logins(), ...cards(), ...addresses()]
  if (!sections.length && !reply.error) return null
  return h("section", { class: "site" }, ...sections, error)
}

/**
 * A form the user taught Deadbolt on this page (content/recipe.ts): forget
 * it, and the page is left to the scan again.
 */
function resetLearnedButton(): HTMLElement {
  const b = h("button", { class: "link learned", type: "button", title: "Deadbolt learned this page's sign-in form when you filled it by hand" }, "Reset learned form")
  b.addEventListener("click", async () => {
    if (tabId === undefined) return
    b.setAttribute("disabled", "")
    const ok = await send<boolean>({ type: "db:popup-recipe-reset", tabId })
    announce(ok ? "Deadbolt forgot this form" : "Nothing to reset")
    void render(true)
  })
  return b
}

/**
 * The tab's page has no content script answering: it was open before this
 * build of the extension loaded and couldn't be given one (bg/reinject.ts).
 * Nothing fills there until it reloads, so the popup says so and offers to.
 */
function refreshBar(): HTMLElement {
  const refresh = h("button", { class: "btn", type: "button" }, "Refresh tab")
  refresh.addEventListener("click", () => {
    if (tabId === undefined) return
    refresh.disabled = true
    void chrome.tabs.reload(tabId).then(() => window.close(), () => (refresh.disabled = false))
  })
  return h("div", { class: "tab-bar", role: "status" }, h("span", { class: "tab-text" }, "Refresh this tab so Deadbolt can fill here."), refresh)
}

/** Opens and closes the popup's settings. */
function settingsButton(): HTMLElement {
  const b = h("button", { class: `icon-button${settingsOpen ? " on" : ""}`, type: "button", title: "Settings", "aria-label": "Settings", "aria-pressed": String(settingsOpen), "data-focus": "settings" }, icon("gear"))
  b.addEventListener("click", () => {
    const opening = !settingsOpen
    settingsOpen = opening
    // Opening puts the caret in Settings' first control; closing gives the
    // gear its focus back.
    refocus = opening ? null : "settings"
    focusSettings = opening
    void showView(true)
  })
  return b
}

// A local Settings switch must not cancel the initial vault load or
// trigger another one. Only a newer load supersedes its reply.
let generation = 0
async function render(changed = false, snapshot?: PopupReply) {
  const request = ++generation
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (request !== generation) return
  const id = tab?.id
  const reply = snapshot ?? (id === undefined ? null : await send<PopupReply>({ type: "db:popup-load", tabId: id }))
  if (request !== generation) return
  tabId = id
  void record.refresh()
  painted = reply
  await showView(changed)
}

async function showView(changed: boolean) {
  const request = ++revision
  // Resolve all three switches before the first Settings paint.
  if (settingsOpen) {
    const [enabled, appearance] = await Promise.all([signInEnabled(), iconSettings()])
    if (revision !== request) return
    automatic = enabled
    icons = appearance
  }
  paint(painted, changed)
}

/**
 * Swap whole columns, including the footer. Both sample one spring: the
 * outgoing ink reaches zero at the exact offset where the new ink starts.
 * The band and its controls are outside this coordinate system.
 */
function switchView(old: HTMLElement, view: HTMLElement) {
  const dir = settingsOpen ? 1 : -1
  const reduced = reducedMotion()
  const clock = timing(MENU_MOTION.toolbar)
  const cut = 0.46
  const travel = reduced ? 0 : dir * 12
  const { height } = old.getBoundingClientRect()
  const previous = root.querySelector<HTMLElement>(".view-exit")
  // On an immediate reversal the column we're returning to can still be
  // the one on screen. Continue from its current pose instead of flashing.
  const pose = (el: HTMLElement) => {
    const { opacity, translate } = getComputedStyle(el)
    return { opacity: Number(opacity), translate }
  }
  const returning = previous && pose(previous)
  previous?.remove()
  const from = pose(old)
  for (const a of old.getAnimations()) a.cancel()
  // Keep the outgoing tray mounted: reattaching it restarts the copy
  // icons' entrance animation and loses the list's scroll position.
  old.inert = true
  old.className = "view-exit"
  old.before(view)
  window.scrollTo(0, 0)
  const box = view.getBoundingClientRect()
  const rest = { opacity: 1, translate: "0px" }
  if (returning?.opacity) {
    old.remove()
    view.animate([returning, rest], clock)
  } else {
    old.style.top = `${box.top - root.getBoundingClientRect().top}px`
    const out = { opacity: 0, translate: `${-travel}px` }
    const into = { opacity: 0, translate: `${travel}px` }
    const exit = old.animate([{ ...from, easing: "ease-in" }, { ...out, offset: cut }, out], { ...clock, fill: "both" })
    const remove = () => old.remove()
    exit.finished.then(remove, remove)
    view.animate([into, { ...into, offset: cut, easing: "ease-out" }, rest], clock)
  }
  if (height !== box.height) {
    // Grow before the taller column arrives, contract only after it leaves.
    // The Done button should never straddle the lower edge of the window.
    const bound = height < box.height ? "maxHeight" : "minHeight"
    const start = { [bound]: `${height}px` }
    const end = { [bound]: `${box.height}px` }
    const frames = height < box.height
      ? [{ ...start, easing: "ease-in-out" }, { ...end, offset: cut }, end]
      : [start, { ...start, offset: cut, easing: "ease-in-out" }, end]
    view.animate(reduced ? [start, { ...start, offset: cut }, { ...end, offset: cut }, end] : frames, clock)
  }
}

/** Latest vault snapshot, also used for local navigation. */
let painted: PopupReply | null = null
let paintedState: Status["state"] = "connecting"
let paintedSettings = false

function paint(reply: PopupReply | null, changed: boolean) {
  const status: Status = reply?.status ?? { state: "disconnected", message: "The extension's background worker didn't answer." }
  painted = reply
  paintedState = status.state
  // Said of another state: Deadbolt has moved on since.
  if (openHelp && openHelp.state !== status.state) openHelp = null

  // Status pushes re-render; skip it when nothing visible changed. The tab and
  // the page's host count: switching tabs, or a host-only page (no site yet),
  // is another popup's worth of rows.
  const key = JSON.stringify([tabId, status, reply?.site, reply?.host, reply?.accounts, reply?.signsIn, reply?.documentId, automatic, reply?.forms, reply?.unfillable, reply?.unreachable, reply?.error, reply?.offer, reply?.passkey, reply?.savingOff, settingsOpen, icons.menu, icons.vault, openHelp])
  if (key === rendered && !changed) return
  const previous = root.querySelector<HTMLElement>(".view")
  const switchedView = previous && settingsOpen !== paintedSettings && typeof previous.animate === "function"
  paintedSettings = settingsOpen
  rendered = key
  const scope = JSON.stringify([tabId, reply?.site, status.state])
  if (scope !== filterScope) filter = ""
  filterScope = scope
  const focused = document.activeElement
  const selection = focused instanceof HTMLInputElement && focused.type === "search" ? [focused.selectionStart, focused.selectionEnd] : null
  refocus ??= (focused as HTMLElement | null)?.dataset.focus ?? null
  // Built only for a paint that happens: Settings takes Record's one row, and a login's tile its one reveal.
  const body = settingsOpen ? settingsBody(status) : (statusBody(status) ?? (reply ? siteBody(reply) : null))

  // "Open Deadbolt" asks the host over its native port, which a missing or
  // unreachable helper never answers (bg/host.ts openApp): those states say
  // how to install it instead. Locked and not set up have their own button.
  // Settings ends in its own Done: one footer at a time.
  const canOpen = DEADBOLT_NATIVE && !settingsOpen && !ownVault(status) && status.state !== "not-installed" && status.state !== "disconnected" && status.state !== "locked" && status.state !== "not-set-up" && status.state !== "stopped"
  const open = canOpen ? h("button", { class: "link", type: "button" }, "Open Deadbolt", icon("arrow")) : null
  open?.addEventListener("click", () => void openApp())
  // The header names the site while ready; any other status is the body's title.
  const hostLabel = status.state === "ready" && !reply?.unfillable ? reply?.passkey?.rpId || reply?.site || reply?.host || "" : ""
  // The header and recording controls have a lifetime independent of page reports.
  let header = root.querySelector<HTMLElement>(".top")
  if (!header) {
    header = h("header", { class: "top" }, h("span", { class: "logo", "aria-hidden": "true" }, icon("keyhole")), h("h1", { class: "brand" }, "Deadbolt"), h("span", { class: "top-site" }), settingsButton())
    root.append(header, record.bar)
  }
  const aside = header.querySelector<HTMLElement>(".top-site")!
  aside.textContent = hostLabel
  aside.hidden = !hostLabel
  const gear = header.querySelector("button")!
  gear.classList.toggle("on", settingsOpen)
  gear.setAttribute("aria-pressed", String(settingsOpen))
  const scrolls = new Map(Array.from(root.querySelectorAll<HTMLElement>(".group"), group =>
    [group.querySelector(".label")?.textContent, group.querySelector(".list")?.scrollTop ?? 0] as const))
  const body2 = h(
    "div",
    { class: "body" },
    ...(settingsOpen
      ? [body]
      : reply?.passkey
        ? [
            // Touch ID, or the page, takes it from here.
            passkeyCard(reply.passkey, tabId, { chosen: () => window.close(), ended: () => void render(true) }),
          ]
        : [
            reply?.offer ? offerCard(reply.offer, tabId, () => void render(true)) : null,
            body,
            reply?.savingOff && !reply.offer ? savingOffLine(reply.savingOff, tabId, () => void render(true)) : null,
            DEADBOLT_NATIVE && openHelp ? openHelpNote(openHelp.why) : null,
          ]),
  )
  const view = previous && !switchedView ? previous : h("div", { class: "view" })
  view.replaceChildren()
  if (reply?.unreachable && !settingsOpen) view.append(refreshBar())
  view.append(body2)
  if (open) view.append(h("footer", { class: "bottom" }, open))
  if (ownVault(status) && status.state === "ready" && !settingsOpen) view.append(deviceFooter(() => void render(true)))
  if (switchedView) switchView(previous, view)
  else {
    if (!previous) root.append(view)
    for (const group of body2.querySelectorAll<HTMLElement>(".group")) {
      const list = group.querySelector(".list")
      if (list) list.scrollTop = scrolls.get(group.querySelector(".label")?.textContent) ?? 0
    }
  }
  if (refocus) {
    const control = root.querySelector<HTMLElement>(`[data-focus="${CSS.escape(refocus)}"]`)
    control?.focus({ preventScroll: true })
    if (selection && control instanceof HTMLInputElement) control.setSelectionRange(selection[0], selection[1])
  }
  refocus = null
  // Settings opens on its first control, so the keys work at once.
  if (focusSettings) {
    focusSettings = false
    root.querySelector<HTMLElement>(".settings input, .settings button")?.focus({ preventScroll: true })
  }
}

// The settings, here or in another popup, show at once; a switch toggled here keeps its focus through the repaint.
onIconSettings((now) => {
  icons = now
  refocus ??= (document.activeElement as HTMLElement | null)?.dataset.focus ?? null
  void render()
})
// And the page's fields: a card form a checkout draws while the popup is open gets its Fill.
chrome.runtime.onMessage.addListener((message: StatusChanged | FormsChanged | { type: "pk:changed"; tabId: number }) => {
  if (message?.type === "pk:changed" && message.tabId === tabId && document.querySelector(".passkey-prompt")) return window.close()
  if (message?.type === "db:status") {
    const { status } = message
    // A popup load asks the native helper to reconnect. A failed connection
    // broadcasts this very status before the load returns; use it directly.
    if (DEADBOLT_NATIVE && (status.state === "not-installed" || status.state === "disconnected"))
      return void render(false, { status, accounts: [] })
    void render()
  } else if (message?.type === "db:forms-changed" && message.tabId === tabId) void render()
})

// Escape closes Settings and gives the gear its focus back, as Done does.
document.addEventListener("keydown", (event) => {
  if (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !(event.target instanceof HTMLInputElement || event.target instanceof HTMLTextAreaElement)) {
    const input = root.querySelector<HTMLInputElement>(".site-filter")
    if (input) {
      event.preventDefault()
      input.focus()
    }
  }
  if (event.key !== "Escape" || !settingsOpen) return
  event.preventDefault()
  root.querySelector<HTMLButtonElement>('[data-focus="settings"]')?.focus({ preventScroll: true })
  focusSettings = false
  settingsOpen = false
  refocus = "settings"
  void showView(true)
})

// The chrome and settings are usable while the local vault wakes up.
if (!DEADBOLT_NATIVE) paint({ status: { state: "connecting" }, accounts: [] }, false)
void iconSettings().then((now) => {
  icons = now
  if (paintedState === "ready" && !settingsOpen) void showView(false)
})
void render()
