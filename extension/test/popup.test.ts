// The toolbar popup's own page: what it shows for the tab in front, and what
// a repaint is owed to.
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import type { PopupForms, PopupReply } from "../src/messages"
import { ACCOUNTS, CARDS, IDENTITIES, VISA_REF, installChrome, settle, type FakeChrome } from "./chrome"

// happy-dom's own animations reject their `finished` promise when the next
// paint cancels them, which a browser's popup ignores: land them at once.
const animate = Element.prototype.animate
const instantAnimate = (() => ({ finished: Promise.resolve(), cancel() {}, commitStyles() {}, play() {}, pause() {} })) as unknown as Element["animate"]

// Most of these are the native host's screens, which only the fake-host e2e
// build has (DEADBOLT_NATIVE); "the extension's own vault" below is the build
// that ships.
const flags = globalThis as unknown as { DEADBOLT_NATIVE: boolean }
flags.DEADBOLT_NATIVE = true

const root = document.createElement("div")
root.id = "app"
document.body.append(root)

let fake: FakeChrome
let reply: PopupReply | null = null
/** What the background answers the popup's other messages with, by type. */
let answers: Record<string, unknown> = {}
fake = installChrome()
fake.runtimeAnswer = (message) => {
  const type = (message as { type: string }).type
  return type === "db:popup-load" ? reply : answers[type]
}
// Nothing here may reach the real clipboard.
const clipboard: string[] = []
Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async (text: string) => void clipboard.push(text) } })
// The popup reads #app and paints as it loads.
Element.prototype.animate = instantAnimate
try {
  await import("../src/popup")
  await settle()
} finally {
  Element.prototype.animate = animate
}
beforeAll(() => {
  Element.prototype.animate = instantAnimate
})
afterAll(() => {
  Element.prototype.animate = animate
  flags.DEADBOLT_NATIVE = false
})

/** The background's status push, which repaints the popup. */
async function push() {
  for (const listener of fake.listeners) listener({ type: "db:status", status: { state: "connecting" } }, {} as chrome.runtime.MessageSender, () => {})
  await settle()
}

const loaded = (over: Partial<PopupReply> = {}): PopupReply => ({ status: { state: "ready", version: "0.4.0+7" }, accounts: [], ...over })
/** The footer's "Open Deadbolt": only where the host can be asked to open it. */
const openLink = () => root.querySelector(".bottom .link")

describe("what repaints the popup", () => {
  test("a missing helper can report its own failed reconnect without triggering another", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded({ site: "example.com", accounts: ACCOUNTS })
    await push()
    const before = sentOf("db:popup-load").length
    for (const status of [{ state: "not-installed" }, { state: "disconnected", message: "Helper stopped." }] as const) {
      for (const listener of fake.listeners) listener({ type: "db:status", status }, { id: chrome.runtime.id }, () => {})
      await settle()
      expect(root.querySelector(".command code")?.textContent).toBe("deadbolt browser install")
      expect(root.querySelectorAll(".account")).toHaveLength(0)
      expect(sentOf("db:popup-load")).toHaveLength(before)
    }
  })

  test("a long site list filters locally, retaining the query and action on refresh", async () => {
    const accounts = Array.from({ length: 6 }, (_, i) => ({ ...ACCOUNTS[0], ref: String(i), username: `reader${i}@example.test` }))
    reply = loaded({ site: "example.test", accounts, signsIn: ["4"] })
    await push()
    const input = root.querySelector<HTMLInputElement>(".site-filter")!
    input.focus()
    input.value = "reader4"
    input.dispatchEvent(new Event("input"))
    expect(texts(".account:not([hidden]) .btn")).toEqual(["Sign in"])
    reply = { ...reply, signsIn: [] }
    await push()
    expect(root.querySelector<HTMLInputElement>(".site-filter")?.value).toBe("reader4")
    expect(document.activeElement?.className).toBe("site-filter")
    expect(texts(".account:not([hidden]) .btn")).toEqual(["Fill only"])
    reply = loaded({ site: "example.test", accounts: accounts.slice(0, 5) })
    await push()
    expect(root.querySelector(".site-filter")).toBeNull()
  })

  test("another tab, with the same reply, is another popup's worth of rows", async () => {
    reply = loaded({ site: "example.com" })
    fake.tabs = { 1: { active: true, windowId: 7 }, 2: { active: false, windowId: 7 } }
    await push()
    const first = root.querySelector(".body")
    const header = root.querySelector(".top")
    expect(first !== null).toBe(true)
    // The same tab and the same reply: nothing to paint.
    await push()
    expect(root.querySelector(".body") === first).toBe(true)
    // Another tab in front: its popup, even with a reply that looks the same.
    fake.tabs = { 1: { active: false, windowId: 7 }, 2: { active: true, windowId: 7 } }
    await push()
    expect(root.querySelector(".body") !== first).toBe(true)
    expect(root.querySelector(".top") === header).toBe(true)
    expect(sentOf("db:popup-load").at(-1)).toMatchObject({ type: "db:popup-load", tabId: 2 })
  })

  test("a host-only page's host is part of it", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded({ unfillable: "insecure", host: "192.168.1.10", accounts: [] })
    await push()
    expect(root.textContent).toContain("192.168.1.10")
    const before = root.querySelector(".body")
    // Another host, the same reply's shape: the popup says the new one.
    reply = loaded({ unfillable: "insecure", host: "example.com", accounts: [] })
    await push()
    expect(root.querySelector(".body") !== before).toBe(true)
    expect(root.textContent).toContain("example.com")
    expect(root.textContent).not.toContain("192.168.1.10")
  })
})

describe("Open Deadbolt", () => {
  test("shows where the host answers, and never where it can't", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded()
    await push()
    expect(openLink()).not.toBeNull()
    // Deadbolt says it couldn't start: the helper is there to ask.
    reply = loaded({ status: { state: "unavailable", detail: "The daemon didn't answer." } })
    await push()
    expect(openLink()).not.toBeNull()
    // No helper installed, or none answering: nothing to ask.
    for (const status of [{ state: "not-installed" }, { state: "disconnected", message: "Deadbolt's browser helper stopped." }] as const) {
      reply = loaded({ status })
      await push()
      expect(openLink()).toBeNull()
      // Neither state is without its own way out: the install command.
      expect(root.textContent).toContain("deadbolt browser install")
    }
    // Locked and not set up have their own button in the body, not the footer.
    for (const status of [{ state: "locked", detail: "Unlock Deadbolt" }, { state: "not-set-up" }] as const) {
      reply = loaded({ status })
      await push()
      expect(openLink()).toBeNull()
      expect(root.querySelector(".state .btn")).not.toBeNull()
    }
  })
})

const texts = (selector: string) => [...root.querySelectorAll(selector)].map((el) => el.textContent)
const sentOf = (type: string) => fake.sent.filter((m) => (m as { type: string }).type === type)
const click = async (el: Element | null | undefined) => {
  ;(el as HTMLElement).click()
  await settle()
}

describe("the popup's chrome", () => {
  test("names the site in the header while ready, tucks version into Settings, and lets the body's title say any other status", async () => {
    fake.tabs = { 1: { active: true, windowId: 7 } }
    reply = loaded({ site: "example.com", accounts: ACCOUNTS })
    await push()
    expect(root.querySelector(".top .pill")).toBeNull()
    expect(texts(".top .top-site")).toEqual(["example.com"])
    // Settings is the header's one control; the footer carries only Open Deadbolt, never version clutter.
    expect([...root.querySelectorAll(".top button")].map((b) => b.getAttribute("aria-label"))).toEqual(["Settings"])
    expect(root.textContent).not.toContain("never copies passwords")
    expect(root.querySelector(".bottom .mono")).toBeNull()
    expect(openLink()).not.toBeNull()
    // Version lives quietly inside Settings beside Done. Opening it needn't reload the page.
    const loads = sentOf("db:popup-load").length
    const band = root.querySelector(".top")!
    await click(root.querySelector('.top button[aria-label="Settings"]'))
    expect(sentOf("db:popup-load")).toHaveLength(loads)
    expect(root.querySelector(".top")).toBe(band)
    expect(texts(".top .top-site:not([hidden])")).toEqual(["example.com"])
    expect(texts(".settings-version")).toEqual(["1.0.0 · host 0.4.0"])
    // Settings ends in its own Done: no second footer under it.
    expect(openLink()).toBeNull()
    await click([...root.querySelectorAll(".settings .btn")].find((b) => b.textContent === "Done"))
    expect(openLink()).not.toBeNull()
    expect(root.querySelector(".top")).toBe(band)
    expect(document.activeElement).toBe(band.querySelector("button"))
    for (const [status, said, action] of [
      [{ state: "locked", detail: "Unlock Deadbolt" }, "Deadbolt is locked", "Unlock"],
      [{ state: "locked", enroll: true, touchId: true }, "This browser is new to Deadbolt", "Connect this browser"],
      [{ state: "not-installed" }, "Connect Deadbolt to this browser", null],
      [{ state: "not-set-up" }, "Set up Deadbolt first", "Open Deadbolt"],
    ] as const) {
      reply = loaded({ status })
      await push()
      // Said once: the body's title is the status, and the header repeats nothing of it.
      expect(texts(".state h2")).toEqual([said])
      expect(texts(".state .btn")).toEqual(action ? [action] : [])
      expect(root.querySelector(".top .top-site:not([hidden]), .top .pill")).toBeNull()
      // Nothing to open: no empty footer bar under the state.
      expect(root.querySelector(".bottom")).toBeNull()
    }
  })

  test("Record is a named row in Settings, and asks nothing while it idles", async () => {
    answers = { "db:popup-record": { state: "off" }, "db:popup-learn": { ok: true } }
    reply = loaded({ site: "example.com", accounts: ACCOUNTS })
    await push()
    expect(root.querySelector("button.record")).toBeNull()
    expect(root.querySelector<HTMLElement>(".record-bar")?.hidden).toBe(true)
    const asked = sentOf("db:popup-record").length
    await new Promise((resolve) => setTimeout(resolve, 1150))
    expect(sentOf("db:popup-record").length).toBe(asked)

    await click(root.querySelector('.top button[aria-label="Settings"]'))
    const row = root.querySelector(".settings .action-row")
    expect(row?.querySelector(".title")?.textContent).toBe("Record this tab")
    expect(row?.querySelector("button.record")?.textContent).toBe("Record")
    // A status push that changes nothing leaves Settings as it is, Record's row and all.
    await push()
    expect(root.querySelector(".settings .action-row")).toBe(row)
    // Open, Settings says nothing about the vault's state in the header.
    expect(root.querySelector(".top .pill")).toBeNull()
    await click(row?.querySelector("button.record"))
    expect(sentOf("db:popup-learn").at(-1)).toEqual({ type: "db:popup-learn", on: true, tabId: 1 })
    await click([...root.querySelectorAll(".settings .btn")].find((b) => b.textContent === "Done"))
  })

  test("a recording shows under the header, with Stop, and its clock runs", async () => {
    answers = { "db:popup-record": { state: "on", host: "example.com", startedAt: Date.now() - 42_000, until: Date.now() + 60_000, steps: 3 } }
    reply = loaded({ site: "example.com", accounts: ACCOUNTS, error: "repaint" })
    await push()
    const bar = root.querySelector<HTMLElement>('.record-bar[data-state="on"]')
    expect(bar?.hidden).toBe(false)
    expect(bar?.querySelector(".record-text")?.textContent).toMatch(/^Recording · 0:4\d$/)
    expect([...(bar?.querySelectorAll("button") ?? [])].map((b) => b.textContent)).toEqual(["Stop"])
    const asked = sentOf("db:popup-record").length
    await new Promise((resolve) => setTimeout(resolve, 1150))
    expect(sentOf("db:popup-record").length).toBeGreaterThan(asked)
    // A page no extension can script: the row says why; no bar.
    answers = { "db:popup-record": { state: "blocked", message: "Chrome doesn't let extensions into this page." } }
    reply = loaded({ unfillable: "scheme" })
    await push()
    expect(root.querySelector<HTMLElement>(".record-bar")?.hidden).toBe(true)
    await click(root.querySelector('.top button[aria-label="Settings"]'))
    expect(root.querySelector(".settings .action-row .sub")?.textContent).toBe("Chrome doesn't let extensions into this page.")
    expect(root.querySelector<HTMLButtonElement>(".settings button.record")?.disabled).toBe(true)
    await click([...root.querySelectorAll(".settings .btn")].find((b) => b.textContent === "Done"))
    answers = { "db:popup-record": { state: "off" } }
  })
})

describe("cards and addresses", () => {
  const forms = (over: Partial<PopupForms> = {}): PopupForms => ({ cards: CARDS, identities: IDENTITIES, canVerify: true, ...over })
  const heads = () => texts(".site .section-head .label")

  test("cards and addresses list under the logins on any page; each gets Fill only where the page has fields for it", async () => {
    answers = { "db:popup-record": { state: "off" } }
    reply = loaded({ site: "example.com", accounts: ACCOUNTS, forms: forms() })
    await push()
    expect(heads()).toEqual(["Logins", "Cards", "Addresses"])
    // What the vault has is always there to see; with no address form, no Fill for it.
    expect(texts(".identity-row .form-sub")).toEqual(["Alex Mercer · 123 Main St, Brooklyn"])
    expect(root.querySelector(".identity-row .btn")).toBeNull()
    // A login's classes stay a login's.
    expect(texts(".account-title")).toEqual(ACCOUNTS.map((a) => a.username || a.title))
    expect(texts(".form-title")).toEqual(["Visa •••• 4242", "Home"])
    expect(texts(".card-row .form-sub")).toEqual(["08/28"])
    // The card has no security code: no key for it, only its unseen place, so the keys line up row to row.
    expect(texts(".copy-pill")).toEqual(["Number", "Expiry"])
    expect([...root.querySelectorAll(".copy-set > *")].map((k) => k.getAttribute("aria-hidden"))).toEqual([null, null, "true"])
    // No fields on the page: no Fill for the card, and the login's stays the primary one.
    expect(root.querySelector(".card-row .btn")).toBeNull()
    expect(root.querySelectorAll(".btn.primary").length).toBe(1)
    expect(root.querySelector(".account .btn.primary")).not.toBeNull()
    expect([...root.querySelectorAll("button")].some((b) => /copy password/i.test(`${b.textContent} ${b.title} ${b.getAttribute("aria-label")}`))).toBe(false)
  })

  test("a checkout with no login form puts what it asks for first, with the one primary Fill", async () => {
    reply = loaded({ site: "example.com", accounts: ACCOUNTS, forms: forms({ cardFill: { into: "Stripe" }, identityFill: true }) })
    await push()
    expect(heads()).toEqual(["Cards", "Addresses", "Logins"])
    expect(document.getElementById("cards-aside")?.textContent).toBe("Into Stripe")
    expect(texts(".identity-row .form-sub")).toEqual(["Alex Mercer · 123 Main St, Brooklyn"])
    expect([...root.querySelectorAll(".btn.primary")].map((b) => b.getAttribute("aria-label"))).toEqual(["Fill Visa •••• 4242"])
    // A card-only checkout: the addresses it has no fields for go under the logins.
    reply = loaded({ site: "example.com", accounts: ACCOUNTS, forms: forms({ cardFill: {} }) })
    await push()
    expect(heads()).toEqual(["Cards", "Logins", "Addresses"])
    expect(root.querySelector(".identity-row .btn")).toBeNull()
    // With a login form showing too, the logins keep their place.
    reply = loaded({ site: "example.com", accounts: ACCOUNTS, forms: forms({ cardFill: {}, identityFill: true, loginForm: true }) })
    await push()
    expect(heads()).toEqual(["Logins", "Cards", "Addresses"])
    expect(root.querySelector(".account .btn.primary")).not.toBeNull()
    expect(root.querySelectorAll(".btn.primary").length).toBe(1)
  })

  test("a guest checkout shows its cards at once, with no box about logins", async () => {
    reply = loaded({ site: "shop.example", accounts: [], forms: forms({ cardFill: {} }) })
    await push()
    expect(heads()).toEqual(["Cards", "Addresses"])
    expect(root.querySelector(".empty")).toBeNull()
    // Without a checkout, a site with no logins still says so, above the cards.
    reply = loaded({ site: "shop.example", accounts: [], forms: forms() })
    await push()
    expect(heads()).toEqual(["Logins", "Cards", "Addresses"])
    expect(texts(".top .top-site")).toEqual(["shop.example"])
    expect(root.querySelector(".empty")?.textContent).toBe("None saved")
    expect(root.querySelector(".empty-hint")).toBeNull()
    // Alone in the popup, the line says what saving one takes.
    reply = loaded({ site: "shop.example", accounts: [] })
    await push()
    expect(texts(".group-empty .empty, .empty-hint")).toEqual(["None saved", "Sign in and Deadbolt offers to save it."])
  })

  test("Fill asks the background for the card or the identity, and says why it couldn't", async () => {
    answers = { "db:popup-record": { state: "off" }, "db:popup-form-fill": { ok: false, message: "That form isn't fully visible. Nothing was filled." } }
    reply = loaded({ site: "shop.example", accounts: [], forms: forms({ cardFill: {}, identityFill: true }) })
    await push()
    await click(root.querySelector(".card-row .btn"))
    expect(sentOf("db:popup-form-fill").at(-1)).toEqual({ type: "db:popup-form-fill", tabId: 1, kind: "card", ref: VISA_REF })
    expect(document.getElementById("error")?.textContent).toBe("That form isn't fully visible. Nothing was filled.")
    expect(root.querySelector<HTMLButtonElement>(".card-row .btn")?.disabled).toBe(false)
    await click(root.querySelector(".identity-row .btn"))
    expect(sentOf("db:popup-form-fill").at(-1)).toEqual({ type: "db:popup-form-fill", tabId: 1, kind: "identity", ref: IDENTITIES[0].ref })
  })

  test("a copy is the host's: the popup says it's done and when it clears, and holds no value", async () => {
    answers = { "db:popup-record": { state: "off" }, "db:popup-card-copy": { ok: true, clearSecs: 30 } }
    reply = loaded({ site: "shop.example", accounts: [], forms: forms({ cardFill: { into: "Stripe" } }) })
    await push()
    const copied = clipboard.length
    const [num] = root.querySelectorAll<HTMLButtonElement>(".copy-pill")
    expect(num.getAttribute("aria-label")).toBe("Copy card number for Visa •••• 4242")
    await click(num)
    expect(sentOf("db:popup-card-copy").at(-1)).toEqual({ type: "db:popup-card-copy", tabId: 1, ref: VISA_REF, field: "number" })
    expect(num.classList.contains("confirmed")).toBe(true)
    expect(document.getElementById("cards-aside")?.textContent).toBe("Copied · clears in 30s")
    expect(clipboard.length).toBe(copied)
    // A host that can't copy hands the text back: the popup copies that.
    answers["db:popup-card-copy"] = { ok: true, text: "08/28" }
    await click(root.querySelectorAll(".copy-pill")[1])
    expect(clipboard.at(-1)).toBe("08/28")
    expect(document.getElementById("cards-aside")?.textContent).toBe("Copied")
    // Touch ID turned down: nothing copied, and why.
    answers["db:popup-card-copy"] = { ok: false, message: "Touch ID didn't confirm it's you. Nothing was copied." }
    await click(num)
    expect(document.getElementById("error")?.textContent).toBe("Touch ID didn't confirm it's you. Nothing was copied.")
    expect(clipboard.length).toBe(copied + 1)
  })

  test("a card form the page draws while the popup is open gets its Fill, with no reopening", async () => {
    /** The background's word that a tab's fields changed. */
    const changed = async (tabId: number) => {
      for (const listener of fake.listeners) listener({ type: "db:forms-changed", tabId }, {} as chrome.runtime.MessageSender, () => {})
      await settle()
    }
    fake.tabs = { 1: { active: true, windowId: 7 } }
    answers = { "db:popup-record": { state: "off" } }
    reply = loaded({ site: "shop.example", accounts: [], forms: forms() })
    await push()
    expect(root.querySelector(".card-row .btn")).toBeNull()
    // The checkout draws its card fields.
    reply = loaded({ site: "shop.example", accounts: [], forms: forms({ cardFill: {} }) })
    const loads = sentOf("db:popup-load").length
    // Another tab's fields are another popup's.
    await changed(2)
    expect(sentOf("db:popup-load").length).toBe(loads)
    expect(root.querySelector(".card-row .btn")).toBeNull()
    await changed(1)
    expect(sentOf("db:popup-load").length).toBe(loads + 1)
    expect(root.querySelector(".card-row .btn.primary")?.getAttribute("aria-label")).toBe("Fill Visa •••• 4242")
  })
})

test("a passwordless provider row offers Sign in through its dedicated message", async () => {
  fake.tabs = { 1: { active: true, windowId: 7 } }
  reply = loaded({ site: "app.test", accounts: [{ ...ACCOUNTS[0], hasPassword: false, signIn: { provider: "google", account: "alex@gmail.com" } }] })
  answers["db:popup-signin"] = { ok: false, message: "Open the provider." }
  await push()
  const buttons = [...root.querySelectorAll<HTMLButtonElement>(".account button")]
  expect(buttons.some((b) => b.textContent === "Fill")).toBe(false)
  const signIn = buttons.find((b) => b.textContent === "Sign in")!
  expect(!!signIn).toBe(true)
  await click(signIn)
  expect(fake.sent.some((m) => (m as { type: string }).type === "db:popup-signin")).toBe(true)
})

describe("a tab or a daemon the popup can't reach", () => {
  const forms = (over: Partial<PopupForms> = {}): PopupForms => ({ cards: CARDS, identities: IDENTITIES, canVerify: true, ...over })

  test("Deadbolt not running is said as that, with one button, and nothing to unlock", async () => {
    answers = { "db:popup-record": { state: "off" } }
    reply = loaded({ status: { state: "stopped" } })
    await push()
    expect(root.querySelector(".state")?.textContent).toContain("Deadbolt isn't running")
    expect(root.textContent).not.toMatch(/unlock/i)
    expect(texts(".state .btn")).toEqual(["Open Deadbolt"])
    expect(openLink()).toBeNull()
    expect(texts(".state h2")).toEqual(["Deadbolt isn't running"])
  })

  test("why an unlock failed stays through the status push that follows it, and goes when Deadbolt moves on", async () => {
    const locked = { state: "locked", detail: "Unlock Deadbolt" } as const
    reply = loaded({ status: locked })
    answers = { "db:popup-record": { state: "off" }, "db:popup-unlock": { ok: false, app: false, message: "Another build of Deadbolt is running. Quit it, then try again." } }
    await push()
    expect(root.querySelector("#open-help")).toBeNull()
    await click(root.querySelector(".state .btn"))
    const note = () => root.querySelector(".body #open-help")?.textContent ?? ""
    expect(note()).toContain("Another build of Deadbolt is running.")
    // The background asked the host how Deadbolt stands; its answer repaints the popup. Still locked: still said.
    reply = loaded({ status: { ...locked, touchId: true } })
    await push()
    expect(note()).toContain("Another build of Deadbolt is running.")
    expect(root.querySelectorAll("#open-help")).toHaveLength(1)
    // The next ask takes it down before it answers; a cancel says nothing new.
    answers["db:popup-unlock"] = { ok: false, app: false, cancelled: true }
    await click(root.querySelector(".state .btn"))
    expect(root.querySelector("#open-help")).toBeNull()
    // Said again, then Deadbolt stops: the note was about a locked vault.
    answers["db:popup-unlock"] = { ok: false, app: false, message: "Couldn't open Deadbolt. Open it yourself, then unlock it there." }
    await click(root.querySelector(".state .btn"))
    expect(note()).toContain("Couldn't open Deadbolt.")
    reply = loaded({ status: { state: "stopped" } })
    await push()
    expect(root.querySelector("#open-help")).toBeNull()
    reply = loaded({ status: locked })
    await push()
    expect(root.querySelector("#open-help")).toBeNull()
  })

  test("a page with an address form and no address saved says so, with the way to add one", async () => {
    reply = loaded({ site: "claims.example", accounts: [], forms: forms({ identities: [], identityFill: true }) })
    await push()
    expect(texts(".site .section-head .label")).toContain("Addresses")
    expect(root.querySelector(".empty-row")?.textContent).toContain("No addresses saved yet.")
    expect(root.querySelector(".identity-row")).toBeNull()
    await click(root.querySelector(".empty-row .link"))
    expect(sentOf("db:open-app").length).toBeGreaterThan(0)
    // No address form and none saved: nothing about addresses at all.
    reply = loaded({ site: "claims.example", accounts: [], forms: forms({ identities: [] }) })
    await push()
    expect(texts(".site .section-head .label")).not.toContain("Addresses")
    expect(root.querySelector(".empty-row")).toBeNull()
  })

  test("a tab with no content script offers to refresh it, and does", async () => {
    reply = loaded({ site: "claims.example", accounts: ACCOUNTS })
    await push()
    expect(root.querySelector(".tab-bar")).toBeNull()
    reply = loaded({ site: "claims.example", accounts: ACCOUNTS, unreachable: true })
    await push()
    expect(root.querySelector(".tab-bar .tab-text")?.textContent).toBe("Refresh this tab so Deadbolt can fill here.")
    const close = window.close
    let closed = 0
    window.close = () => void closed++
    try {
      await click(root.querySelector(".tab-bar .btn"))
    } finally {
      window.close = close
    }
    expect(fake.reloadedTabs).toEqual([1])
    expect(closed).toBe(1)
  })
})
describe("the extension's own vault", () => {
  async function paintStatus(status: PopupReply["status"]) {
    flags.DEADBOLT_NATIVE = false
    reply = { status, accounts: [] }
    fake.listeners.forEach((l) => l({ type: "db:status", status }, { id: chrome.runtime.id }, () => {}))
    await settle()
    await settle()
  }

  test("locked, the passphrase is typed here, and nothing says to run deadbolt", async () => {
    try {
      await paintStatus({ state: "locked", device: true })
      expect(root.textContent).toContain("Deadbolt is locked")
      expect(root.querySelector("input[type=password]")).not.toBeNull()
      expect(root.textContent).not.toContain("deadbolt ")
      await paintStatus({ state: "not-set-up", device: true })
      expect(root.textContent).toContain("Set up Deadbolt")
      expect(root.textContent).not.toContain("deadbolt ")
    } finally {
      flags.DEADBOLT_NATIVE = true
    }
  })
})
