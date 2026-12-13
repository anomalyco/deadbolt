import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { FILL_MENU, fillCommand, fillMenuClicked, listenFillDoors } from "../src/bg/doors"
import { scanPage, type Field } from "../src/content/detect"
import type { FormField } from "../src/content/forms"
import { closeMenu, initMenu, menuHost, refreshMenu, type PageState } from "../src/content/inline"
import { manualFields, withManual } from "../src/content/manual"
import type { ToContent } from "../src/messages"
import { installChrome, settle, type FakeChrome } from "./chrome"

// A laid-out page: elements with data-box="left top width height" sit there,
// anything else fills the viewport; a point hits the deepest boxed element.
// The menu's host sits where its inline style puts it, on top of everything.
const rect = Element.prototype.getBoundingClientRect
const hit = { one: document.elementFromPoint, all: document.elementsFromPoint, focus: document.hasFocus, matches: Element.prototype.matches }
const px = (v: string) => Number.parseFloat(v) || 0
function boxOf(el: Element) {
  const s = el === menuHost() ? (el as HTMLElement).style : null
  const b = s ? [px(s.left), px(s.top), px(s.width), px(s.height)] : el.getAttribute("data-box")?.split(" ").map(Number)
  const [left, top, width, height] = b ?? [0, 0, innerWidth, innerHeight]
  return { x: left, y: top, left, top, width, height, right: left + width, bottom: top + height, toJSON() {} } as DOMRect
}
const inside = (el: Element, x: number, y: number) => {
  const r = boxOf(el)
  return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
}
function at(x: number, y: number): Element | null {
  const host = menuHost()
  if (host && inside(host, x, y)) return host
  return Array.from(document.querySelectorAll("[data-box]")).filter((el) => inside(el, x, y)).at(-1) ?? document.body
}
// happy-dom has no popovers: a host shown is open until hidden.
const open = new WeakSet<Element>()

// The content script's page state, as content.ts keeps it: what the scan
// finds, or the fields the user asked to fill where it found none.
let fields: Field[] = []
let manual: Field[] = []
/** Identity and card fields, as content/forms.ts would find them. */
let formFields: FormField[] = []
let formId = 0
const state: PageState = {
  targets: () => fields,
  form: () => formId,
  kind: () => null,
  rescan() {
    const r = scanPage()
    const taken = withManual(r.kind && r.kind !== "reset" ? r.fields : [], manual, document.activeElement)
    manual = taken.manual
    const next = taken.fields
    if (next.length !== fields.length || next.some((f, i) => f.el !== fields[i].el)) formId++
    fields = next
  },
  formFields: () => formFields,
  formsForm: () => 0,
  manual(el) {
    state.rescan()
    if (fields.some((f) => f.el === el)) return true
    manual = manualFields(el)
    state.rescan()
    return fields.some((f) => f.el === el)
  },
}

let fake: FakeChrome
const commands: Array<(command: string, tab?: chrome.tabs.Tab) => void> = []
const clicks: Array<(info: chrome.contextMenus.OnClickData, tab?: chrome.tabs.Tab) => void> = []
const created: unknown[] = []

/** What the content script's listeners answer, as Chrome hands a tab's message to them. */
function toContent(message: ToContent): Promise<unknown> {
  return new Promise((resolve) => {
    let waiting = false
    for (const l of fake.listeners) if (l(message, { id: chrome.runtime.id } as chrome.runtime.MessageSender, resolve) === true) waiting = true
    if (!waiting) setTimeout(() => resolve(undefined), 0)
  })
}

beforeAll(() => {
  Element.prototype.getBoundingClientRect = function (this: Element) {
    return boxOf(this)
  }
  document.elementFromPoint = at
  document.elementsFromPoint = (x, y) => [at(x, y)].filter((e): e is Element => !!e)
  document.hasFocus = () => true
  HTMLElement.prototype.showPopover = function (this: HTMLElement) {
    open.add(this)
  }
  HTMLElement.prototype.hidePopover = function (this: HTMLElement) {
    open.delete(this)
  }
  Element.prototype.matches = function (this: Element, selector: string) {
    if (selector === ":popover-open") return open.has(this)
    if (selector === ":modal, :fullscreen") return false
    return hit.matches.call(this, selector)
  } as typeof Element.prototype.matches
  fake = installChrome()
  const c = globalThis.chrome as unknown as Record<string, unknown> & { tabs: Record<string, unknown> }
  c.commands = { onCommand: { addListener: (f: (typeof commands)[number]) => commands.push(f) } }
  c.contextMenus = {
    removeAll: (done: () => void) => done(),
    create: (item: unknown, done?: () => void) => (created.push(item), done?.()),
    onClicked: { addListener: (f: (typeof clicks)[number]) => clicks.push(f) },
  }
  c.tabs.sendMessage = async (tabId: number, message: ToContent, options?: unknown) => {
    fake.delivered.push({ tabId, message, options })
    return toContent(message)
  }
  // The background answers the menu's query with a token for two logins.
  fake.runtimeAnswer = (m) => ((m as { type?: string }).type === "db:query" ? { token: "tok-1", rows: 2 } : null)
  initMenu(state)
  listenFillDoors()
})

afterAll(() => {
  Element.prototype.getBoundingClientRect = rect
  document.elementFromPoint = hit.one
  document.elementsFromPoint = hit.all
  document.hasFocus = hit.focus
  Element.prototype.matches = hit.matches
})

beforeEach(async () => {
  // A new visit: no gesture, query or menu is left from the test before.
  await settle()
  window.dispatchEvent(new Event("pagehide"))
  closeMenu()
  fake.sent.length = 0
  fake.delivered.length = 0
  fields = []
  manual = []
  formFields = []
  document.hasFocus = () => true
  // A plain text box with no label, name or form the scan can read anything from: it abstains.
  document.body.innerHTML = `<div><input type="text" name="txt1" data-box="20 400 240 32"><input type="checkbox" data-box="20 440 16 16"></div>`
})

const box = () => document.querySelector<HTMLInputElement>('input[name="txt1"]')!
const queries = () => fake.sent.filter((m) => (m as { type?: string }).type === "db:query") as Array<Record<string, unknown>>

describe("the fill shortcut and \"Fill with Deadbolt\"", () => {
  test("register a context menu item for editable fields on install", () => {
    for (const l of fake.installedListeners) l({ reason: "install" })
    expect(created).toContainEqual({ id: FILL_MENU, title: "Fill with Deadbolt", contexts: ["editable"] })
  })

  test("the scan abstains on the plain text box: no menu on its own", () => {
    expect(scanPage().fields).toEqual([])
  })

  test("⌘⇧L opens the account menu on the focused, abstained text box", async () => {
    box().focus()
    expect(commands.length).toBe(1)
    commands[0]("fill", { id: 1 } as chrome.tabs.Tab)
    await settle()
    // To every frame of the tab; the one whose field has focus took it.
    expect(fake.delivered).toEqual([{ tabId: 1, message: { type: "db:manual-open" }, options: undefined }])
    expect(queries()).toEqual([expect.objectContaining({ type: "db:query", roles: ["username"], focused: "username", explicit: true, again: true })])
    // Open, below the field (its bottom at 432), 6 px under it: two rows and the shell round them.
    const host = menuHost()
    expect(host).not.toBeNull()
    expect(px(host!.style.top)).toBe(432 + 6)
    expect(px(host!.style.height)).toBe(2 * 44 + 37)
  })

  test("\"Fill with Deadbolt\" opens it on the field its context menu was for", async () => {
    const event = new MouseEvent("contextmenu", { bubbles: true, composed: true })
    Object.defineProperty(event, "isTrusted", { value: true })
    box().dispatchEvent(event)
    expect(clicks.length).toBe(1)
    clicks[0]({ menuItemId: FILL_MENU, frameId: 0, editable: true } as chrome.contextMenus.OnClickData, { id: 1 } as chrome.tabs.Tab)
    await settle()
    expect(fake.delivered).toEqual([{ tabId: 1, message: { type: "db:manual-open", context: true }, options: { frameId: 0 } }])
    expect(document.activeElement).toBe(box())
    expect(queries()).toEqual([expect.objectContaining({ roles: ["username"], focused: "username", explicit: true })])
    expect(menuHost()).not.toBeNull()
  })

  test("other commands and menu items do nothing", async () => {
    box().focus()
    await fillCommand("record", { id: 1 } as chrome.tabs.Tab)
    await fillMenuClicked({ menuItemId: "other", frameId: 0 }, { id: 1 } as chrome.tabs.Tab)
    await fillCommand("fill", undefined)
    expect(fake.delivered).toEqual([])
  })

  test("never on a box that's hidden, covered or not a login box", async () => {
    document.body.innerHTML = `<input type="text" name="hidden" style="display:none" data-box="20 400 240 32"><input type="text" name="covered" data-box="20 500 240 32"><div data-box="0 480 400 80"></div><input type="number" name="qty" data-box="20 600 240 32">`
    for (const name of ["hidden", "covered", "qty"]) {
      const el = document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!
      el.focus()
      expect(await toContent({ type: "db:manual-open" })).toBe(false)
    }
    expect(queries()).toEqual([])
    expect(menuHost()).toBeNull()
  })

  test("a username box takes the password box after it, and a masked box the username before it", () => {
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32"><input type="password" name="trap" style="display:none" data-box="20 420 240 32"><input type="password" name="pass" data-box="20 440 240 32"></form>`
    const [user, pass] = ["user", "pass"].map((n) => document.querySelector<HTMLInputElement>(`input[name="${n}"]`)!)
    expect(manualFields(user).map((f) => [f.el, f.role])).toEqual([[user, "username"], [pass, "password"]])
    expect(manualFields(pass).map((f) => [f.el, f.role])).toEqual([[user, "username"], [pass, "password"]])
  })
})

const trusted = <T extends Event>(event: T): T => (Object.defineProperty(event, "isTrusted", { value: true }), event)
const input = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!
const pairOf = (name: string) => manualFields(input(name)).map((f) => f.el.name)

describe("the box a field the user asked to fill pairs with", () => {
  test("only one on screen as it stands: a password scrolled out of sight in a container is no partner", () => {
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32">
      <div style="overflow-x:hidden;overflow-y:auto" data-box="0 440 400 60"><input type="password" name="trap" data-box="20 700 240 32"></div></form>`
    expect(pairOf("user")).toEqual(["user"])
  })

  test("only one of its own form, \`form=\` owners included", () => {
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32"></form><form><input type="password" name="pass" data-box="20 440 240 32"></form>`
    expect(pairOf("user")).toEqual(["user"])
    expect(pairOf("pass")).toEqual(["pass"])
    document.body.innerHTML = `<form id="f1"><input type="text" name="user" data-box="20 400 240 32"></form><input type="password" name="pass" form="f1" data-box="20 440 240 32">`
    expect(pairOf("user")).toEqual(["user", "pass"])
  })

  test("never one the site asked password managers to leave alone", () => {
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32"><input type="password" name="pass" data-deadbolt-ignore data-box="20 440 240 32"></form>`
    expect(pairOf("user")).toEqual(["user"])
  })

  test("only the box right beside it: a password behind other text boxes is no partner", () => {
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32"><input type="text" name="memo" data-box="20 440 240 32"><input type="password" name="pass" data-box="20 480 240 32"></form>`
    expect(pairOf("user")).toEqual(["user"])
    // The password's own neighbour is the box before it, not the username two boxes up.
    expect(pairOf("pass")).toEqual(["memo", "pass"])
    // A checkbox between them isn't a login box: the password still pairs.
    document.body.innerHTML = `<form><input type="text" name="user" data-box="20 400 240 32"><input type="checkbox" name="keep" data-box="20 440 16 16"><input type="password" name="pass" data-box="20 480 240 32"></form>`
    expect(pairOf("user")).toEqual(["user", "pass"])
  })
})

describe("what the shortcut and the context menu open on", () => {
  test("a right-click outside a field (a contenteditable) never falls back to the focused field", async () => {
    document.body.innerHTML = `<input type="text" name="txt1" data-box="20 400 240 32"><div contenteditable="true" id="note" data-box="20 500 240 80">Notes</div>`
    input("txt1").focus()
    document.getElementById("note")!.dispatchEvent(trusted(new MouseEvent("contextmenu", { bubbles: true, composed: true })))
    expect(await toContent({ type: "db:manual-open", context: true })).toBe(false)
    expect(queries()).toEqual([])
    expect(menuHost()).toBeNull()
    // Nor with no recent context menu at all.
    expect(await toContent({ type: "db:manual-open", context: true })).toBe(false)
  })

  test("⌘⇧L on a card field opens the card menu, not a login one", async () => {
    document.body.innerHTML = `<form><input type="text" name="cc" autocomplete="cc-number" data-box="20 400 240 32"></form>`
    formFields = [{ el: input("cc"), role: "cc-number", kind: "card", section: "card", form: input("cc").form, parent: input("cc").parentNode }]
    input("cc").focus()
    expect(await toContent({ type: "db:manual-open" })).toBe(true)
    await settle()
    expect(queries()).toEqual([])
    expect(manual).toEqual([])
    expect(fake.sent).toContainEqual(expect.objectContaining({ type: "db:forms-query", kind: "card", section: "card", roles: ["cc-number"], explicit: true }))
  })

  test("⌘⇧L on a covered login field the scan found opens nothing", async () => {
    document.body.innerHTML = `<form><input type="email" name="email" autocomplete="username" data-box="20 400 240 32"><input type="password" name="pw" data-box="20 440 240 32"></form><div data-box="0 380 400 120"></div>`
    state.rescan()
    expect(fields.map((f) => f.el.name)).toEqual(["email", "pw"])
    input("email").focus()
    expect(await toContent({ type: "db:manual-open" })).toBe(false)
    expect(queries()).toEqual([])
  })

  test("⌘⇧L on a search box leaves the page's real login form to its own fields once the user goes back to it", async () => {
    document.body.innerHTML = `<input type="text" name="q" data-box="20 40 240 32">
      <form><input type="email" name="email" autocomplete="username" data-box="20 400 240 32"><input type="password" name="pw" data-box="20 440 240 32"></form>`
    input("q").focus()
    expect(await toContent({ type: "db:manual-open" })).toBe(true)
    await settle()
    expect(fields.map((f) => f.el.name)).toEqual(["q"])
    closeMenu()
    fake.sent.length = 0
    // The user clicks into the login form's email box.
    input("email").dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })))
    input("email").focus()
    await settle()
    expect(fields.map((f) => f.el.name)).toEqual(["email", "pw"])
    expect(manual).toEqual([])
    expect(queries()).toEqual([expect.objectContaining({ roles: ["email", "password"], focused: "email" })])
  })
})

describe("the menu after unlocking from it", () => {
  test("focus goes into it once this window has focus again, once", async () => {
    let focused = 0
    const own = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, "focus")
    HTMLIFrameElement.prototype.focus = function () {
      focused++
    }
    try {
      box().focus()
      expect(await toContent({ type: "db:manual-open" })).toBe(true)
      await settle()
      expect(menuHost()).not.toBeNull()
      // Deadbolt's window is in front, for the passphrase.
      document.hasFocus = () => false
      expect(await toContent({ type: "db:menu-resumed", token: "tok-1" })).toBe(true)
      expect(focused).toBe(0)
      document.hasFocus = () => true
      window.dispatchEvent(new FocusEvent("focus"))
      expect(focused).toBe(1)
      window.dispatchEvent(new FocusEvent("focus"))
      expect(focused).toBe(1)
      // A menu closed meanwhile takes no focus.
      document.hasFocus = () => false
      expect(await toContent({ type: "db:menu-resumed", token: "tok-1" })).toBe(true)
      closeMenu()
      window.dispatchEvent(new FocusEvent("focus"))
      expect(focused).toBe(1)
      // Another menu's word does nothing.
      expect(await toContent({ type: "db:menu-resumed", token: "other" })).toBe(false)
    } finally {
      if (own) Object.defineProperty(HTMLIFrameElement.prototype, "focus", own)
      else delete (HTMLIFrameElement.prototype as { focus?: unknown }).focus
    }
  })
})

/** The menu's own frame: every one this script makes, as it makes it. */
const frames: HTMLIFrameElement[] = []
const made = document.createElement.bind(document)
document.createElement = ((tag: string, options?: ElementCreationOptions) => {
  const el = made(tag, options)
  if (tag === "iframe") frames.push(el as HTMLIFrameElement)
  return el
}) as typeof document.createElement
const menuFrame = () => frames.at(-1)!
const loaded = (frame: HTMLIFrameElement) => frame.dispatchEvent(new Event("load"))

/** A menu opened on a frame's field, from the background. */
async function openAt(token = "tok-1") {
  expect(await toContent({ type: "db:open-at", token, rows: 2, box: { left: 20, top: 400, right: 260, bottom: 432 } })).toBe(true)
  return menuHost()!
}

describe("the menu's frame", () => {
  test("its first document loads once; a second load means the frame's document was swapped, and the surface goes", async () => {
    await openAt()
    loaded(menuFrame())
    expect(menuHost()).not.toBeNull()
    loaded(menuFrame())
    expect(menuHost()).toBeNull()
  })

  test("another menu's frame loading says nothing of this one", async () => {
    await openAt()
    const first = menuFrame()
    await openAt("tok-2")
    const second = menuFrame()
    loaded(second)
    loaded(second)
    expect(menuHost()).toBeNull()
    // The one before it is gone already: a load of it changes nothing (and closes nothing else).
    await openAt("tok-3")
    loaded(first)
    expect(menuHost()).not.toBeNull()
  })
})

describe("a dismissed menu's host", () => {
  test("stays just long enough for an in-flight key event in its OOPIF to ack, and a new menu doesn't take it away", async () => {
    const first = await openAt()
    // Esc: the surface goes and focus goes back into the field.
    closeMenu(true)
    expect(menuHost()).toBeNull()
    expect(first.isConnected).toBe(true)
    // Another menu opened within that time leaves the first host where it is.
    const second = await openAt("tok-2")
    expect(first.isConnected).toBe(true)
    closeMenu(true)
    expect(second.isConnected).toBe(true)
    // Each goes on its own timer.
    await Bun.sleep(120)
    expect(first.isConnected).toBe(false)
    expect(second.isConnected).toBe(false)
  })

  test("a page going away takes every one of them at once", async () => {
    const first = await openAt()
    closeMenu(true)
    window.dispatchEvent(new Event("pagehide"))
    expect(first.isConnected).toBe(false)
  })
})

describe("scanning before a menu opens", () => {
  const LOGIN = `<form><input type="email" name="email" autocomplete="username" data-box="20 400 240 32"><input type="password" name="pw" data-box="20 440 240 32"></form>`
  /** Counts the page scans the menu asks for. */
  function countScans(): { n: number; stop(): void } {
    const scan = state.rescan
    const count = { n: 0, stop: () => void (state.rescan = scan) }
    state.rescan = () => {
      count.n++
      scan()
    }
    return count
  }

  test("an autofocused field the page scan just found isn't scanned again", async () => {
    document.body.innerHTML = LOGIN
    state.rescan()
    input("email").focus()
    // The user's click into the page: the menu may open.
    input("pw").dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })))
    const scans = countScans()
    try {
      // What content.ts's scan does once it has run refresh(): the focused field gets the menu.
      refreshMenu(input("email"))
      await settle()
      expect(scans.n).toBe(0)
      expect(queries()).toEqual([expect.objectContaining({ focused: "email" })])
    } finally {
      scans.stop()
    }
  })

  test("nor any field when no menu can open (no gesture): only a field asked for for real is scanned first", async () => {
    document.body.innerHTML = LOGIN
    state.rescan()
    const scans = countScans()
    try {
      // Focus from the page's own script, with no click or key of the user's.
      input("email").focus()
      refreshMenu(input("email"))
      await settle()
      expect(scans.n).toBe(0)
      expect(queries()).toEqual([])
      // A click into the password box: scanned once, as it is now, then asked.
      input("pw").dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })))
      input("pw").focus()
      await settle()
      expect(scans.n).toBe(1)
      expect(queries()).toEqual([expect.objectContaining({ focused: "password" })])
    } finally {
      scans.stop()
    }
  })
})

describe("a corner surface at rest", () => {
  // Frames stepped by hand, 50 ms apart on a clock of the test's own: no
  // wall-clock waits, and exactly as many frames as asked for.
  /** What this describe replaces, as the file's own setup left it (see beforeAll), put back after each test. */
  let real: { raf: typeof requestAnimationFrame; cancel: typeof cancelAnimationFrame; now: () => number; hit: typeof document.elementFromPoint }
  let queued = new Map<number, FrameRequestCallback>()
  let next = 0
  let clock = 0
  /** Who each frame callback that ran was: Deadbolt's, or the page's own. */
  let ran: string[] = []
  let page: FrameRequestCallback | null = null
  const step = (n = 1) => {
    for (let i = 0; i < n; i++) {
      clock += 50
      const due = [...queued.values()]
      queued = new Map()
      for (const cb of due) {
        ran.push(cb === page ? "page" : "deadbolt")
        cb(clock)
      }
    }
  }

  beforeEach(() => {
    real = { raf: globalThis.requestAnimationFrame, cancel: globalThis.cancelAnimationFrame, now: performance.now, hit: document.elementFromPoint }
    queued = new Map()
    ran = []
    page = null
    clock = 10_000
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => (queued.set(++next, cb), next)) as typeof requestAnimationFrame
    globalThis.cancelAnimationFrame = ((id: number) => void queued.delete(id)) as typeof cancelAnimationFrame
    performance.now = () => clock
  })

  afterEach(() => {
    closeMenu()
    globalThis.requestAnimationFrame = real.raf
    globalThis.cancelAnimationFrame = real.cancel
    performance.now = real.now
    document.elementFromPoint = real.hit
  })

  /** Opens the offer (`type`) and gives it its first size: it lands there at once. */
  async function landed(type: "db:surface" | "db:signin-offer", token: string): Promise<HTMLElement> {
    expect(await toContent({ type, token } as ToContent)).toBe(true)
    expect(await toContent({ type: "db:resize-menu", token, height: 44, width: 200 })).toBe(true)
    return menuHost()!
  }

  test("writes nothing and hit-tests itself every 250 ms, still asking for every frame; a page restyle is put back by the next one", async () => {
    const host = await landed("db:surface", "save-1")
    const top = host.style.top
    const writes = new MutationObserver(() => {})
    writes.observe(host, { attributes: true, attributeFilter: ["style"] })
    let hits = 0
    document.elementFromPoint = (x, y) => (hits++, real.hit.call(document, x, y))
    // 600 ms at rest: a frame each 50 ms, a hit test of its 5 points at 250 and 500.
    step(12)
    expect(writes.takeRecords()).toEqual([])
    expect(hits).toBe(2 * 5)
    expect(ran).toEqual(Array(12).fill("deadbolt"))
    // The page moves it, or takes its style away: put back by the next frame.
    host.style.top = "300px"
    step()
    expect(host.style.top).toBe(top)
    host.removeAttribute("style")
    step()
    expect(host.style.top).toBe(top)
    writes.disconnect()
  })

  test("the sign-in offer comes in as its card round one row, at its own size and corners; the save offer as its compact pill", async () => {
    expect(await toContent({ type: "db:signin-offer", token: "signin-2" })).toBe(true)
    // Before its frame says anything: one row in the card, 12 px in from the top right.
    const shell = menuHost()!.style
    expect([px(shell.width), px(shell.height), px(shell.top), innerWidth - px(shell.left) - px(shell.width)]).toEqual([300, 84, 12, 12])
    expect(menuFrame().style.borderRadius).toBe("14px")
    closeMenu()
    expect(await toContent({ type: "db:surface", token: "save-2" })).toBe(true)
    const pill = menuHost()!.style
    expect([px(pill.width), px(pill.height)]).toEqual([320, 64])
    // The pill's corners are its open card's (menu/offer.ts OFFER_RADIUS): nothing rounds or squares as it opens.
    expect(menuFrame().style.borderRadius).toBe("14px")
  })

  test("Esc on the sign-in offer ends its session and lets clicks through before it returns, fading in the box it had", async () => {
    const host = await landed("db:signin-offer", "signin-esc")
    const box = () => ["left", "top", "width", "height"].map((k) => host.style.getPropertyValue(k))
    const was = box()
    const animate = Element.prototype.animate
    // A fade that never ends by itself: the surface stays, fading, for the test to see.
    Element.prototype.animate = (() => ({ finished: new Promise(() => {}), cancel() {} })) as unknown as typeof animate
    try {
      fake.sent.length = 0
      const esc = new KeyboardEvent("keydown", { key: "Escape", bubbles: true })
      Object.defineProperty(esc, "isTrusted", { value: true })
      document.body.dispatchEvent(esc)
      // No frame has run since: it's all done by the time Esc's handler returns.
      expect(host.style.getPropertyValue("pointer-events")).toBe("none")
      expect(fake.sent).toContainEqual({ type: "db:menu-close", token: "signin-esc", dismissed: true })
      expect(menuHost()).toBe(host)
      step(3)
      expect(box()).toEqual(was)
      // Its token is gone: nothing more is said about it.
      expect(await toContent({ type: "db:resize-menu", token: "signin-esc", height: 200, width: 300 })).toBe(true)
      step()
      expect(box()).toEqual(was)
      // Asked whether anything of Deadbolt's shows, it takes the fading surface out of the top layer first.
      expect(await toContent({ type: "db:hold", token: "other", hold: true })).toBe(true)
      expect(menuHost()).toBeNull()
    } finally {
      Element.prototype.animate = animate
    }
  })

  test("told to clear before a frame is measured, a menu or offer of Deadbolt's own goes, whatever worker opened it; a passkey prompt never, a save offer only for the popup", async () => {
    /** As a worker that knows no token here asks: the popup's Fill, a step, or any worker after a restart. */
    const hold = (clear?: "menus" | "all") => {
      const answer = toContent({ type: "db:hold", token: "", hold: true, ...(clear ? { clear } : {}) })
      // It answers two frames after the surface left the top layer.
      step(2)
      return answer
    }
    // The inline menu, open on a field.
    box().focus()
    expect(await toContent({ type: "db:manual-open" })).toBe(true)
    await settle()
    expect(menuHost()).not.toBeNull()
    // Only asked whether anything shows, it touches nothing.
    expect(await hold()).toBe(false)
    expect(menuHost()).not.toBeNull()
    fake.sent.length = 0
    expect(await hold("menus")).toBe(true)
    expect(menuHost()).toBeNull()
    expect(fake.sent).toContainEqual({ type: "db:menu-close", token: "tok-1", dismissed: false })
    // The corner sign-in offer.
    await landed("db:signin-offer", "signin-clear")
    expect(await hold("menus")).toBe(true)
    expect(menuHost()).toBeNull()
    // A save offer stays for a step, and goes for the popup's Fill.
    await landed("db:surface", "save-clear")
    expect(await hold("menus")).toBe(false)
    expect(menuHost()).not.toBeNull()
    expect(await hold("all")).toBe(true)
    expect(menuHost()).toBeNull()
    // A passkey prompt is never cleared: nothing is measured over it.
    expect(await toContent({ type: "db:passkey-surface", token: "passkey-clear" })).toBe(true)
    const prompt = menuHost()
    expect(await hold("all")).toBe(false)
    expect(menuHost()).toBe(prompt)
  })

  test("db:hold finishes closing and returns true when the held pill begins leaving during pillSettled", async () => {
    const animate = Element.prototype.animate
    let finish!: () => void
    Element.prototype.animate = (() => ({ finished: new Promise<void>((r) => { finish = r }), cancel() {} })) as unknown as typeof Element.prototype.animate
    try {
      await landed("db:signin-offer", "pill-race")
      // Start db:hold BEFORE mode flips to "pill" so it awaits pillSettled(900).
      const holding = toContent({ type: "db:hold", token: "pill-race", hold: true })
      // The offer starts leaving mid-wait (sets closing = true and clears token).
      const esc = new KeyboardEvent("keydown", { key: "Escape", bubbles: true })
      Object.defineProperty(esc, "isTrusted", { value: true })
      document.body.dispatchEvent(esc)
      step(1)
      await settle()
      step(2)
      expect(await holding).toBe(true)
      expect(menuHost()).toBeNull()
      finish?.()
    } finally {
      Element.prototype.animate = animate
    }
  })
  test("db:hold coalesces rapid unhold/rehold without flashing and rejects keep on stale or held hosts", async () => {
    await toContent({ type: "db:open-at", token: "pill-coal", rows: 0, mode: "pill", box: { left: 40, top: 80, right: 240, bottom: 112 } })
    const host = menuHost()!
    expect(host).not.toBeNull()
    step(2)
    // Stale token with keep: true returns false without closing the open host.
    expect(await toContent({ type: "db:hold", token: "wrong", hold: true, keep: true })).toBe(false)
    expect(menuHost()).toBe(host)
    // Match written rect so pillSettled() resolves via ownPill().
    const r = { left: parseFloat(host.style.left) || 0, top: parseFloat(host.style.top) || 0, width: parseFloat(host.style.width) || 0, height: parseFloat(host.style.height) || 0 }
    host.getBoundingClientRect = () => ({ ...r, x: r.left, y: r.top, right: r.left + r.width, bottom: r.top + r.height, toJSON() {} }) as DOMRect
    let shows = 0
    const origShow = host.showPopover?.bind(host)
    host.showPopover = () => { shows++; origShow?.() }
    const first = toContent({ type: "db:hold", token: "pill-coal", hold: true })
    step(2)
    await settle()
    step(3)
    expect(await first).toBe(true)
    expect(host.style.getPropertyValue("display")).toBe("none")
    // Unhold enters the 60ms coalescing window; keep: true must refuse while held.
    expect(await toContent({ type: "db:hold", token: "pill-coal", hold: false })).toBe(true)
    expect(await toContent({ type: "db:hold", token: "pill-coal", hold: true, keep: true })).toBe(false)
    // Re-hold inside 60ms coalesces immediately with zero showPopover() flash.
    expect(await toContent({ type: "db:hold", token: "pill-coal", hold: true })).toBe(true)
    expect(shows).toBe(0)
    expect(host.style.getPropertyValue("display")).toBe("none")
    // Final unhold restores after the 120ms grace window.
    expect(await toContent({ type: "db:hold", token: "pill-coal", hold: false })).toBe(true)
    await new Promise((res) => setTimeout(res, 160))
    expect(shows).toBe(1)
    expect(host.style.getPropertyValue("display")).toBe("block")
  })

  test("the sign-in offer: a frame the page asks for while it rests runs after Deadbolt's", async () => {
    await landed("db:signin-offer", "signin-1")
    step(6)
    ran = []
    // A late restyle: the page asks for a frame of its own.
    page = () => {}
    requestAnimationFrame(page)
    step()
    expect(ran).toEqual(["deadbolt", "page"])
  })

  test("a quick skim across the corner offer still sends a trailing db:away at the end of the 120 ms window, and closeMenu clears it", async () => {
    await landed("db:signin-offer", "signin-away")
    const frame = menuFrame()
    let port: MessagePort | null = null
    const win = { postMessage: (_m: unknown, _o: string, ports?: MessagePort[]) => void (port = ports?.[0] ?? null) }
    Object.defineProperty(frame, "contentWindow", { value: win, configurable: true })
    window.dispatchEvent(new MessageEvent("message", { data: { type: "db:menu-ready" }, origin: new URL(frame.src).origin, source: win as unknown as Window }))
    const away: number[] = []
    port!.onmessage = (e) => {
      if (e.data?.type === "db:away") away.push(clock)
    }
    const move = (at: number) => {
      clock = at
      const e = new PointerEvent("pointermove", { bubbles: true })
      Object.defineProperty(e, "isTrusted", { value: true })
      Object.defineProperty(e, "timeStamp", { value: at })
      window.dispatchEvent(e)
    }
    // First page move sends db:away immediately; a skim back out 50 ms later queues a trailing db:away for the end of the 120 ms window.
    move(10_000)
    await Bun.sleep(5)
    expect(away).toEqual([10_000])
    move(10_050)
    await Bun.sleep(20)
    expect(away).toEqual([10_000])
    clock = 10_120
    await Bun.sleep(80)
    expect(away).toEqual([10_000, 10_120])
    // Entering the OOPIF (db:here) cancels a queued trailing db:away from the approach and lets the next exit send at once.
    move(10_160)
    port!.postMessage({ type: "db:here" })
    await Bun.sleep(100)
    expect(away).toEqual([10_000, 10_120])
    move(10_200)
    await Bun.sleep(5)
    expect(away).toEqual([10_000, 10_120, 10_200])
    // Closing while a trailing db:away is queued cancels it too, and resets awaySaidAt.
    move(10_240)
    closeMenu()
    await Bun.sleep(100)
    expect(away).toEqual([10_000, 10_120, 10_200])
  })
})

describe("passkey surface input ownership", () => {
  test("focusin and another frame's open request cannot replace an active ceremony", async () => {
    document.body.innerHTML = `<form><input id="email" autocomplete="username"><input id="pw" type="password"></form>`
    state.rescan()
    const email = document.getElementById("email")!
    email.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, button: 0 })))
    expect(await toContent({ type: "db:passkey-surface", token: "passkey-focus" })).toBe(true)
    const host = menuHost()
    email.dispatchEvent(trusted(new FocusEvent("focusin", { bubbles: true })))
    await settle()
    expect(menuHost()).toBe(host)
    expect(queries()).toEqual([])
    expect(await toContent({ type: "db:open-at", token: "competing", rows: 1, box: { left: 10, top: 10, right: 250, bottom: 42 } } as ToContent)).toBe(false)
    expect(menuHost()).toBe(host)
  })

  test("Escape cancels and is consumed before the page's handlers", async () => {
    expect(await toContent({ type: "db:passkey-surface", token: "passkey-escape" })).toBe(true)
    let leaked = 0
    const listener = () => leaked++
    document.body.addEventListener("keydown", listener)
    const esc = trusted(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }))
    document.body.dispatchEvent(esc)
    document.body.removeEventListener("keydown", listener)
    expect(esc.defaultPrevented).toBe(true)
    expect(leaked).toBe(0)
    expect(fake.sent).toContainEqual({ type: "db:menu-close", token: "passkey-escape", dismissed: true })
  })
})
