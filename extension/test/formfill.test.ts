import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { approveForms, fillCheck, fillForm, offScreen, takeApproved, type FormsState } from "../src/content/formfill"
import { formFieldInPlace, scanForms } from "../src/content/forms"
import type { FormRole } from "../src/messages"

// happy-dom does no layout: each element sits where its data-y says on a
// page 800 px tall in view, scrolled by "scrolled"; data-x, data-w and data-h
// move and size it. Hit testing finds the field drawn at a point. Its
// computed overflow is empty unless set, which counts as a clip: the forms
// here say visible.
let scrolled = 0
/** The options each scroll was asked with: scrollIntoView's, then the window's scrollTo. */
let scrolls: Array<ScrollIntoViewOptions | ScrollToOptions> = []
const saved = {
  rect: Element.prototype.getBoundingClientRect,
  into: Element.prototype.scrollIntoView,
  to: window.scrollTo,
  one: document.elementFromPoint,
  all: document.elementsFromPoint,
}
function box(el: Element): DOMRect {
  const n = (k: string, d: number) => (el.hasAttribute(k) ? Number(el.getAttribute(k)) : d)
  const y = n("data-y", 0) - scrolled
  const x = n("data-x", 0)
  const width = n("data-w", 240)
  const height = n("data-h", 32)
  return { x, y, left: x, top: y, right: x + width, bottom: y + height, width, height, toJSON() {} } as DOMRect
}
const at = (x: number, y: number) =>
  Array.from(document.querySelectorAll("input, select")).find((el) => {
    const r = el.getBoundingClientRect()
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
  }) ?? null
beforeAll(() => {
  Object.defineProperty(window, "innerHeight", { value: 800, configurable: true })
  Object.defineProperty(window, "innerWidth", { value: 1000, configurable: true })
  Object.defineProperty(window, "scrollY", { get: () => scrolled, configurable: true })
  Object.defineProperty(window, "scrollX", { get: () => 0, configurable: true })
  Element.prototype.getBoundingClientRect = function (this: Element) {
    const placed = this.closest("[data-y]")
    return placed ? box(placed) : saved.rect.call(this)
  }
  Element.prototype.scrollIntoView = function (this: Element, options?: boolean | ScrollIntoViewOptions) {
    if (typeof options === "object") scrolls.push(options)
    scrolled = Math.max(0, Number(this.closest("[data-y]")?.getAttribute("data-y") ?? 0) - 400)
  }
  window.scrollTo = ((options: ScrollToOptions | number, y?: number) => {
    if (typeof options === "object") {
      scrolls.push(options)
      scrolled = options.top ?? scrolled
    } else scrolled = y ?? scrolled
  }) as typeof window.scrollTo
  document.elementFromPoint = ((x: number, y: number) => at(x, y)) as typeof document.elementFromPoint
  document.elementsFromPoint = ((x: number, y: number) => [at(x, y)].filter((h) => !!h)) as typeof document.elementsFromPoint
})
afterAll(() => {
  Object.assign(Element.prototype, { getBoundingClientRect: saved.rect, scrollIntoView: saved.into })
  Object.assign(window, { scrollTo: saved.to })
  Object.assign(document, { elementFromPoint: saved.one, elementsFromPoint: saved.all })
})

/** A checkout whose name shows, its address below the fold, and beside it every way of hiding a field. */
function checkout() {
  scrolled = 0
  scrolls = []
  for (const el of [document.documentElement, document.body]) el.removeAttribute("style")
  document.body.innerHTML = `<form id="ship" style="overflow-x:visible;overflow-y:visible">
    <label for="name">Full name</label><input id="name" autocomplete="shipping name" data-y="700">
    <label for="line1">Address</label><input id="line1" autocomplete="shipping address-line1" data-y="1200">
    <label for="city">City</label><input id="city" autocomplete="shipping address-level2" data-y="1300">
    <label for="zip">ZIP</label><input id="zip" autocomplete="shipping postal-code" data-y="1400">
    <input id="t-opacity" autocomplete="shipping address-line2" data-y="1500" style="opacity:0">
    <input id="t-tab" autocomplete="shipping address-line2" data-y="1500" tabindex="-1">
    <div inert style="overflow-x:visible;overflow-y:visible"><input id="t-inert" autocomplete="shipping address-line2" data-y="1500"></div>
    <div aria-hidden="true" style="overflow-x:visible;overflow-y:visible"><input id="t-aria" autocomplete="shipping address-line2" data-y="1500"></div>
    <input id="t-side" autocomplete="shipping address-line2" data-y="1500" data-x="-9999">
    <input id="t-tiny" autocomplete="shipping address-line2" data-y="1500" data-w="1" data-h="1">
    <input id="t-clip" autocomplete="shipping address-line2" data-y="1500" style="clip-path:inset(50%)">
    <div style="overflow:scroll" data-y="1500" data-w="12" data-h="12"><input id="t-box" autocomplete="shipping address-line2" data-y="1500"></div>
  </form><form id="other" style="overflow-x:visible;overflow-y:visible"><input id="foreign" autocomplete="shipping address-line1" data-y="1600"></form>`
}
const $ = (id: string) => document.getElementById(id) as HTMLInputElement
const TRAPS = ["t-opacity", "t-tab", "t-inert", "t-aria", "t-side", "t-tiny", "t-clip", "t-box"]

describe("offScreen", () => {
  test("a field of the same form, below the fold, may be scrolled to", () => {
    checkout()
    expect(offScreen($("line1"), $("name"))).toBe(true)
    expect(offScreen($("zip"), $("name"))).toBe(true)
  })

  test("never a concealed one, nor one in another form", () => {
    checkout()
    for (const id of TRAPS) expect([id, offScreen($(id), $("name"))]).toEqual([id, false])
    expect(offScreen($("foreign"), $("name"))).toBe(false)
    expect(offScreen($("foreign"))).toBe(true)
    $("line1").disabled = true
    expect(offScreen($("line1"), $("name"))).toBe(false)
  })

  test("not on a page whose root won't scroll: a field below the fold there is out of the user's reach", () => {
    for (const style of ["overflow-y:hidden", "overflow-y:clip"]) {
      checkout()
      document.documentElement.setAttribute("style", style)
      expect(offScreen($("line1"), $("name"))).toBe(false)
      checkout()
      document.body.setAttribute("style", style)
      expect(offScreen($("line1"), $("name"))).toBe(false)
    }
    // A body that scrolls on its own inside a root that does: the body's box clips.
    checkout()
    document.documentElement.setAttribute("style", "overflow-y:auto")
    document.body.setAttribute("style", "overflow-y:auto")
    document.body.setAttribute("data-y", "0")
    document.body.setAttribute("data-h", "800")
    try {
      expect(offScreen($("line1"), $("name"))).toBe(false)
    } finally {
      document.body.removeAttribute("data-y")
      document.body.removeAttribute("data-h")
    }
  })

  test("a field outside any form is never reached", () => {
    scrolled = 0
    document.body.innerHTML = `<input id="name" autocomplete="name" data-y="100"><input id="city" autocomplete="address-level2" data-y="1200">`
    expect(offScreen($("city"), $("name"))).toBe(false)
  })
})

describe("an identity pick on a tall checkout", () => {
  const values = { "given-name": "Alex", "family-name": "Mercer", "address-line1": "123 Main St", "address-line2": "Apt 4", city: "Brooklyn", "postal-code": "11201" }
  const state = (): FormsState => ({ fields: () => scanForms(), form: () => 1, rescan() {} })
  const section = () => scanForms().find((f) => f.el.id === "name")!.section

  test("approves the form's fields below the fold, not the traps or another form's", async () => {
    checkout()
    const approved = await approveForms(state(), 1, "identity", section(), false)
    expect(approved?.roles.sort()).toEqual(["address-level2", "address-line1", "name", "postal-code"])
  })

  test("fills each one scrolled into view, writes 0 bytes to every trap, and puts the page back", async () => {
    checkout()
    const s = state()
    const approved = (await approveForms(s, 1, "identity", section(), false))!
    const targets = takeApproved(s, approved.approval, 1)!
    const { filled } = await fillForm(targets, values, (el) => fillCheck("identity")(el), (el) => offScreen(el))
    expect(filled.sort()).toEqual(["address-level2", "address-line1", "name", "postal-code"])
    expect(["name", "line1", "city", "zip"].map((id) => $(id).value)).toEqual(["Alex Mercer", "123 Main St", "Brooklyn", "11201"])
    for (const id of [...TRAPS, "foreign"]) expect([id, $(id).value]).toEqual([id, ""])
    expect(scrolled).toBe(0)
    // Instant both ways, whatever the page's scroll-behavior: each field is checked right after it's brought into view.
    expect(scrolls.length).toBeGreaterThan(1)
    expect(scrolls.every((o) => o.behavior === "instant")).toBe(true)
  })

  test("a root with overflow hidden: nothing below the fold is scrolled to or filled", async () => {
    checkout()
    document.documentElement.setAttribute("style", "overflow-y:hidden")
    const s = state()
    const approved = (await approveForms(s, 1, "identity", section(), false))!
    expect(approved.roles).toEqual(["name"])
    const targets = takeApproved(s, approved.approval, 1)!
    const { filled } = await fillForm(targets, values, (el) => fillCheck("identity")(el), (el) => offScreen(el))
    expect(filled).toEqual(["name"])
    expect(["line1", "city", "zip"].map((id) => $(id).value)).toEqual(["", "", ""])
    expect(scrolls).toEqual([])
  })

  test("without reach, only what shows fills, as before", async () => {
    checkout()
    const fields = scanForms().filter((f) => f.el.form?.id === "ship")
    const { filled } = await fillForm(fields, values, (el) => fillCheck("identity")(el))
    expect(filled).toEqual(["name"])
    expect(scrolled).toBe(0)
  })

  test("a field still covered once scrolled to gets nothing", async () => {
    checkout()
    const fields = scanForms().filter((f) => ["name", "line1"].includes(f.el.id))
    const one = document.elementFromPoint
    document.elementFromPoint = ((x: number, y: number) => (at(x, y)?.id === "line1" ? document.body : at(x, y))) as typeof document.elementFromPoint
    try {
      const { filled } = await fillForm(fields, values, (el) => fillCheck("identity")(el), (el) => offScreen(el))
      expect(filled).toEqual(["name"])
      expect($("line1").value).toBe("")
      expect(scrolled).toBe(0)
    } finally {
      document.elementFromPoint = one
    }
  })
})

describe("fields in a shadow root under the page's form", () => {
  // A checkout whose fields a web component renders in its shadow root,
  // inside the page's own <form>: scanned as that form's (formOf crosses the
  // shadow boundary), so they must still read as in place when the pick fills.
  // Its street line sits below the fold (the page is 800 px tall in view).
  function shadowCheckout(): HTMLFormElement {
    scrolled = 0
    scrolls = []
    for (const el of [document.documentElement, document.body]) el.removeAttribute("style")
    document.body.innerHTML = `<form id="pay" style="overflow-x:visible;overflow-y:visible"><div id="widget" style="overflow-x:visible;overflow-y:visible"></div></form>`
    const root = document.getElementById("widget")!.attachShadow({ mode: "open" })
    root.innerHTML = `<input id="cardnumber" autocomplete="cc-number" data-y="100"><input id="cardname" autocomplete="cc-name" data-y="150"><input id="first" autocomplete="given-name" data-y="200"><input id="zip" autocomplete="postal-code" data-y="250"><input id="street" autocomplete="address-line1" data-y="950">`
    return document.getElementById("pay") as HTMLFormElement
  }
  const inShadow = (id: string) => document.getElementById("widget")!.shadowRoot!.getElementById(id) as HTMLInputElement

  test("a card or identity field there is in place, and fills", async () => {
    const form = shadowCheckout()
    const fields = scanForms()
    expect(fields.map((f) => f.role).sort()).toEqual(["address-line1", "cc-name", "cc-number", "given-name", "postal-code"])
    for (const f of fields) {
      expect(f.form).toBe(form)
      expect(formFieldInPlace(f)).toBe(true)
    }
    const card = fields.filter((f) => f.kind === "card")
    expect((await fillForm(card, { number: "4242424242424242", cardholder: "Alex Mercer" }, () => true)).filled.sort()).toEqual(["cc-name", "cc-number"])
    const identity = fields.filter((f) => f.kind === "identity" && f.role !== "address-line1")
    expect((await fillForm(identity, { "given-name": "Alex", "postal-code": "11201" }, () => true)).filled.sort()).toEqual(["given-name", "postal-code"])
  })

  test("one below the fold may be scrolled to, and fills there; the scrolling boxes above its host are put back", async () => {
    const form = shadowCheckout()
    const street = inShadow("street")
    expect(offScreen(street, inShadow("first"))).toBe(true)
    // Not into another form's field's reach, nor under an inert ancestor beyond the shadow root.
    document.getElementById("widget")!.setAttribute("inert", "")
    expect(offScreen(street)).toBe(false)
    document.getElementById("widget")!.removeAttribute("inert")
    // The page's form scrolls on its own: kept and put back across the shadow boundary.
    form.scrollTop = 30
    const restored: unknown[] = []
    form.scrollTo = ((options: ScrollToOptions) => void restored.push(options)) as typeof form.scrollTo
    const fields = scanForms().filter((f) => f.role === "address-line1")
    const shown = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.top >= 0 && r.bottom <= innerHeight
    }
    const { filled } = await fillForm(fields, { "address-line1": "123 Main St" }, shown, (el) => offScreen(el))
    expect(filled).toEqual(["address-line1"])
    expect(street.value).toBe("123 Main St")
    expect(scrolled).toBe(0)
    expect(restored).toContainEqual({ left: 0, top: 30, behavior: "instant" })
  })

  test("moved out from under its form, it isn't", () => {
    shadowCheckout()
    const [f] = scanForms()
    document.body.append(document.getElementById("widget")!)
    expect(formFieldInPlace(f)).toBe(false)
  })
})

// A payout form's mailing address, as claims and benefits sites draw it:
// "… Continued" for the second street line, 40 characters a line, and a
// state list that holds only <option value="0">Select</option> until the
// country is chosen, then loads options whose values are the site's own numbers.
describe("a mailing address with a continued line and states that load after the country", () => {
  const STATES: Record<string, string> = { US: `<option value="5">CA - California</option><option value="32">NY - New York</option>`, CA: `<option value="60">ON - Ontario</option>` }
  function mailing(countries = `<option value="CA">Canada</option><option value="US">United States</option>`) {
    document.body.innerHTML = `<form>
      <label for="first">*First Name</label><input id="first"><label for="last">*Last Name</label><input id="last">
      <label for="street">*Current Address</label><input id="street" maxlength="40"><label for="more">Current Address Continued</label><input id="more" maxlength="40">
      <label for="city">*City</label><input id="city">
      <label for="country">*Country</label><select id="country"><option value="0">Select</option>${countries}</select>
      <label for="state">*State</label><select id="state"><option value="0">Select</option></select>
      <label for="zip">*Zip Code</label><input id="zip">
    </form>`
    const country = $("country") as unknown as HTMLSelectElement
    const state = $("state") as unknown as HTMLSelectElement
    country.addEventListener("change", () => {
      state.innerHTML = `<option value="0">Select</option>`
      const chosen = country.value
      setTimeout(() => chosen === country.value && (state.innerHTML = `<option value="0">Select</option>${STATES[chosen] ?? ""}`), 150)
    })
  }
  const all = () => ["first", "last", "street", "more", "city", "country", "state", "zip"].map((id) => $(id).value)
  const ROLES: FormRole[] = ["given-name", "family-name", "address-line1", "address-line2", "address-level2", "country", "address-level1", "postal-code"]
  const alex = { "given-name": "Alex", "family-name": "Mercer" }

  test("an identity with its whole address on one line fills every part, the street within its 40 characters", async () => {
    mailing()
    const line = "123 Main St, San Francisco, CA, 94117, United States"
    expect(line.length).toBeGreaterThan(40)
    const { filled } = await fillForm(scanForms(), { ...alex, "address-line1": line }, () => true)
    expect(all()).toEqual(["Alex", "Mercer", "123 Main St", "", "San Francisco", "US", "5", "94117"])
    expect(filled.sort()).toEqual(ROLES.filter((r) => r !== "address-line2").sort())
    expect(($("state") as unknown as HTMLSelectElement).selectedOptions[0].text).toBe("CA - California")
  })

  test("a unit in the line goes into the continued box", async () => {
    mailing()
    await fillForm(scanForms(), { ...alex, "address-line1": "123 Main St, Apt 4, Brooklyn, NY, 11201, United States" }, () => true)
    expect(all()).toEqual(["Alex", "Mercer", "123 Main St", "Apt 4", "Brooklyn", "US", "32", "11201"])
  })

  test("an identity with its address in parts: the state is chosen once the country's states load", async () => {
    mailing()
    const { filled } = await fillForm(scanForms(), { ...alex, "address-line1": "123 Main St", "address-line2": "Apt 4", city: "Brooklyn", region: "NY", "postal-code": "11201", country: "US" }, () => true)
    expect(all()).toEqual(["Alex", "Mercer", "123 Main St", "Apt 4", "Brooklyn", "US", "32", "11201"])
    expect(filled.sort()).toEqual([...ROLES].sort())
    expect(($("state") as unknown as HTMLSelectElement).selectedOptions[0].text).toBe("NY - New York")
  })

  test("with no country chosen there's no list to wait for: the state is left at once", async () => {
    mailing(`<option value="CA">Canada</option>`)
    const start = Date.now()
    const { filled } = await fillForm(scanForms(), { ...alex, "address-line1": "123 Main St", city: "Brooklyn", region: "NY", "postal-code": "11201", country: "US" }, () => true)
    expect(Date.now() - start).toBeLessThan(1500)
    expect(filled).not.toContain("address-level1")
    expect([$("country").value, $("state").value]).toEqual(["0", "0"])
  })

  // The wait is one for all of them: a list that loaded while an earlier one used the wait up is still chosen from.
  test("a list that loaded while an earlier one never did is still chosen from", async () => {
    document.body.innerHTML = `<form>
      <label for="first">First Name</label><input id="first">
      <label for="salutation">Salutation</label><select id="salutation" disabled><option value="">Select</option></select>
      <label for="country">Country</label><select id="country"><option value="">Select</option></select>
    </form>`
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["given-name", "honorific-prefix", "country"])
    const now = Date.now
    // The country's list arrives, and then the wait is over while the salutation, first in line, is still waiting.
    setTimeout(() => {
      $("country").innerHTML = `<option value="">Select</option><option value="US">United States</option>`
      Date.now = () => now() + 60_000
    }, 150)
    try {
      const { filled } = await fillForm(fields, { ...alex, honorific: "Dr", country: "US" }, () => true)
      expect([$("country").value, $("salutation").value]).toEqual(["US", ""])
      expect(filled.sort()).toEqual(["country", "given-name"])
    } finally {
      Date.now = now
    }
  })
})

describe("a card whose type opens its number and code", () => {
  // Saved with no brand: its number says Mastercard.
  const card = { number: "5555555555554444", cvv: "123", expiry: "2028-08", cardholder: "Alex Mercer" }
  const state = (): FormsState => ({ fields: () => scanForms(), form: () => 1, rescan() {} })
  /** An airline's payment form: the number and code disabled until a type is chosen, then enabled `delay` ms later (0: at once; null: never). */
  function airline(delay: number | null) {
    scrolled = 0
    scrolls = []
    for (const el of [document.documentElement, document.body]) el.removeAttribute("style")
    document.body.innerHTML = `<form style="overflow-x:visible;overflow-y:visible">
      <label for="t">Card</label><select id="t" data-y="100"><option value="">Select</option><option>AX</option><option>DS</option><option>MC</option><option>VI</option></select>
      <label for="n">Card number</label><input id="n" data-y="150" disabled>
      <label for="c">Security code</label><input id="c" data-y="200" maxlength="4" disabled>
      <label for="h">Name on card</label><input id="h" data-y="250"></form>`
    const open = () => ["n", "c"].forEach((id) => ($(id).disabled = !$("t").value))
    if (delay !== null) $("t").addEventListener("change", () => (delay ? setTimeout(open, delay) : open()))
  }
  const fill = async () => {
    const s = state()
    const approved = (await approveForms(s, 1, "card", undefined, false))!
    return fillForm(takeApproved(s, approved.approval, 1)!, card, (el) => fillCheck("card")(el))
  }
  const held = () => ["t", "n", "c", "h"].map((id) => $(id).value)

  test("approves the disabled number and code to wait for the type, only where there's one to choose", async () => {
    airline(null)
    expect((await approveForms(state(), 1, "card", undefined, false))?.roles.sort()).toEqual(["cc-csc", "cc-name", "cc-number", "cc-type"])
    // No type to choose: a disabled field is one the page keeps shut.
    $("t").disabled = true
    expect((await approveForms(state(), 1, "card", undefined, false))?.roles).toEqual(["cc-name"])
  })

  test("chooses the type first, then fills what that opens, at once or a moment later", async () => {
    for (const delay of [0, 150]) {
      airline(delay)
      const { filled } = await fill()
      expect([delay, [...filled].sort()]).toEqual([delay, ["cc-csc", "cc-name", "cc-number", "cc-type"]])
      expect([delay, held()]).toEqual([delay, ["MC", "5555555555554444", "123", "Alex Mercer"]])
    }
  })

  test("a number and code the page never opens get nothing", async () => {
    airline(null)
    const { filled } = await fill()
    expect([...filled].sort()).toEqual(["cc-name", "cc-type"])
    expect(held()).toEqual(["MC", "", "", "Alex Mercer"])
  })
})
