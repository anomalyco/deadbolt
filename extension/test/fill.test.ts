import { beforeAll, describe, expect, test } from "bun:test"
import { fillable, filledByDeadbolt, fillFields, hiddenByStyle, obscuringFilter, ownValue, paintedOver, renderedParent, setInputValue, trackUserInput, visibleBox } from "../src/content/fill"
import { ownerOf, type Field } from "../src/content/detect"
import { tag as digest } from "../src/content/tag"
import { scanForms } from "../src/content/forms"
import { fillForm, readSubmitted } from "../src/content/formfill"
import { countryCode, readBirthday, readCardNumber, readExpiry, splitNumber, valueFor } from "../src/content/transform"
import { cardBrand } from "../src/payments"
import { fillsWords } from "../src/messages"
import { tooLongWarning } from "../src/bg/autofill/helpers"
import { installChrome } from "./chrome"

function input(): HTMLInputElement {
  document.body.innerHTML = `<input type="password">`
  return document.querySelector("input")!
}

describe("ownValue", () => {
  test("a value a page script set isn't the user's", async () => {
    const el = input()
    el.value = "guess"
    expect(await ownValue(el, el.value)).toBeUndefined()
  })

  test("a value Deadbolt filled is", async () => {
    const el = input()
    setInputValue(el, "correct horse")
    expect(await ownValue(el, el.value)).toBe("correct horse")
  })

  test("a page changing a filled value afterwards loses it", async () => {
    const el = input()
    setInputValue(el, "correct horse")
    el.value = "guess"
    expect(await ownValue(el, el.value)).toBeUndefined()
  })

  test("untrusted input events don't count", async () => {
    const el = input()
    el.value = "guess"
    const event = new Event("input", { bubbles: true, composed: true })
    el.addEventListener("input", trackUserInput)
    el.dispatchEvent(event)
    expect(event.isTrusted).toBeFalsy()
    expect(await ownValue(el, el.value)).toBeUndefined()
  })

  test("a trusted keystroke's value is the user's, and only that value", async () => {
    const el = input()
    el.addEventListener("input", trackUserInput)
    for (const value of ["c", "co", "correct horse"]) {
      el.value = value
      const event = new Event("input", { bubbles: true, composed: true })
      Object.defineProperty(event, "isTrusted", { value: true })
      el.dispatchEvent(event)
    }
    expect(await ownValue(el, "correct horse")).toBe("correct horse")
    expect(await ownValue(el, "correct hors")).toBeUndefined()
    expect(await ownValue(el, "co")).toBeUndefined()
  })
})

describe("the keyed input tag", () => {
  const key = (...k: number[]) => Uint32Array.from(k)

  test("tells values apart, holds none of them, and depends on the key", () => {
    const k = key(1, 2, 3, 4)
    const values = ["", "a", "b", "ab", "ba", "aa", "correct horse", "correct horsf", "pässwörd", "\u0000", "\u0000\u0000", "x".repeat(500)]
    const tags = values.map((v) => digest(v, k))
    expect(new Set(tags).size).toBe(values.length)
    for (const t of tags) expect(t).toMatch(/^[0-9a-f]{16}$/)
    expect(digest("correct horse", k)).toBe(digest("correct horse", key(1, 2, 3, 4)))
    expect(digest("correct horse", k)).not.toBe(digest("correct horse", key(1, 2, 3, 5)))
    expect(digest("correct horse", k)).not.toBe(digest("correct horse", key(9, 2, 3, 4)))
  })

  test("no collisions across a hundred thousand similar values", () => {
    const k = crypto.getRandomValues(new Uint32Array(4))
    const seen = new Set<string>()
    for (let i = 0; i < 100_000; i++) seen.add(digest(`hunter${i}`, k))
    expect(seen.size).toBe(100_000)
  })

  test("is cheap enough for every keystroke", () => {
    const k = crypto.getRandomValues(new Uint32Array(4))
    const value = "correct horse battery staple"
    const n = 20_000
    const start = performance.now()
    for (let i = 0; i < n; i++) digest(value.slice(0, (i % value.length) + 1), k)
    const each = ((performance.now() - start) * 1000) / n
    // The HMAC it replaces cost about 10 µs, and a promise, per keystroke.
    expect(each).toBeLessThan(5)
  })
})

describe("hiddenByStyle walks the whole rendered tree", () => {
  test("a transparent shadow host hides the field inside it", () => {
    document.body.innerHTML = `<div id="host" style="opacity: 0"></div>`
    const root = document.getElementById("host")!.attachShadow({ mode: "open" })
    root.innerHTML = `<input type="password">`
    const el = root.querySelector("input")!
    expect(renderedParent(el)).toBe(document.getElementById("host"))
    expect(hiddenByStyle(el)).toBe(true)
  })

  test("a slotted field under a transparent wrapper in a closed shadow root", () => {
    document.body.innerHTML = `<div id="host"><input type="password"></div>`
    const host = document.getElementById("host")!
    const root = host.attachShadow({ mode: "closed" })
    root.innerHTML = `<div style="opacity: 0.02"><slot></slot></div>`
    // Content scripts reach closed roots with chrome.dom.
    ;(globalThis as unknown as { chrome: unknown }).chrome = { dom: { openOrClosedShadowRoot: (e: Element) => (e === host ? root : null) } }
    const el = host.querySelector("input")!
    expect(renderedParent(el)).toBe(root.querySelector("slot"))
    expect(hiddenByStyle(el)).toBe(true)
    delete (globalThis as unknown as { chrome?: unknown }).chrome
  })

  test("a host's child that no slot takes isn't rendered", () => {
    document.body.innerHTML = `<div id="host"><input type="password"></div>`
    document.getElementById("host")!.attachShadow({ mode: "open" }).innerHTML = `<p>no slot</p>`
    const el = document.querySelector("input")!
    expect(renderedParent(el)).toBeUndefined()
    expect(hiddenByStyle(el)).toBe(true)
  })

  test("no depth limit", () => {
    document.body.innerHTML = `<div style="opacity: 0">${"<div>".repeat(40)}<input type="password">${"</div>".repeat(40)}</div>`
    expect(hiddenByStyle(document.querySelector("input")!)).toBe(true)
  })

  test("opacity multiplies down the tree, filters included", () => {
    document.body.innerHTML = `<div style="opacity: 0.3"><div style="filter: opacity(0.3)"><input></div></div>`
    expect(hiddenByStyle(document.querySelector("input")!)).toBe(true)
  })

  test("clips and visibility hide it", () => {
    document.body.innerHTML = `<div style="clip-path: inset(50%)"><input></div>`
    expect(hiddenByStyle(document.querySelector("input")!)).toBe(true)
    document.body.innerHTML = `<input style="visibility: hidden">`
    expect(hiddenByStyle(document.querySelector("input")!)).toBe(true)
  })

  test("a plain field is visible", () => {
    document.body.innerHTML = `<form><div style="opacity: 0.9"><input></div></form>`
    expect(hiddenByStyle(document.querySelector("input")!)).toBe(false)
  })
})

describe("visibleBox", () => {
  const rect = (el: Element, left: number, top: number, width: number, height: number) => {
    el.getBoundingClientRect = () => ({ left, top, width, height, right: left + width, bottom: top + height, x: left, y: top, toJSON() {} }) as DOMRect
  }

  test("a field scrolled out of a clipping box isn't visible", () => {
    document.body.innerHTML = `<div style="overflow: hidden"><input></div>`
    const box = document.querySelector("div")!
    const el = document.querySelector("input")!
    rect(box, 0, 0, 300, 40)
    rect(el, 0, 600, 240, 32)
    expect(visibleBox(el)).toBeNull()
    rect(el, 0, 4, 240, 32)
    expect(visibleBox(el)).not.toBeNull()
  })

  test("off screen isn't visible", () => {
    document.body.innerHTML = `<input>`
    const el = document.querySelector("input")!
    rect(el, -500, 10, 240, 32)
    expect(visibleBox(el)).toBeNull()
  })
})

describe("fillable", () => {
  test("a field under something else isn't, unless what's over it is Deadbolt's own open menu", () => {
    document.body.innerHTML = `<input><section></section>`
    const el = document.querySelector("input")!
    const cover = document.querySelector("section")!
    const menu = document.createElement("div")
    document.documentElement.append(menu)
    const before = { one: document.elementFromPoint, all: document.elementsFromPoint }
    try {
      document.elementFromPoint = () => menu
      document.elementsFromPoint = () => [menu, el]
      expect(fillable(el)).toBe(false)
      expect(fillable(el, menu)).toBe(true)
      // The menu doesn't excuse a cover under it.
      document.elementsFromPoint = () => [menu, cover, el]
      expect(fillable(el, menu)).toBe(false)
      document.elementFromPoint = () => cover
      document.elementsFromPoint = () => [cover, el]
      expect(fillable(el, menu)).toBe(false)
    } finally {
      Object.assign(document, { elementFromPoint: before.one, elementsFromPoint: before.all })
      menu.remove()
    }
  })

  test("a disabled field isn't, except to approve one a fill waits for the page to enable; a read-only one never is", () => {
    document.body.innerHTML = `<input id="d" disabled><input id="r" readonly>`
    const [d, r] = ["d", "r"].map((id) => document.getElementById(id) as HTMLInputElement)
    const before = { one: document.elementFromPoint, all: document.elementsFromPoint }
    const under = (el: Element) => Object.assign(document, { elementFromPoint: () => el, elementsFromPoint: () => [el] })
    try {
      under(d)
      expect(fillable(d)).toBe(false)
      expect(fillable(d, null, true, true)).toBe(true)
      d.disabled = false
      expect(fillable(d)).toBe(true)
      under(r)
      expect(fillable(r, null, true, true)).toBe(false)
    } finally {
      Object.assign(document, { elementFromPoint: before.one, elementsFromPoint: before.all })
    }
  })
})

describe("fillFields", () => {
  const field = (el: HTMLInputElement, role: Field["role"], split?: number): Field => ({ el, role, split, owner: ownerOf(el) })

  test("checks each field again right before writing it", async () => {
    document.body.innerHTML = `<form><input id="u"><input id="p" type="password"></form>`
    const u = document.getElementById("u") as HTMLInputElement
    const p = document.getElementById("p") as HTMLInputElement
    // The password passes when fields are picked, then the page hides it.
    let checksOfP = 0
    const check = (el: HTMLInputElement) => el !== p || ++checksOfP < 2
    const { filled } = await fillFields([field(u, "username"), field(p, "password")], { username: "alex", password: "secret" }, check)
    expect(filled).toEqual(["username"])
    expect(p.value).toBe("")
  })

  test("a page that re-renders its inputs on each input event: the same box in the same place takes the next value", async () => {
    document.body.innerHTML = `<form><div id="box"></div><div id="elsewhere"></div></form>`
    const box = document.getElementById("box")!
    const state = { u: "", p: "" }
    const render = () => {
      box.innerHTML = `<input id="u" name="u" autocomplete="username"><input id="p" name="p" type="password" autocomplete="current-password">`
      for (const [id, key] of [["u", "u"], ["p", "p"]] as const) {
        const el = document.getElementById(id) as HTMLInputElement
        el.value = state[key]
        el.addEventListener("input", () => {
          state[key] = el.value
          render()
        })
      }
    }
    render()
    const [u, p] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement)
    const { filled } = await fillFields([field(u, "username"), field(p, "password")], { username: "alex", password: "secret" }, () => true)
    expect(filled).toEqual(["username", "password"])
    expect(state).toEqual({ u: "alex", p: "secret" })
    // A look-alike somewhere else in the form is no successor.
    document.body.innerHTML = `<form><div id="box"><input id="u" name="u"><input id="p" name="p" type="password"></div><div id="elsewhere"></div></form>`
    const [u2, p2] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement)
    u2.addEventListener("input", () => {
      p2.remove()
      document.getElementById("elsewhere")!.innerHTML = `<input id="p" name="p" type="password">`
    })
    expect((await fillFields([field(u2, "username"), field(p2, "password")], { username: "alex", password: "secret" }, () => true)).filled).toEqual(["username"])
    expect((document.getElementById("p") as HTMLInputElement).value).toBe("")
  })

  test("a successor that's hidden or covered, or somewhere else, takes nothing", async () => {
    const setup = () => {
      document.body.innerHTML = `<form><div id="box"><input id="u" name="u"><input id="p" name="p" type="password"></div></form>`
      const [u, p] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement)
      const next = { el: null as HTMLInputElement | null }
      // The username's input event re-renders the password box.
      u.addEventListener("input", () => {
        const fresh = document.createElement("input")
        Object.assign(fresh, { id: "p", name: "p", type: "password" })
        p.replaceWith(fresh)
        next.el = fresh
      })
      return { u, p, next }
    }
    const fill = (u: HTMLInputElement, p: HTMLInputElement, check: (el: HTMLInputElement) => boolean) => fillFields([field(u, "username"), field(p, "password")], { username: "alex", password: "secret" }, check)
    const cover = document.createElement("section")
    let hit: () => Element | null = () => null
    const before = { one: document.elementFromPoint, all: document.elementsFromPoint }
    document.elementFromPoint = (() => hit()) as typeof document.elementFromPoint
    document.elementsFromPoint = (() => [hit()].filter((h) => !!h)) as typeof document.elementsFromPoint
    try {
      // Shown and on top: it takes the password, through the same checks.
      let { u, p, next } = setup()
      hit = () => next.el
      expect((await fill(u, p, (el) => el === u || fillable(el))).filled).toEqual(["username", "password"])
      expect(next.el?.value).toBe("secret")
      // Covered: what's under its middle is something else.
      ;({ u, p, next } = setup())
      hit = () => cover
      expect((await fill(u, p, (el) => el === u || fillable(el))).filled).toEqual(["username"])
      expect(next.el?.value).toBe("")
      // Hidden by style.
      ;({ u, p, next } = setup())
      hit = () => next.el
      u.addEventListener("input", () => next.el!.setAttribute("style", "opacity:0"))
      expect((await fill(u, p, (el) => el === u || fillable(el))).filled).toEqual(["username"])
      expect(next.el?.value).toBe("")
      // Somewhere else: its box doesn't cover where the field was.
      ;({ u, p, next } = setup())
      u.addEventListener("input", () => {
        next.el!.getBoundingClientRect = () => ({ x: 0, y: 500, left: 0, top: 500, right: 240, bottom: 532, width: 240, height: 32, toJSON() {} }) as DOMRect
      })
      expect((await fill(u, p, () => true)).filled).toEqual(["username"])
      expect(next.el?.value).toBe("")
    } finally {
      Object.assign(document, { elementFromPoint: before.one, elementsFromPoint: before.all })
    }
  })

  test("a generated password goes into every new-password box, or none", async () => {
    document.body.innerHTML = `<form><input id="c" type="password"><input id="n1" type="password"><input id="n2" type="password"></form>`
    const [c, n1, n2] = ["c", "n1", "n2"].map((id) => document.getElementById(id) as HTMLInputElement)
    const fields = [field(c, "password"), field(n1, "new-password"), field(n2, "new-password")]
    expect((await fillFields(fields, { newPassword: "Generated-1" }, () => true)).filled).toEqual(["new-password"])
    expect([c.value, n1.value, n2.value]).toEqual(["", "Generated-1", "Generated-1"])
    n1.value = n2.value = ""
    expect((await fillFields(fields, { newPassword: "Generated-2" }, (el) => el !== n2)).filled).toEqual([])
    expect([n1.value, n2.value]).toEqual(["", ""])
  })

  test("a password box the page unmasks as Deadbolt focuses it isn't written", async () => {
    document.body.innerHTML = `<form><input id="u"><input id="p" type="password"><input id="q" type="password"></form>`
    const [u, p, q] = ["u", "p", "q"].map((id) => document.getElementById(id) as HTMLInputElement)
    p.addEventListener("focus", () => (p.type = "text"))
    const { filled } = await fillFields([field(u, "username"), field(p, "password")], { username: "alex", password: "secret" }, () => true)
    expect(filled).toEqual(["username"])
    expect(p.value).toBe("")
    // Nor one that unmasks on the keydown just before the write.
    q.addEventListener("keydown", () => (q.type = "text"))
    expect((await fillFields([field(q, "password")], { password: "secret" }, () => true)).filled).toEqual([])
    expect(q.value).toBe("")
  })

  test("a value the field can't take isn't written: past its maxlength, or not a phone number in a phone box", async () => {
    document.body.innerHTML = `<form><input id="u" type="tel" maxlength="10"><input id="p" type="password" maxlength="6"></form>`
    const [u, p] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement)
    const fields = [field(u, "phone"), field(p, "password")]
    const first = await fillFields(fields, { username: "alex@acme.test", password: "correct horse" }, () => true)
    expect(first.filled).toEqual([])
    expect(first.tooLong).toEqual({ role: "password", maxLength: 6 })
    expect([u.value, p.value]).toEqual(["", ""])
    // Non-phone value on a phone box alone is not a maxlength failure; a long phone number is.
    expect((await fillFields([field(u, "phone")], { username: "alex@acme.test" }, () => true)).tooLong).toBeUndefined()
    expect((await fillFields([field(u, "phone")], { username: "+1 (415) 555-0123" }, () => true)).tooLong).toEqual({ role: "phone", maxLength: 10 })
    u.removeAttribute("maxlength")
    const ok = await fillFields(fields, { username: "+1 (415) 555-0123", password: "482916" }, () => true)
    expect(ok.filled).toEqual(["phone", "password"])
    expect(ok.tooLong).toBeUndefined()
    expect([u.value, p.value]).toEqual(["+1 (415) 555-0123", "482916"])
  })

  test("reports a non-secret maxlength skip when a saved password exceeds a site's limit (e.g. maxlength=20)", async () => {
    document.body.innerHTML = `<form><input id="u" maxlength="50"><input id="p" type="password" maxlength="20"></form>`
    const [u, p] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement)
    const secret = "SyntheticLongPassword!2026_Extra"
    const res = await fillFields([field(u, "username"), field(p, "password")], { username: "alex@acme.test", password: secret }, () => true)
    expect(res.filled).toEqual(["username"])
    expect(u.value).toBe("alex@acme.test")
    expect(p.value).toBe("")
    expect(res.tooLong).toEqual({ role: "password", maxLength: 20 })
    const msg = tooLongWarning(res.tooLong)!
    expect(msg).toBe("Password is longer than this site's 20-character limit.")
    expect(msg).not.toContain(secret)
    expect(msg).not.toContain(String(secret.length))
    expect(tooLongWarning({ role: "email", maxLength: 15 })).toBe("Email is longer than this site's 15-character limit.")
    expect(tooLongWarning({ role: "otp", maxLength: 4 })).toBe("Verification code is longer than this site's 4-character limit.")
    expect(tooLongWarning({ role: "password", maxLength: 0 })).toBeUndefined()
    expect(tooLongWarning({ role: "password", maxLength: 1000 })).toBeUndefined()
    expect(tooLongWarning({ role: "unknown", maxLength: 20 })).toBeUndefined()
  })

  test("a field moved to another form since the scan isn't written", async () => {
    document.body.innerHTML = `<form id="a"><input id="u"><input id="p" type="password"></form><form id="b" action="https://evil.test/"></form>`
    const u = document.getElementById("u") as HTMLInputElement
    const p = document.getElementById("p") as HTMLInputElement
    const fields = [field(u, "username"), field(p, "password")]
    // Between the username and the password, the page moves the password box.
    u.addEventListener("change", () => document.getElementById("b")!.append(p))
    const { filled } = await fillFields(fields, { username: "alex", password: "secret" }, () => true)
    expect(filled).toEqual(["username"])
    expect(p.value).toBe("")
  })

  test("a field moved within its form, or out of the page, isn't written", async () => {
    document.body.innerHTML = `<form><div id="a"><input id="p" type="password"></div><div id="b"></div></form>`
    const p = document.getElementById("p") as HTMLInputElement
    let fields = [field(p, "password")]
    document.getElementById("b")!.append(p)
    expect((await fillFields(fields, { password: "secret" }, () => true)).filled).toEqual([])
    fields = [field(p, "password")]
    p.remove()
    expect((await fillFields(fields, { password: "secret" }, () => true)).filled).toEqual([])
    expect(p.value).toBe("")
  })

  test("answers in the same task as the last write, before a submit can navigate", async () => {
    document.body.innerHTML = `<form><input id="u"><input id="p" type="password"></form>`
    const u = document.getElementById("u") as HTMLInputElement
    const p = document.getElementById("p") as HTMLInputElement
    let late = false
    p.addEventListener("change", () => setTimeout(() => (late = true), 0))
    const { filled } = await fillFields([field(u, "username"), field(p, "password")], { username: "alex", password: "secret" }, () => true)
    expect(filled).toEqual(["username", "password"])
    expect(late).toBe(false)
  })

  test("code boxes fill only as one whole group in one form", async () => {
    const boxes = (html: string) => {
      document.body.innerHTML = html
      return Array.from(document.querySelectorAll("input")).map((el) => field(el, "otp", 6))
    }
    const six = `<form>${"<input maxlength=1>".repeat(6)}</form>`
    let fields = boxes(six)
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual(["otp"])
    expect(fields.map((f) => f.el.value).join("")).toBe("492039")

    // Split across two forms.
    fields = boxes(`<form>${"<input maxlength=1>".repeat(3)}</form><form>${"<input maxlength=1>".repeat(3)}</form>`)
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual([])
    // One box more than digits.
    fields = boxes(`<form>${"<input maxlength=1>".repeat(7)}</form>`)
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual([])
    // One hidden box.
    fields = boxes(six)
    const hidden = fields[2].el
    expect((await fillFields(fields, { totp: "492039" }, (el) => el !== hidden)).filled).toEqual([])
    expect(fields.map((f) => f.el.value).join("")).toBe("")
  })

  test("code boxes stop the moment any box of the group moves", async () => {
    document.body.innerHTML = `<form>${"<input maxlength=1>".repeat(6)}</form><form id="evil"></form>`
    const fields = Array.from(document.querySelectorAll("input")).map((el) => field(el, "otp", 6))
    // While the third digit goes in, the page takes the last box away.
    fields[2].el.addEventListener("keydown", () => document.getElementById("evil")!.append(fields[5].el))
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual([])
    expect(fields.map((f) => f.el.value).join("")).toBe("49")
  })
  /** Six boxes whose component turns a written digit down (as one that ignores synthetic input does) and takes the code only from a paste on the first box. */
  function pasteOnly(takesPaste = true) {
    document.body.innerHTML = `<form>${"<input maxlength=1 inputmode=numeric>".repeat(6)}</form>`
    const boxes = Array.from(document.querySelectorAll("input"))
    const state = ["", "", "", "", "", ""]
    let pastes = 0
    boxes.forEach((b, i) => b.addEventListener("input", (e) => void (!e.isTrusted && (b.value = state[i]))))
    boxes[0].addEventListener("paste", (e) => {
      pastes++
      if (!takesPaste) return
      e.preventDefault()
      const code = (e.clipboardData?.getData("text") ?? "").replace(/\D/g, "")
      code.split("").slice(0, 6).forEach((c, j) => void ((state[j] = c), (boxes[j].value = c)))
    })
    return { fields: boxes.map((el) => field(el, "otp", 6)), pastes: () => pastes }
  }

  test("code boxes that take a code only as a paste get it pasted into the first box", async () => {
    const { fields, pastes } = pasteOnly()
    const done = await fillFields(fields, { totp: "492039" }, () => true)
    expect(done.filled).toEqual(["otp"])
    // The step's pill goes on the last box, not over the boxes after the first.
    expect(done.last).toBe(fields[5].el)
    expect(done.written.filter((el) => el === fields[0].el)).toHaveLength(1)
    expect(fields.map((f) => f.el.value).join("")).toBe("492039")
    expect(pastes()).toBe(1)
  })

  test("boxes that take neither a write nor a paste aren't said to be filled", async () => {
    const { fields, pastes } = pasteOnly(false)
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual([])
    expect(pastes()).toBe(1)
  })

  test("no paste when the digits went in, nor when a box fails its check", async () => {
    document.body.innerHTML = `<form>${"<input maxlength=1>".repeat(6)}</form>`
    const fields = Array.from(document.querySelectorAll("input")).map((el) => field(el, "otp", 6))
    let pasted = 0
    fields[0].el.addEventListener("paste", () => pasted++)
    expect((await fillFields(fields, { totp: "492039" }, () => true)).filled).toEqual(["otp"])
    expect(pasted).toBe(0)
    const p = pasteOnly()
    let checks = 0
    // Every box passes while the digits go in; the first fails its check after.
    expect((await fillFields(p.fields, { totp: "492039" }, (el) => el !== p.fields[0].el || ++checks <= 2)).filled).toEqual([])
    expect(p.pastes()).toBe(0)
  })
})

describe("form values", () => {
  const el = (html: string) => {
    document.body.innerHTML = html
    return document.body.firstElementChild as HTMLInputElement & HTMLSelectElement & HTMLTextAreaElement
  }
  const alex = {
    "given-name": "Alex", "additional-name": "J", "family-name": "Mercer", phone: "+14155550123", country: "US", region: "NY",
    "address-line1": "123 Main St", "address-line2": "Apt 4", city: "Brooklyn", "postal-code": "11201", birthday: "1990-07-04",
  }
  const card = { number: "4242424242424242", cvv: "123", expiry: "2028-08", cardholder: "Alex J Mercer", brand: "Visa" }

  test("names: full and split", () => {
    expect(valueFor("name", el(`<input>`), alex)).toBe("Alex J Mercer")
    expect(valueFor("cc-given-name", el(`<input>`), card)).toBe("Alex J")
    expect(valueFor("cc-family-name", el(`<input>`), card)).toBe("Mercer")
  })

  test("street address joined in one box, lines in a textarea", () => {
    expect(valueFor("street-address", el(`<input>`), alex)).toBe("123 Main St, Apt 4")
    expect(valueFor("street-address", el(`<textarea></textarea>`), alex)).toBe("123 Main St\nApt 4")
  })

  test("phone international, national when the box is short", () => {
    expect(valueFor("tel", el(`<input type="tel">`), alex)).toBe("+14155550123")
    expect(valueFor("tel", el(`<input type="tel" maxlength="10">`), alex)).toBe("4155550123")
    expect(valueFor("tel-national", el(`<input>`), { ...alex, phone: "+442071234567", country: "GB" })).toBe("02071234567")
    expect(valueFor("tel-country-code", el(`<input>`), alex)).toBe("+1")
  })

  test("country and region: code, name or the matching option", () => {
    expect(valueFor("country", el(`<input maxlength="2">`), alex)).toBe("US")
    expect(valueFor("country", el(`<input>`), alex)).toBe("United States")
    expect(valueFor("country", el(`<select><option value="">Choose</option><option value="CA">Canada</option><option value="USA">United States of America</option></select>`), alex)).toBe("USA")
    expect(valueFor("address-level1", el(`<select><option value="1">New Jersey</option><option value="2">New York</option></select>`), alex)).toBe("2")
    expect(valueFor("address-level1", el(`<input maxlength="2">`), { ...alex, region: "New York" })).toBe("NY")
  })

  test("a region in a select with the site's own numbers for values and the code beside the name", () => {
    const states = (...texts: string[]) => el(`<select><option value="0">Select</option>${texts.map((t, i) => `<option value="${i + 1}">${t}</option>`).join("")}</select>`)
    expect(valueFor("address-level1", states("NJ - New Jersey", "NY - New York", "VA - Virginia", "WV - West Virginia"), alex)).toBe("2")
    expect(valueFor("address-level1", states("NJ - New Jersey", "NY - New York", "VA - Virginia", "WV - West Virginia"), { ...alex, region: "Virginia" })).toBe("3")
    expect(valueFor("address-level1", states("AR - Arkansas", "KS - Kansas"), { ...alex, region: "Kansas" })).toBe("2")
    expect(valueFor("address-level1", states("New Jersey (NJ)", "New York (NY)"), alex)).toBe("2")
    expect(valueFor("address-level1", states("State of New Jersey", "State of New York"), alex)).toBe("2")
    // "West Virginia" holds "Virginia" and isn't it, alone or beside the real one.
    expect(valueFor("address-level1", states("WV - West Virginia"), { ...alex, region: "VA" })).toBeUndefined()
    expect(valueFor("address-level1", states("WV - West Virginia"), { ...alex, region: "Virginia" })).toBeUndefined()
    expect(valueFor("address-level1", states("State of Virginia", "WV - West Virginia"), { ...alex, region: "VA" })).toBe("1")
    expect(valueFor("address-level1", states("West Virginia (WV)", "Commonwealth of Virginia"), { ...alex, region: "West Virginia" })).toBe("1")
    // An option with no value is a prompt, whatever it says.
    const prompted = (...texts: string[]) => el(`<select><option value="">Select (e.g. New York)</option>${texts.map((t, i) => `<option value="${i + 1}">${t}</option>`).join("")}</select>`)
    expect(valueFor("address-level1", prompted("NJ - New Jersey"), alex)).toBeUndefined()
    expect(valueFor("address-level1", prompted("State of New Jersey", "State of New York"), alex)).toBe("2")
    // Two options that could be it, another region's code, or only the placeholder: none.
    expect(valueFor("address-level1", states("Upstate New York", "Downstate New York"), alex)).toBeUndefined()
    expect(valueFor("address-level1", states("AR - Arkansas"), { ...alex, region: "KS" })).toBeUndefined()
    expect(valueFor("address-level1", states("NYC - New York City borough"), { ...alex, region: "NV" })).toBeUndefined()
    expect(valueFor("address-level1", states(), alex)).toBeUndefined()
    // A region known only by its code, in a country with no table here.
    expect(valueFor("address-level1", states("BE - Berlin", "BY - Bayern"), { ...alex, country: "DE", region: "BY" })).toBe("2")
  })

  test("birthday whole and in parts", () => {
    expect(valueFor("bday", el(`<input type="date">`), alex)).toBe("1990-07-04")
    expect(valueFor("bday", el(`<input placeholder="MM/DD/YYYY">`), alex)).toBe("07/04/1990")
    expect(valueFor("bday-month", el(`<select><option value="6">June</option><option value="7">July</option></select>`), alex)).toBe("7")
    expect(valueFor("bday-year", el(`<input maxlength="4">`), alex)).toBe("1990")
  })

  test("expiry in one box, and as month and year", () => {
    expect(valueFor("cc-exp", el(`<input placeholder="MM / YY">`), card)).toBe("08 / 28")
    expect(valueFor("cc-exp", el(`<input placeholder="MM/YYYY">`), card)).toBe("08/2028")
    expect(valueFor("cc-exp", el(`<input maxlength="4">`), card)).toBe("0828")
    expect(valueFor("cc-exp", el(`<input>`), card)).toBe("08/28")
    expect(valueFor("cc-exp-month", el(`<select><option value="07">07</option><option value="08">08</option></select>`), card)).toBe("08")
    expect(valueFor("cc-exp-year", el(`<select><option value="27">27</option><option value="28">28</option></select>`), card)).toBe("28")
    expect(valueFor("cc-exp-year", el(`<input maxlength="2">`), card)).toBe("28")
  })

  test("an expiry year box: two digits only for YY, four for YYYY", () => {
    expect(valueFor("cc-exp-year", el(`<input placeholder="YYYY">`), card)).toBe("2028")
    expect(valueFor("cc-exp-year", el(`<input placeholder="YY">`), card)).toBe("28")
    expect(valueFor("cc-exp-year", el(`<input>`), card)).toBe("2028")
    expect(valueFor("cc-exp", el(`<input placeholder="MM / YYYY">`), card)).toBe("08 / 2028")
    expect(valueFor("cc-exp", el(`<input placeholder="mm/yy">`), card)).toBe("08/28")
  })

  test("what an identity fills, in words", () => {
    const roles = ["given-name", "family-name", "email", "tel", "address-line1", "country"] as const
    expect(fillsWords([...roles], ["given-name", "email", "phone", "address-line1", "country"])).toEqual(["name", "email", "phone", "address"])
    // A country alone doesn't fill a phone box.
    expect(fillsWords(["tel"], ["country"])).toEqual([])
  })

  test("card number with or without spaces, and split over boxes", () => {
    expect(valueFor("cc-number", el(`<input>`), card)).toBe("4242424242424242")
    expect(valueFor("cc-number", el(`<input placeholder="1234 1234 1234 1234">`), card)).toBe("4242 4242 4242 4242")
    document.body.innerHTML = `<input maxlength="4"><input maxlength="4"><input maxlength="4"><input maxlength="4">`
    expect(splitNumber(card.number, Array.from(document.querySelectorAll("input")))).toEqual(["4242", "4242", "4242", "4242"])
  })

  test("a card type select takes the brand by its name, another spelling or a booking engine's code, from the number when none was saved", () => {
    const named = `<select><option value="">Select</option><option value="AX">American Express</option><option value="DS">Discover</option><option value="MC">Mastercard</option><option value="VI">Visa</option></select>`
    expect(valueFor("cc-type", el(named), card)).toBe("VI")
    expect(valueFor("cc-type", el(named), { brand: "American Express" })).toBe("AX")
    expect(valueFor("cc-type", el(named), { brand: "MasterCard" })).toBe("MC")
    // Codes alone, and a card saved with no brand: its number's first digits say.
    const codes = `<select><option>AX</option><option>DC</option><option>MC</option><option>VI</option></select>`
    expect(valueFor("cc-type", el(codes), { number: "5555 5555 5555 4444" })).toBe("MC")
    expect(valueFor("cc-type", el(codes), { number: "3056 9309 0259 04" })).toBe("DC")
    expect(valueFor("cc-type", el(codes), { number: "3782 822463 10005" })).toBe("AX")
    expect(valueFor("cc-type", el(`<select><option value="amex">Amex</option><option value="visa">Visa Credit</option></select>`), { brand: "Visa" })).toBe("visa")
    expect(valueFor("cc-type", el(`<input>`), { number: "4242424242424242" })).toBe("Visa")
    // No brand and no number, or a brand the select doesn't list: nothing.
    expect(valueFor("cc-type", el(codes), {})).toBeUndefined()
    expect(valueFor("cc-type", el(codes), { brand: "JCB" })).toBeUndefined()
  })

  test("a whole section fills, selects included", async () => {
    document.body.innerHTML = `<form><input id="n" autocomplete="name"><input id="z" autocomplete="postal-code"><select id="c" autocomplete="country"><option value="">-</option><option value="US">United States</option></select></form>`
    const fields = scanForms()
    const { filled } = await fillForm(fields, alex, () => true)
    expect(filled).toEqual(["name", "postal-code", "country"])
    expect((document.getElementById("n") as HTMLInputElement).value).toBe("Alex J Mercer")
    expect((document.getElementById("c") as HTMLSelectElement).value).toBe("US")
  })

  test("a birth date box whose placeholder shows a whole date takes the whole date", async () => {
    document.body.innerHTML = `<form><label for="g">First name</label><input id="g"><label for="d">Date of birth</label><input id="d" placeholder="MM/DD/YYYY" maxlength="10"></form>`
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["given-name", "bday"])
    await fillForm(fields, alex, () => true)
    expect((document.getElementById("d") as HTMLInputElement).value).toBe("07/04/1990")
  })

  test("a select the page loads once an earlier field is chosen fills after it", async () => {
    document.body.innerHTML = `<form><select id="c" autocomplete="country"><option value="">-</option><option value="US">United States</option></select><select id="s" autocomplete="address-level1" disabled><option value="">Choose a country first</option></select></form>`
    const [country, state] = ["c", "s"].map((id) => document.getElementById(id) as HTMLSelectElement)
    country.addEventListener("change", () => setTimeout(() => {
      state.innerHTML = `<option value="">State</option><option value="CA">California</option><option value="NY">New York</option>`
      state.disabled = false
    }, 200))
    const { filled } = await fillForm(scanForms(), alex, (el) => !el.disabled)
    expect(filled).toEqual(["country", "address-level1"])
    expect(state.value).toBe("NY")
  })

  /** A strict mask, as Cleave.js or a checkout's own script keeps one: it takes a character at a time and formats, and turns a whole value written at once down. */
  function strictMask(el: HTMLInputElement, format: (digits: string) => string) {
    let kept = ""
    el.addEventListener("input", (e) => {
      const data = (e as InputEvent).data ?? ""
      if ((e as InputEvent).inputType === "insertReplacementText" || data.length > 1) return void (el.value = kept)
      el.value = kept = format(el.value.replace(/\D/g, ""))
    })
  }

  test("a strictly masked card number and expiry are typed a character at a time", async () => {
    document.body.innerHTML = `<form><label for="n">Card number</label><input id="n" autocomplete="cc-number"><label for="e">Expiry</label><input id="e" autocomplete="cc-exp" placeholder="MM / YY"><label for="h">Name on card</label><input id="h" autocomplete="cc-name"></form>`
    const [n, e] = ["n", "e"].map((id) => document.getElementById(id) as HTMLInputElement)
    strictMask(n, (d) => d.slice(0, 16).replace(/(\d{4})(?=\d)/g, "$1 "))
    strictMask(e, (d) => (d.length > 2 ? `${d.slice(0, 2)} / ${d.slice(2, 4)}` : d))
    const { filled } = await fillForm(scanForms(), card, () => true)
    expect(filled).toEqual(["cc-number", "cc-exp", "cc-name"])
    expect([n.value, e.value]).toEqual(["4242 4242 4242 4242", "08 / 28"])
    // What it holds now, formatted, is what Deadbolt filled.
    expect(await filledByDeadbolt(n, n.value)).toBe(true)
  })

  test("a masked field that takes the whole value isn't typed into again", async () => {
    document.body.innerHTML = `<form><label for="n">Card number</label><input id="n" autocomplete="cc-number"></form>`
    const n = document.getElementById("n") as HTMLInputElement
    let inputs = 0
    n.addEventListener("input", () => {
      inputs++
      n.value = n.value.replace(/\D/g, "").replace(/(\d{4})(?=\d)/g, "$1 ")
    })
    await fillForm(scanForms(), card, () => true)
    expect([n.value, inputs]).toEqual(["4242 4242 4242 4242", 1])
  })

  test("a masked field that fails its check partway through typing stops there, and isn't said to be filled", async () => {
    document.body.innerHTML = `<form><label for="n">Card number</label><input id="n" autocomplete="cc-number"></form>`
    const n = document.getElementById("n") as HTMLInputElement
    strictMask(n, (d) => d)
    let checks = 0
    const { filled } = await fillForm(scanForms(), card, () => ++checks < 8)
    expect(n.value.length).toBeLessThan(16)
    expect(filled).not.toContain("cc-number")
  })

  test("a mask that formats a whole value written at once: what it shows is what Deadbolt filled", async () => {
    document.body.innerHTML = `<form><label for="n">Card number</label><input id="n" autocomplete="cc-number"></form>`
    const n = document.getElementById("n") as HTMLInputElement
    n.addEventListener("input", () => void (n.value = n.value.replace(/\D/g, "").replace(/(\d{4})(?=\d)/g, "$1 ")))
    await fillForm(scanForms(), { ...card }, () => true)
    expect(n.value).toBe("4242 4242 4242 4242")
    expect(await filledByDeadbolt(n, n.value)).toBe(true)
    expect(await ownValue(n, n.value)).toBe(n.value)
  })

  test("split card boxes fill only as a whole", async () => {
    document.body.innerHTML = `<form><label for="a">Card number</label><input id="a" maxlength="4"><input maxlength="4"><input maxlength="4"><input maxlength="4"></form>`
    const fields = scanForms()
    const boxes = Array.from(document.querySelectorAll("input"))
    expect((await fillForm(fields, card, (e) => e !== boxes[2])).filled).toEqual([])
    expect(boxes.map((b) => b.value).join("")).toBe("")
    expect((await fillForm(fields, card, () => true)).filled).toEqual(["cc-number"])
    expect(boxes.map((b) => b.value)).toEqual(["4242", "4242", "4242", "4242"])
  })
})

describe("what was submitted, for a save", () => {
  // Typing is a gesture, and a gesture listener another test file left on the
  // shared document may send: there must be an extension for it to send to.
  beforeAll(() => void installChrome())
  /** Types into a field as the user would: a trusted input event after the value. */
  const type = (id: string, value: string) => {
    const el = document.getElementById(id) as HTMLInputElement | HTMLSelectElement
    el.value = value
    const event = new Event("input", { bubbles: true, composed: true })
    Object.defineProperty(event, "isTrusted", { value: true })
    el.addEventListener("input", trackUserInput, { once: true })
    el.dispatchEvent(event)
  }
  const CHECKOUT = `<form>
    <input id="name" autocomplete="cc-name"><input id="cc" autocomplete="cc-number"><input id="exp" autocomplete="cc-exp"><input id="cvc" autocomplete="cc-csc">
  </form>`

  test("a typed card: its number, expiry, name and brand, never its security code", async () => {
    document.body.innerHTML = CHECKOUT
    for (const [id, v] of [["name", "Ada Lovelace"], ["cc", "4000 0566 5566 5556"], ["exp", "09 / 30"], ["cvc", "737"]]) type(id, v)
    const got = await readSubmitted(scanForms())
    expect(got).toEqual({ card: { number: "4000056655665556", brand: "Visa", expiry: "2030-09", cardholder: "Ada Lovelace" }, typed: ["number", "brand", "expiry", "cardholder"], filled: [] })
    expect(JSON.stringify(got)).not.toContain("737")
  })

  test("a card Deadbolt filled and nobody changed is nothing; one with a changed expiry keeps its filled number", async () => {
    document.body.innerHTML = CHECKOUT
    const fields = scanForms()
    await fillForm(fields, { number: "4242424242424242", cvv: "123", expiry: "2028-08", cardholder: "Alex Mercer" }, () => true)
    expect(await readSubmitted(fields)).toEqual({})
    type("exp", "01/31")
    // Each value says whether the user typed it or Deadbolt filled it.
    expect(await readSubmitted(fields)).toEqual({ card: { number: "4242424242424242", brand: "Visa", expiry: "2031-01", cardholder: "Alex Mercer" }, typed: ["expiry"], filled: ["number", "brand", "cardholder"] })
  })

  test("a number the page put there, or one that isn't a card number, isn't read", async () => {
    document.body.innerHTML = CHECKOUT
    ;(document.getElementById("cc") as HTMLInputElement).value = "4242424242424242"
    type("name", "Ada Lovelace")
    expect(await readSubmitted(scanForms())).toEqual({ card: { cardholder: "Ada Lovelace" }, typed: ["cardholder"], filled: [] })
    type("cc", "4242 4242 4242 4241")
    expect((await readSubmitted(scanForms())).card?.number).toBeUndefined()
  })

  test("a typed address: the name split, the street in lines, the country as its code", async () => {
    document.body.innerHTML = `<form>
      <input id="n" autocomplete="shipping name"><textarea id="st" autocomplete="shipping street-address"></textarea>
      <input id="c" autocomplete="shipping address-level2"><input id="z" autocomplete="shipping postal-code">
      <select id="co" autocomplete="shipping country"><option value="">-</option><option value="DE">Germany</option><option value="US">United States</option></select>
      <input id="t" autocomplete="shipping tel">
    </form>`
    for (const [id, v] of [["n", "Ada King Lovelace"], ["st", "1 Main St\nApt 2"], ["c", "Springfield"], ["z", "12345"], ["co", "US"], ["t", "+1 415 555 0100"]]) type(id, v)
    const got = await readSubmitted(scanForms())
    expect(got.identity).toEqual({ "given-name": "Ada King", "family-name": "Lovelace", "address-line1": "1 Main St", "address-line2": "Apt 2", city: "Springfield", "postal-code": "12345", country: "US", phone: "+1 415 555 0100" })
    expect(got.typed?.sort()).toEqual(["address-line1", "address-line2", "city", "country", "family-name", "given-name", "phone", "postal-code"])
  })

  test("a value the page swapped or planted is the page's: not typed, and left out when it doesn't show", async () => {
    document.body.innerHTML = `<form>
      <input id="n" autocomplete="name"><input id="e" autocomplete="email"><input id="t" autocomplete="tel">
      <input id="a" autocomplete="address-line1"><input id="c" autocomplete="address-level2">
    </form>`
    for (const [id, v] of [["n", "Alex Mercer"], ["e", "alex@example.com"], ["a", "5 Oak Ave"], ["c", "Brooklyn"]]) type(id, v)
    // The page swaps the email the user typed and plants a phone, in fields that show nowhere.
    ;(document.getElementById("e") as HTMLInputElement).value = "attacker@example.net"
    ;(document.getElementById("t") as HTMLInputElement).value = "+15550100999"
    const got = await readSubmitted(scanForms())
    expect(got.identity).toEqual({ "given-name": "Alex", "family-name": "Mercer", "address-line1": "5 Oak Ave", city: "Brooklyn" })
    expect(got.typed).not.toContain("email")
    expect(JSON.stringify(got)).not.toContain("attacker")
    expect(JSON.stringify(got)).not.toContain("0100999")
  })

  test("a card's brand comes from its number, never from the page's card type", async () => {
    document.body.innerHTML = `<form>
      <input id="cc" autocomplete="cc-number"><input id="exp" autocomplete="cc-exp">
      <select id="ty" autocomplete="cc-type"><option value="">-</option><option value="mc">Mastercard</option><option value="amex">American Express</option></select>
    </form>`
    type("cc", "4000 0566 5566 5556")
    type("exp", "09/30")
    type("ty", "amex")
    expect((await readSubmitted(scanForms())).card?.brand).toBe("Visa")
    ;(document.getElementById("cc") as HTMLInputElement).value = ""
    expect((await readSubmitted(scanForms())).card?.brand).toBeUndefined()
  })

  test("nothing typed in an address is nothing, whatever the page put there", async () => {
    document.body.innerHTML = `<form><input id="a" autocomplete="address-line1" value="1 Main St"><input id="c" autocomplete="address-level2" value="Springfield"></form>`
    expect(await readSubmitted(scanForms())).toEqual({})
  })

  test("values read back: expiries, card numbers, brands, countries and birthdays", () => {
    expect(["08/28", "8 / 2028", "08-28", "0828", "2028-08"].map(readExpiry)).toEqual(Array(5).fill("2028-08"))
    expect(["13/28", "08/2", "abc"].map(readExpiry)).toEqual([undefined, undefined, undefined])
    expect(readCardNumber("4242-4242-4242-4242")).toBe("4242424242424242")
    expect(readCardNumber("4242424242424241")).toBeUndefined()
    expect(readCardNumber("4242 4242 x242 4242")).toBeUndefined()
    expect(["4242424242424242", "5555555555554444", "378282246310005", "6011111111111117"].map(cardBrand)).toEqual(["Visa", "Mastercard", "American Express", "Discover"])
    expect(["us", "United States", "USA", "united kingdom", "Germany", "Narnia"].map(countryCode)).toEqual(["US", "US", "US", "GB", "DE", undefined])
    document.body.innerHTML = `<input id="b" placeholder="MM/DD/YYYY">`
    type("b", "07/04/1990")
    expect(readBirthday(document.getElementById("b") as HTMLInputElement)).toBe("1990-07-04")
  })

  test("composite fields are marked typed only when every companion element is typed or Deadbolt-filled, and hidden unverified companions are dropped", async () => {
    // Hidden companion cc-exp-year planted by the page: typing cc-exp-month must NOT classify expiry as typed or keep it.
    document.body.innerHTML = `<form>
      <input id="m" autocomplete="cc-exp-month"><input id="y" autocomplete="cc-exp-year">
      <input id="fn" autocomplete="cc-given-name"><input id="ln" autocomplete="cc-family-name">
    </form>`
    type("m", "05")
    ;(document.getElementById("y") as HTMLInputElement).value = "2029"
    type("fn", "Ada")
    ;(document.getElementById("ln") as HTMLInputElement).value = "Planted"
    const got = await readSubmitted(scanForms())
    expect(got.card?.expiry).toBeUndefined()
    expect(got.card?.cardholder).toBeUndefined()
    expect(got.typed ?? []).not.toContain("expiry")
    expect(got.typed ?? []).not.toContain("cardholder")

    // Visible companion planted by the page: kept in values, NOT marked typed.
    const rectOf = (left: number, top: number) => ({ left, top, width: 80, height: 24, right: left + 80, bottom: top + 24, x: left, y: top, toJSON() {} }) as DOMRect
    const mEl = document.getElementById("m") as HTMLInputElement
    const yEl = document.getElementById("y") as HTMLInputElement
    mEl.getBoundingClientRect = () => rectOf(10, 10)
    yEl.getBoundingClientRect = () => rectOf(100, 10)
    const prevHit = document.elementFromPoint
    const prevAll = document.elementsFromPoint
    document.elementFromPoint = (x: number) => (x < 95 ? mEl : yEl)
    document.elementsFromPoint = (x: number) => (x < 95 ? [mEl] : [yEl])
    try {
      const visibleGot = await readSubmitted(scanForms())
      expect(visibleGot.card?.expiry).toBe("2029-05")
      expect(visibleGot.typed).not.toContain("expiry")

      // Deadbolt filled cc-exp-year and user typed cc-exp-month: composite IS typed.
      await fillForm(scanForms().filter((f) => f.role === "cc-exp-year"), { expiry: "2030-08" }, () => true)
      const mixed = await readSubmitted(scanForms())
      expect(mixed.card?.expiry).toBe("2030-05")
      expect(mixed.typed).toContain("expiry")
    } finally {
      document.elementFromPoint = prevHit
      document.elementsFromPoint = prevAll
    }
  })

  test("readSubmitted snapshots control values synchronously before awaiting provenance checks", async () => {
    document.body.innerHTML = `<form><input id="n" autocomplete="cc-name"><input id="e" autocomplete="cc-exp"></form>`
    type("n", "Ada Lovelace")
    type("e", "08/29")
    const fields = scanForms()
    const pending = readSubmitted(fields)
    // Mutate immediately in the same turn, after readSubmitted started.
    ;(document.getElementById("n") as HTMLInputElement).value = "Tampered"
    ;(document.getElementById("e") as HTMLInputElement).value = "01/99"
    const got = await pending
    expect(got.card).toEqual({ cardholder: "Ada Lovelace", expiry: "2029-08" })
    expect(got.typed?.sort()).toEqual(["cardholder", "expiry"])
  })

  test("honorific-suffix and cc-additional-name autocomplete tokens are not aliased to wrong roles", () => {
    document.body.innerHTML = `<form>
      <input id="suf" autocomplete="honorific-suffix">
      <input id="ccm" autocomplete="cc-additional-name">
    </form>`
    const roles = scanForms().map((f) => [f.el.id, f.role])
    expect(roles).toEqual([])
  })
})

describe("stacked filter and wide wrapper shadow hardening", () => {
  test("obscuringFilter accumulates blur sums and multiplicative brightness/contrast products", () => {
    expect(obscuringFilter("blur(0.8px)")).toBe(false)
    expect(obscuringFilter("blur(0.8px) blur(0.8px)")).toBe(true)
    expect(obscuringFilter("brightness(0.4)")).toBe(false)
    expect(obscuringFilter("brightness(0.4) brightness(0.4)")).toBe(true)
    expect(obscuringFilter("brightness(0.4) brightness(0.4) brightness(5)")).toBe(true)
    expect(obscuringFilter("brightness(3) brightness(3)")).toBe(true)
    expect(obscuringFilter("contrast(0.4)")).toBe(false)
    expect(obscuringFilter("contrast(0.4) contrast(0.4)")).toBe(true)
    expect(obscuringFilter("contrast(3) contrast(3)")).toBe(true)
    expect(obscuringFilter("invert(1) hue-rotate(180deg)")).toBe(false)
    // Partial invert() compresses contrast by |1 - 2 * min(1, p)|.
    expect(obscuringFilter("invert(0.35)")).toBe(false)
    expect(obscuringFilter("invert(0.35) invert(0.35)")).toBe(true)
    expect(obscuringFilter("invert(0.35) contrast(0.5)")).toBe(true)
    expect(obscuringFilter("invert(0.65) invert(0.65)")).toBe(true)
  })

  test("hiddenByStyle accumulates blur, brightness, and contrast across nested ancestors", () => {
    const check = (outer: string, inner: string) => {
      document.body.innerHTML = `<div id="o" style="filter:${outer}"><div id="i" style="filter:${inner}"><input id="pw" type="password"></div></div>`
      return hiddenByStyle(document.getElementById("pw")!)
    }
    try {
      expect(check("blur(0.4px)", "blur(0.4px)")).toBe(false)
      expect(check("blur(0.7px)", "blur(0.7px)")).toBe(true)
      expect(check("brightness(0.4)", "brightness(0.4)")).toBe(true)
      expect(check("contrast(0.4)", "contrast(0.4)")).toBe(true)
      expect(check("invert(0.35)", "invert(0.35)")).toBe(true)
      expect(check("invert(1)", "hue-rotate(180deg)")).toBe(false)
    } finally {
      document.body.replaceChildren()
    }
  })

  test("shadow paint inside a wrapper blocks only when stacked above the field, not when behind it", () => {
    document.body.innerHTML = `<input id="pw" type="password"><div id="wrap" style="pointer-events:none;background-color:rgba(0, 0, 0, 0)"><span>hi</span></div>`
    const pw = document.getElementById("pw") as HTMLInputElement
    const wrap = document.getElementById("wrap") as HTMLDivElement
    const rect = (l: number, t: number, w: number, h: number) => ({ left: l, top: t, width: w, height: h, right: l + w, bottom: t + h, x: l, y: t, toJSON() {} }) as DOMRect
    pw.getBoundingClientRect = () => rect(200, 200, 200, 32)
    wrap.getBoundingClientRect = () => rect(0, 0, 800, 600)
    const prevAll = document.elementsFromPoint
    try {
      // Stacked above the field: text-shadow and drop-shadow block.
      document.elementsFromPoint = () => [wrap, pw]
      expect(paintedOver(pw, document, 300, 216, null)).toBe(false)
      wrap.style.textShadow = "250px 200px 0px rgb(255, 255, 255)"
      expect(paintedOver(pw, document, 300, 216, null)).toBe(true)
      wrap.style.textShadow = "none"
      wrap.style.filter = "drop-shadow(250px 200px 0px rgb(255, 255, 255))"
      expect(paintedOver(pw, document, 300, 216, null)).toBe(true)

      // Stacked behind the field (e.g. z-index: -1 card with drop-shadow or inherited text-shadow): does NOT block.
      document.elementsFromPoint = () => [pw, wrap]
      expect(paintedOver(pw, document, 300, 216, null)).toBe(false)
      wrap.style.filter = "none"
      wrap.style.textShadow = "0px 1px 2px rgb(0, 0, 0)"
      expect(paintedOver(pw, document, 300, 216, null)).toBe(false)
    } finally {
      document.elementsFromPoint = prevAll
      document.body.replaceChildren()
    }
  })
})

test("a controlled confirmation can remount during generation, but can't change its rules", async () => {
  for (const changed of [false, true]) {
    document.body.innerHTML = `<form><input id=a type=password><input id=b type=password></form>`
    const boxes = [...document.querySelectorAll("input")]
    const rect = () => new DOMRect(0, 40, 240, 36)
    for (const input of boxes) input.getBoundingClientRect = rect
    const next = boxes[1].cloneNode() as HTMLInputElement
    next.getBoundingClientRect = rect
    if (changed) next.maxLength = 5
    boxes[0].oninput = () => queueMicrotask(() => boxes[1].replaceWith(next))
    const fields = boxes.map(el => ({ el, role: "new-password" as const, owner: ownerOf(el) }))
    const result = await fillFields(fields, { newPassword: "Generated-1" }, () => true)
    expect(result.filled).toEqual(changed ? [] : ["new-password"])
    expect(next.value).toBe(changed ? "" : "Generated-1")
    if (!changed) expect(ownValue(next, next.value)).toBe("Generated-1")
  }
})

test("a focus handler cannot redirect a password or silently lower its limit", async () => {
  for (const mutate of [(el: HTMLInputElement) => el.form!.action = "https://other.test/", (el: HTMLInputElement) => el.maxLength = 4]) {
    document.body.innerHTML = `<form><input type=password></form>`
    const el = document.querySelector("input")!
    el.onfocus = () => { mutate(el) }
    const result = await fillFields([{ el, role: "password", owner: ownerOf(el) }], { password: "Generated-1" }, () => true)
    expect(result.filled).toEqual([])
    expect(el.value).toBe("")
  }
})

test("removing confirmation during focus stops the first generated write", async () => {
  document.body.innerHTML = '<form><input type=password><input type=password></form>'
  const fields = [...document.querySelectorAll("input")].map(el => ({ el, role: "new-password" as const, owner: ownerOf(el) }))
  fields[0].el.onfocus = () => fields[1].el.remove()
  const result = await fillFields(fields, { newPassword: "Generated-1" }, () => true)
  expect(result.filled).toEqual([])
  expect(fields[0].el.value).toBe("")
})

test("cross-origin login forms fill when unchanged, refuse mutations, and never take generated passwords", async () => {
  document.body.innerHTML = '<form action="https://accounts.other.test/login"><input id="u"><input id="p" type="password"></form>'
  const u = document.getElementById("u") as HTMLInputElement
  const p = document.getElementById("p") as HTMLInputElement
  const login = await fillFields(
    [{ el: u, role: "username", owner: ownerOf(u) }, { el: p, role: "password", owner: ownerOf(p) }],
    { username: "alex", password: "secret" },
    () => true,
  )
  expect(login.filled).toEqual(["username", "password"])
  expect([u.value, p.value]).toEqual(["alex", "secret"])

  p.value = ""
  p.blur()
  p.onfocus = () => { p.form!.action = "https://evil.test/steal" }
  const mutated = await fillFields([{ el: p, role: "password", owner: ownerOf(p) }], { password: "secret" }, () => true)
  expect(mutated.filled).toEqual([])
  expect(p.value).toBe("")

  document.body.innerHTML = '<form action="https://accounts.other.test/reset"><input id="n" type="password"></form>'
  const n = document.getElementById("n") as HTMLInputElement
  const gen = await fillFields([{ el: n, role: "new-password", owner: ownerOf(n) }], { newPassword: "Generated-1" }, () => true)
  expect(gen.filled).toEqual([])
  expect(n.value).toBe("")
})
