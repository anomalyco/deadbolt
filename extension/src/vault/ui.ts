// The vault page's controls, as the Deadbolt app draws them: a titled step,
// labelled fields, a passphrase field with its eye, the three-bar strength
// meter, and a notice as one calm line.

import { h, svg } from "../ui/dom"
import { strength, type Strength } from "./request"

const EYE = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="2.8"/></svg>`
const EYE_OFF = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4l16 16M9.9 5.7A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-3 3.7M6.3 7.6A15.7 15.7 0 0 0 2.5 12s3.5 6.5 9.5 6.5a9 9 0 0 0 4.1-1"/><path d="M10 10.2a2.8 2.8 0 0 0 3.8 3.8"/></svg>`
export const GLYPHS = {
  plus: `<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg>`,
  devices: `<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="1.75" y="3" width="9" height="6.5" rx="1" stroke="currentColor" stroke-width="1.25"/><path d="M4 12.5h4.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><rect x="11.5" y="5.5" width="3" height="7.5" rx=".75" stroke="currentColor" stroke-width="1.25"/></svg>`,
  chevron: `<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M6 3.5L10.5 8 6 12.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  back: `<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M10 3.5L5.5 8l4.5 4.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  close: `<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg>`,
} as const

/** Says `text` to a screen reader. */
export function announce(text: string) {
  const live = document.getElementById("live")
  if (!live) return
  live.textContent = ""
  setTimeout(() => (live.textContent = text), 50)
}

/** A step's title and the one line under it. */
export function heading(title: string, line?: string): HTMLElement {
  return h("div", { class: "head" }, h("h1", {}, title), line ? h("p", {}, line) : null)
}

/** A centred step, with Back (‹) or Cancel (×) in the corner when given, as the desktop's title bar. */
export function page(panel: HTMLElement, back?: { label: string; press: () => void }): HTMLElement {
  const bar = back ? h("button", { class: "btn bar", type: "button" }, svg(back.label === "Cancel" ? GLYPHS.close : GLYPHS.back), back.label) : null
  bar?.addEventListener("click", back!.press)
  return h("div", { class: "page" }, bar, panel)
}

export function panel(...children: Array<Node | null | undefined | false>): HTMLElement {
  return h("div", { class: "panel" }, ...children)
}

/** A notice as one calm line; `danger` for what went wrong. */
export function note(text: string, danger = false): HTMLElement {
  return h("p", { class: `note${danger ? " danger" : ""}`, role: "status" }, text)
}

/** A labelled field with a line under it, which the caller may fill later. */
export function field(name: string, input: HTMLElement, under?: HTMLElement): HTMLElement {
  return h("label", { class: "field" }, h("span", { class: "name" }, name), input, under ?? null)
}

export function button(label: string, primary = false, large = false): HTMLButtonElement {
  return h("button", { class: `btn${primary ? " primary" : ""}${large ? " large" : ""}`, type: "button" }, label)
}

/** A text box in the field style. */
export function textInput(attrs: Record<string, string>, extra?: HTMLElement): { box: HTMLElement; input: HTMLInputElement } {
  const input = h("input", { type: "text", spellcheck: "false", ...attrs })
  return { box: h("div", { class: `input${attrs.class ? ` ${attrs.class}` : ""}` }, input, extra ?? null), input }
}

/** A secret box with the eye that shows it or hides it again. */
export function secretInput(placeholder: string, autocomplete: string): { box: HTMLElement; input: HTMLInputElement } {
  const input = h("input", { type: "password", placeholder, autocomplete, spellcheck: "false", "aria-label": placeholder })
  const eye = h("button", { class: "eye", type: "button", "aria-label": `Show ${placeholder.toLowerCase()}`, "aria-pressed": "false" }, svg(EYE))
  eye.addEventListener("click", () => {
    const shown = input.type === "password"
    input.type = shown ? "text" : "password"
    eye.setAttribute("aria-pressed", String(shown))
    eye.setAttribute("aria-label", `${shown ? "Hide" : "Show"} ${placeholder.toLowerCase()}`)
    eye.replaceChildren(svg(shown ? EYE_OFF : EYE))
  })
  return { box: h("div", { class: "input" }, input, eye), input }
}

/** Three bars and a word, always there so typing never moves what's below. */
export function strengthMeter(): { el: HTMLElement; show: (s: Strength | null) => void } {
  const bars = [h("span"), h("span"), h("span")]
  const words = h("span", { class: "words" })
  const el = h("div", { class: "strength", "aria-live": "polite" }, h("span", { class: "bars", "aria-hidden": "true" }, ...bars), words)
  const show = (s: Strength | null) => {
    const filled = s === "weak" ? 1 : s === "fair" ? 2 : s === "strong" ? 3 : 0
    bars.forEach((bar, i) => bar.classList.toggle("on", i < filled))
    el.classList.toggle("weak", s === "weak")
    words.textContent = s === null ? "" : { "too-short": "Too short", weak: "Weak", fair: "Fair", strong: "Strong" }[s]
  }
  return { el, show }
}

/**
 * The passphrase chosen twice, with the meter under the first and a line
 * under the second when they can't match. `ready` is called whenever it
 * may have changed; `value()` is the passphrase once it's long enough and
 * repeated.
 */
export function passphrasePair(ready: () => void, submit: () => void) {
  const first = secretInput("Passphrase", "new-password")
  const second = secretInput("Repeat passphrase", "new-password")
  const meter = strengthMeter()
  const mismatch = h("span", { class: "note", hidden: "" }, "Doesn’t match the passphrase.")
  let rated: Strength | null = null
  let attempted = false
  let asked = 0
  const check = () => {
    const a = first.input.value
    const b = second.input.value
    const matches = a === b && (b !== "" || attempted)
    const can = !matches && !(a.startsWith(b) && !attempted)
    mismatch.hidden = !can
    ready()
  }
  first.input.addEventListener("input", () => {
    const now = ++asked
    const typed = first.input.value
    if (!typed) {
      rated = null
      meter.show(null)
      return check()
    }
    void strength(typed).then((s) => {
      if (now !== asked) return
      rated = s
      meter.show(s)
      check()
    }, () => {})
    check()
  })
  second.input.addEventListener("input", check)
  first.input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") second.input.focus()
  })
  second.input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit()
  })
  return {
    el: h("div", { class: "panel" }, field("Passphrase", first.box, meter.el), field("Repeat passphrase", second.box, mismatch)),
    first: first.input,
    value(): string | null {
      const a = first.input.value
      return rated !== null && rated !== "too-short" && a === second.input.value ? a : null
    },
    attempt() {
      attempted = true
      check()
      ;(rated === null || rated === "too-short" ? first.input : second.input).focus()
    },
    forget() {
      first.input.value = ""
      second.input.value = ""
    },
  }
}
