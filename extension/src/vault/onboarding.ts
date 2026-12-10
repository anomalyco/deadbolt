// First run, as the Deadbolt app's (crates/app/src/onboarding.rs, docs/app.md
// "First run"): Welcome, then Create a vault or Join from another device.
//
// Create asks for a passphrase twice (the three-bar zxcvbn meter; under 8
// characters refused), then shows the recovery kit once. Join takes the
// four-word code another device's Add device shows, in one large field (a
// pasted whole code joins at once); the vault arrives and waits in memory
// while this device's passphrase is chosen, and cancelling before it saves
// nothing.

import { h, svg } from "../ui/dom"
import { ask, deviceName, VaultError, type DeviceStatus } from "./request"
import { announce, button, field, GLYPHS, heading, note, page, panel, passphrasePair, textInput } from "./ui"

const CODE_WORDS = 4
const words = (code: string) => code.split(/[\s-]+/).filter(Boolean)

type Step = { kind: "welcome" } | { kind: "create" } | { kind: "kit"; vault: string; kit: string } | { kind: "join" } | { kind: "joined"; vault: string; inviter: string } | { kind: "working"; what: string }

export class Onboarding {
  private step: Step
  private notice: { text: string; danger: boolean } | null = null
  private code = ""

  constructor(
    private root: HTMLElement,
    private done: () => void,
    status: DeviceStatus,
  ) {
    this.step = status.joined ? { kind: "joined", ...status.joined } : location.hash === "#join" ? { kind: "join" } : { kind: "welcome" }
  }

  render() {
    const view = this.view()
    this.root.replaceChildren(view)
    view.querySelector<HTMLElement>("[data-autofocus]")?.focus()
  }

  private go(step: Step, notice: { text: string; danger: boolean } | null = null) {
    this.step = step
    this.notice = notice
    this.render()
  }

  private noticeLine() {
    return this.notice ? note(this.notice.text, this.notice.danger) : null
  }

  private view(): HTMLElement {
    switch (this.step.kind) {
      case "welcome":
        return this.welcome()
      case "create":
        return this.passphrase("create")
      case "kit":
        return this.kit(this.step.vault, this.step.kit)
      case "join":
        return this.join()
      case "joined":
        return this.passphrase("join")
      case "working":
        return page(panel(heading(this.step.what), note("This takes a moment.")))
    }
  }

  private choice(label: string, glyph: string, press: () => void): HTMLElement {
    const b = h("button", { class: "choice", type: "button" }, h("span", { class: "glyph" }, svg(glyph)), h("span", { class: "words" }, label), svg(GLYPHS.chevron))
    b.addEventListener("click", press)
    return b
  }

  private welcome(): HTMLElement {
    return page(
      panel(
        h("h1", { class: "wordmark" }, "Deadbolt"),
        this.noticeLine(),
        this.choice("Create a vault", GLYPHS.plus, () => this.go({ kind: "create" })),
        this.choice("Join from another device", GLYPHS.devices, () => this.go({ kind: "join" })),
      ),
    )
  }

  /** The passphrase this device is protected by: the create form, and a join's step once its vault has arrived. */
  private passphrase(flow: "create" | "join"): HTMLElement {
    const submit = button(flow === "create" ? "Create vault" : "Open vault", true, true)
    const pair = passphrasePair(
      () => submit.toggleAttribute("disabled", pair.value() === null),
      () => go(),
    )
    submit.setAttribute("disabled", "")
    pair.first.setAttribute("data-autofocus", "")
    const go = () => {
      const passphrase = pair.value()
      if (passphrase === null) return pair.attempt()
      pair.forget()
      if (flow === "create") void this.create(passphrase)
      else void this.finishJoin(passphrase)
    }
    submit.addEventListener("click", go)
    const joined = this.step.kind === "joined" ? this.step : null
    const line = joined
      ? `${joined.vault} arrived from ${joined.inviter}. Nothing is saved on this device until you choose its passphrase.`
      : "It unlocks Deadbolt on this device. There’s no reset."
    const back = flow === "create" ? { label: "Back", press: () => this.go({ kind: "welcome" }) } : { label: "Cancel", press: () => void this.cancelJoin() }
    return page(panel(heading("Create a passphrase", line), this.noticeLine(), pair.el, h("div", { class: "row-actions" }, submit)), back)
  }

  private async create(passphrase: string) {
    this.go({ kind: "working", what: "Creating your vault…" })
    try {
      const made = await ask<{ vault: string; kit: string }>("create", { passphrase, name: deviceName() })
      this.go({ kind: "kit", vault: made.vault, kit: made.kit })
    } catch (err) {
      this.go({ kind: "create" }, { text: (err as Error).message, danger: true })
    }
  }

  private kit(vault: string, kit: string): HTMLElement {
    const list = kit.split(/\s+/)
    const grid = h("div", { class: "kit", "aria-label": "Recovery kit" }, ...list.map((word, i) => h("span", {}, h("span", { class: "n" }, String(i + 1)), word)))
    const copy = button("Copy")
    copy.addEventListener("click", () => {
      void navigator.clipboard.writeText(list.join(" ")).then(
        () => {
          copy.textContent = "Copied"
          announce("Copied the recovery kit.")
        },
        () => (copy.textContent = "Couldn’t copy"),
      )
    })
    const saved = button("I’ve saved these words", true, true)
    saved.setAttribute("data-autofocus", "")
    saved.addEventListener("click", () => {
      grid.replaceChildren()
      this.done()
    })
    return page(panel(heading("Recovery kit", `Your way back to ${vault} if every device is lost. Shown once.`), grid, h("div", { class: "row-actions" }, copy, saved)))
  }

  private join(): HTMLElement {
    const go = button("Join")
    const { box, input } = textInput({ class: "code", placeholder: "violin garden tiger lamp", "aria-label": "Code", autocomplete: "off", "data-autofocus": "" }, go)
    input.value = this.code
    const ready = () => go.toggleAttribute("disabled", words(input.value).length !== CODE_WORDS)
    ready()
    const submit = () => {
      if (words(input.value).length !== CODE_WORDS) return
      this.code = input.value
      void this.startJoin(words(input.value).join("-").toLowerCase())
    }
    input.addEventListener("input", ready)
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") submit()
    })
    // A whole code pasted into the empty field joins at once.
    input.addEventListener("paste", (e) => {
      const pasted = e.clipboardData?.getData("text") ?? ""
      if (input.value.trim() !== "" || words(pasted).length !== CODE_WORDS) return
      e.preventDefault()
      input.value = words(pasted).join(" ").toLowerCase()
      submit()
    })
    go.addEventListener("click", submit)
    return page(
      panel(
        heading("Join from another device", "Enter the code shown on a device with your vault."),
        field("Code", box, this.noticeLine() ?? undefined),
        sources(),
      ),
      { label: "Back", press: () => this.go({ kind: "welcome" }) },
    )
  }

  private async startJoin(code: string) {
    this.go({ kind: "working", what: "Joining…" })
    try {
      const arrived = await ask<{ vault: string; inviter: string }>("join-start", { code, name: deviceName() })
      this.code = ""
      this.go({ kind: "joined", ...arrived })
    } catch (err) {
      // A wrong code keeps its words, to fix one.
      this.go({ kind: "join" }, { text: (err as VaultError).message, danger: true })
    }
  }

  private async finishJoin(passphrase: string) {
    const joined = this.step.kind === "joined" ? this.step : null
    this.go({ kind: "working", what: "Protecting this device…" })
    try {
      await ask("join-finish", { passphrase })
      this.done()
    } catch (err) {
      if (joined) this.go(joined, { text: (err as Error).message, danger: true })
      else this.go({ kind: "welcome" }, { text: (err as Error).message, danger: true })
    }
  }

  private async cancelJoin() {
    await ask("join-cancel").catch(() => null)
    this.go({ kind: "welcome" }, { text: "Nothing was saved on this device.", danger: false })
  }
}

/** "Get a code from": where each kind of device shows one. */
function sources(): HTMLElement {
  const ways: Array<[string, Array<Node | string>]> = [
    ["App", ["Open Deadbolt on a device with your vault, then ", h("b", {}, "Devices › Add device"), "."]],
    ["Mobile", ["Open Deadbolt on your phone, then ", h("b", {}, "Devices › Add device"), "."]],
    ["Browser", ["In another browser’s Deadbolt, open the vault, then ", h("b", {}, "Devices › Add device"), "."]],
    ["CLI", ["On a machine with your vault, run ", h("code", {}, "deadbolt devices add"), "."]],
  ]
  const say = h("p", { class: "muted" })
  const tabs = ways.map(([name], i) => {
    const tab = h("button", { class: "btn", type: "button", role: "tab", "aria-selected": String(i === 0) }, name)
    tab.addEventListener("click", () => {
      tabs.forEach((t, j) => t.setAttribute("aria-selected", String(j === i)))
      say.replaceChildren(...ways[i][1])
    })
    return tab
  })
  say.replaceChildren(...ways[0][1])
  return h("div", { class: "sources" }, h("span", { class: "muted" }, "Get a code from"), h("div", { class: "row-actions", role: "tablist" }, ...tabs), say)
}
