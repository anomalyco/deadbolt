// First run, the desktop app's step for step and word for word
// (crates/app/src/onboarding.rs, onboarding/view.rs, ceremony.rs and
// recovery.rs; docs/app.md "First run"): Welcome, then Create a vault or Join
// from another device.
//
// Create asks for a passphrase twice (the three-bar zxcvbn meter; under 8
// characters refused), creates the vault, then shows the recovery kit once.
// Join takes the four-word code another device's Add device shows, in one
// large field (a pasted whole code joins at once). The pairing runs then and
// the vault waits in memory while this device's passphrase is chosen; only
// then is anything saved. Cancel before that saves nothing, and goes back to
// the code with its words kept. The device takes the browser's name, as the
// desktop takes the computer's: nothing asks for one.

import { h, svg } from "../ui/dom"
import { ask, deviceName, type DeviceStatus } from "./request"
import { announce, button, field, GLYPHS, heading, note, page, panel, passphrasePair, textInput } from "./ui"

const CODE_WORDS = 4
const FIRST_VAULT = "personal"
/** How long copied recovery words stay on the clipboard: the desktop's KIT_LIFETIME. */
const KIT_LIFETIME_MS = 5 * 60_000
const words = (code: string) => code.split(/[\s-]+/).filter(Boolean)

type Mark = "pending" | "active" | "done" | "found"
type Joined = { vault: string; inviter: string }
type Step =
  | { kind: "welcome" }
  | { kind: "create" }
  | { kind: "join" }
  | { kind: "passphrase"; joined: Joined }
  | { kind: "progress"; flow: "create" | "join"; title: string; about?: string; steps: Array<[string, Mark]>; cancel?: boolean }
  | { kind: "kit"; kit: string }

type Notice = { text: string; danger: boolean }

/** A message as a sentence: capitalised, with a full stop (the desktop's `sentence`). */
export function sentence(message: string): string {
  const trimmed = message.trim()
  if (!trimmed) return ""
  const out = trimmed[0].toUpperCase() + trimmed.slice(1)
  return /[.!?]$/.test(out) ? out : `${out}.`
}

/** The lines the device gives for a code that can't join, said as they are (crates/ext-core's `explain_join`). */
const JOIN_LINES = ["No device is showing that code.", "That code no longer works. Make a new one with Add device.", "That code is from this device. Type it on the other one."]

/** A failed request as one calm line under the field: the desktop's `failure_notice`. */
export function failureLine(flow: "create" | "join", message: string): string {
  if (/set up meanwhile|already set up/i.test(message)) return "This device was set up meanwhile. Unlock it with the passphrase it was set up with."
  if (JOIN_LINES.includes(message)) return message
  return `${flow === "create" ? "Couldn’t create the vault." : "Couldn’t join."} ${sentence(message)}`.trim()
}

/** "4:58": minutes and seconds left, rounded up. */
const clock = (ms: number) => {
  const secs = Math.ceil(Math.max(0, ms) / 1000)
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`
}

export class Onboarding {
  private step: Step
  private notice: Notice | null = null
  private code = ""
  private copyTimer: ReturnType<typeof setInterval> | undefined

  constructor(
    private root: HTMLElement,
    private done: () => void,
    status: DeviceStatus,
  ) {
    this.step = status.joined ? { kind: "passphrase", joined: status.joined } : { kind: "welcome" }
  }

  render() {
    const view = this.view()
    this.root.replaceChildren(view)
    view.querySelector<HTMLElement>("[data-autofocus]")?.focus()
  }

  private go(step: Step, notice: Notice | null = null) {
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
      case "join":
        return this.join()
      case "passphrase":
        return this.passphrase("join")
      case "progress":
        return this.progress(this.step)
      case "kit":
        return this.kit(this.step.kit)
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

  /** The passphrase this device is protected by, chosen twice: the create form, and a join's step once its vault has arrived. */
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
    const back = flow === "create" ? { label: "Back", press: () => this.go({ kind: "welcome" }) } : { label: "Cancel", press: () => void this.cancelJoin() }
    return page(panel(heading("Create a passphrase", "It unlocks Deadbolt on this device. There’s no reset."), this.noticeLine(), pair.el, h("div", { class: "row-actions" }, submit)), back)
  }

  /** Honest stage progress, as the desktop's ceremony: what's done and what's under way. */
  private progress(step: Extract<Step, { kind: "progress" }>): HTMLElement {
    const steps = h(
      "ol",
      { class: "stages" },
      ...step.steps.map(([label, mark]) => h("li", { class: `stage ${mark}`, ...(mark === "active" ? { "aria-current": "step" } : {}) }, h("span", { class: "dot", "aria-hidden": "true" }), label)),
    )
    const cancel = step.cancel ? { label: "Cancel", press: () => void this.cancelJoin() } : undefined
    return page(panel(heading(step.title, step.about), step.steps.length ? steps : null), cancel)
  }

  private async create(passphrase: string) {
    this.go({ kind: "progress", flow: "create", title: "Creating your vault", steps: [["Protecting your passphrase", "active"], [`Creating ${FIRST_VAULT}`, "pending"]] })
    try {
      const made = await ask<{ vault: string; kit: string }>("create", { passphrase, name: deviceName() })
      this.go({ kind: "progress", flow: "create", title: "Vault created", steps: [] })
      await new Promise((r) => setTimeout(r, 900))
      this.go({ kind: "kit", kit: made.kit })
    } catch (err) {
      this.go({ kind: "create" }, { text: failureLine("create", (err as Error).message), danger: false })
    }
  }

  /** The save step: what the words are for, the numbered grid (four columns, six rows), and two actions. */
  private kit(kit: string): HTMLElement {
    const list = kit.split(/\s+/)
    const grid = h("div", { class: "kit", "aria-label": "Recovery kit" }, ...list.map((word, i) => h("span", {}, h("span", { class: "n" }, String(i + 1)), word)))
    const copy = button("Copy", false, true)
    let copiedAt = 0
    const copied = list.join(" ")
    const tick = () => {
      const left = KIT_LIFETIME_MS - (Date.now() - copiedAt)
      if (left > 0) return void (copy.textContent = `Copied · clears in ${clock(left)}`)
      this.clearCopy(copied)
      copy.textContent = "Copy"
    }
    copy.addEventListener("click", () => {
      void navigator.clipboard.writeText(copied).then(
        () => {
          copiedAt = Date.now()
          clearInterval(this.copyTimer)
          this.copyTimer = setInterval(tick, 1000)
          tick()
          announce("Copied the recovery kit.")
        },
        (err: Error) => {
          this.notice = { text: `Couldn’t copy ${err.message}`, danger: true }
          this.render()
        },
      )
    })
    const saved = button("I’ve saved these words", true, true)
    saved.setAttribute("data-autofocus", "")
    saved.addEventListener("click", () => {
      // The words go with the step, and off the clipboard if they're still on it.
      if (copiedAt) this.clearCopy(copied)
      grid.replaceChildren()
      this.done()
    })
    return page(panel(heading("Recovery kit", "Your way back if every device is lost. Shown once."), grid, this.noticeLine(), h("div", { class: "row-actions halves" }, copy, saved)))
  }

  /** Takes the copied words off the clipboard if they're still what it holds. */
  private clearCopy(copied: string) {
    clearInterval(this.copyTimer)
    this.copyTimer = undefined
    void navigator.clipboard
      .readText()
      .then((now) => (now === copied ? navigator.clipboard.writeText("") : undefined))
      .catch(() => navigator.clipboard.writeText("").catch(() => {}))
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
      panel(heading("Join from another device", "Enter the code shown on a device with your vault."), field("Code", box, this.noticeLine() ?? undefined), sources()),
      { label: "Back", press: () => this.go({ kind: "welcome" }) },
    )
  }

  private async startJoin(code: string) {
    this.go({ kind: "progress", flow: "join", title: "Joining", steps: [], cancel: true })
    try {
      const arrived = await ask<Joined>("join-start", { code, name: deviceName() })
      // Cancelled while it ran: what arrived is dropped.
      if (this.step.kind !== "progress") return void (await ask("join-cancel").catch(() => null))
      this.go({ kind: "passphrase", joined: arrived })
    } catch (err) {
      if (this.step.kind !== "progress") return
      // A wrong code keeps its words, to fix one.
      this.go({ kind: "join" }, { text: failureLine("join", (err as Error).message), danger: false })
    }
  }

  private async finishJoin(passphrase: string) {
    const joined = this.step.kind === "passphrase" ? this.step.joined : null
    if (!joined) return
    this.go({ kind: "progress", flow: "join", title: "Joining", steps: [[`Found ${joined.inviter}`, "found"], ["Protecting your passphrase", "active"]] })
    try {
      await ask("join-finish", { passphrase })
      this.go({ kind: "progress", flow: "join", title: `Joined ${joined.vault}`, about: `Synced from ${joined.inviter}.`, steps: [] })
      await new Promise((r) => setTimeout(r, 1200))
      this.done()
    } catch (err) {
      this.go({ kind: "passphrase", joined }, { text: failureLine("join", (err as Error).message), danger: false })
    }
  }

  private async cancelJoin() {
    await ask("join-cancel").catch(() => null)
    this.go({ kind: "join" }, { text: "Join cancelled. Nothing was saved.", danger: false })
  }
}

/** "Get a code from": the desktop's App, Mobile and CLI tabs, and the two steps there. */
function sources(): HTMLElement {
  const command = h("button", { class: "command", type: "button", "aria-label": "Copy deadbolt devices add" }, h("code", {}, "deadbolt devices add"))
  command.addEventListener("click", () => void navigator.clipboard.writeText("deadbolt devices add").then(() => announce("Copied.")))
  const path = (...parts: string[]) => h("span", { class: "path" }, ...parts.flatMap((p, i) => (i ? [h("span", { class: "sep", "aria-hidden": "true" }, "›"), h("b", {}, p)] : [h("b", {}, p)])))
  const ways: Array<[string, [Node | string, Node | string]]> = [
    ["App", ["Open Deadbolt on a device with your vault", path("Devices", "Add device")]],
    ["Mobile", ["Open Deadbolt on your phone", path("Devices", "Add device")]],
    ["CLI", ["Open a terminal on a machine with your vault", h("span", { class: "run" }, "Run", command)]],
  ]
  const steps = h("ol", { class: "source-steps" })
  const show = (i: number) => steps.replaceChildren(...ways[i][1].map((step) => h("li", {}, step)))
  const tabs = ways.map(([name], i) => {
    const tab = h("button", { class: "btn", type: "button", role: "tab", "aria-selected": String(i === 0) }, name)
    tab.addEventListener("click", () => {
      tabs.forEach((t, j) => t.setAttribute("aria-selected", String(j === i)))
      show(i)
    })
    return tab
  })
  show(0)
  return h("div", { class: "sources" }, h("span", { class: "muted" }, "Get a code from"), h("div", { class: "tabs", role: "tablist", "aria-label": "Get a code from" }, ...tabs), steps)
}
