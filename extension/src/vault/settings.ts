// Settings: when the vault locks by itself, the passphrase, Lock and Sync
// now, and erasing this device.

import { confirmAction } from "../ui/destructive"
import { cleanAutoLock, IDLE_CHOICES } from "../bg/auto-lock"
import { h } from "../ui/dom"
import { ask, autoLock } from "./request"
import { button, field, heading, note, passphrasePair, secretInput } from "./ui"

const idleWords = (minutes: number) => (minutes === 0 ? "Only when the browser quits" : minutes < 60 ? `After ${minutes} min unused` : `After ${minutes / 60} h unused`)

export class Settings {
  private said: { text: string; danger: boolean } | null = null

  constructor(private pane: HTMLElement) {}

  async render() {
    const setting = cleanAutoLock(await autoLock())
    const idle = h("select", { class: "choose", "aria-label": "Lock" }, ...IDLE_CHOICES.map((m) => h("option", { value: String(m), ...(m === setting.idleMinutes ? { selected: "" } : {}) }, idleWords(m))))
    const withSystem = h("input", { type: "checkbox", ...(setting.withSystem ? { checked: "" } : {}) })
    const save = () => void autoLock({ idleMinutes: Number(idle.value), withSystem: withSystem.checked })
    idle.addEventListener("change", save)
    withSystem.addEventListener("change", save)

    const lock = button("Lock now")
    lock.addEventListener("click", () => void ask("lock"))
    const sync = button("Sync now")
    sync.addEventListener("click", () => {
      void ask("sync-now").then(
        () => this.say("Syncing with your other devices."),
        (err: Error) => this.say(err.message, true),
      )
    })

    this.pane.replaceChildren(
      h("h2", {}, "Settings"),
      ...(this.said ? [note(this.said.text, this.said.danger)] : []),
      heading("Lock", "This browser’s vault locks by itself, and always when the browser quits."),
      field("Lock", idle),
      h("label", { class: "toolbar" }, withSystem, h("span", {}, "Also when the computer locks or sleeps")),
      h("div", { class: "row-actions" }, lock, sync),
      this.changePassphrase(),
      this.erase(),
    )
  }

  private say(text: string, danger = false) {
    this.said = { text, danger }
    void this.render()
  }

  private changePassphrase(): HTMLElement {
    const current = secretInput("Current passphrase", "current-password")
    const change = button("Change passphrase")
    const pair = passphrasePair(
      () => change.toggleAttribute("disabled", pair.value() === null),
      () => go(),
    )
    change.setAttribute("disabled", "")
    const go = async () => {
      const passphrase = pair.value()
      if (passphrase === null) return pair.attempt()
      try {
        await ask("change-passphrase", { current: current.input.value, passphrase })
        this.say("The passphrase changed. Use the new one from now on.")
      } catch (err) {
        const code = (err as { code?: string }).code
        this.say(code === "wrong_passphrase" ? "The current passphrase isn’t right." : (err as Error).message, true)
      }
    }
    change.addEventListener("click", () => void go())
    return h("div", { class: "panel" }, heading("Passphrase", "It unlocks Deadbolt in this browser only. Your other devices keep their own."), field("Current passphrase", current.box), pair.el, h("div", { class: "row-actions" }, change))
  }

  private erase(): HTMLElement {
    const passphrase = secretInput("Passphrase", "current-password")
    const erase = h("button", { class: "btn danger", type: "button" }, "Erase this device")
    confirmAction(erase, "Erase this browser’s copy? Your other devices keep the vault. Remove this device from them too.", "Erase this device", async () => {
      try {
        await ask("forget", { passphrase: passphrase.input.value })
        location.reload()
      } catch (err) {
        const code = (err as { code?: string }).code
        this.say(code === "wrong_passphrase" ? "That’s not the passphrase." : (err as Error).message, true)
      }
    })
    return h("div", { class: "danger-zone" }, heading("Erase this device", "Deletes this browser’s copy of the vault. Type the passphrase to erase it."), field("Passphrase", passphrase.box), h("div", { class: "row-actions" }, erase))
  }
}
