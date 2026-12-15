// Devices: the vault's devices, Add device (this device shows a four-word
// code; the new device types it), and removing one. Showing the code here and
// typing it on the new device is the one way round: using it is the approval.

import { confirmAction } from "../ui/destructive"
import { h } from "../ui/dom"
import { ask, type Device } from "./request"
import { announce, button, heading, note } from "./ui"

function seen(device: Device): string {
  if (device.this) return "This device"
  if (device.online) return "Online"
  if (!device.lastSeen) return "Not seen yet"
  const minutes = Math.round((Date.now() / 1000 - device.lastSeen) / 60)
  if (minutes < 60) return `Seen ${Math.max(1, minutes)} min ago`
  const hours = Math.round(minutes / 60)
  return hours < 48 ? `Seen ${hours} h ago` : `Seen ${Math.round(hours / 24)} days ago`
}

export class Devices {
  /** While Add device shows a code: it, and how it's going. */
  private adding: { code: string; expires: number } | null = null
  private said: { text: string; danger: boolean } | null = null

  constructor(private pane: HTMLElement) {}

  async render() {
    let devices: Device[] = []
    try {
      devices = (await ask<{ devices: Device[] }>("devices")).devices
    } catch (err) {
      this.pane.replaceChildren(h("h2", {}, "Devices"), note((err as Error).message, true))
      return
    }
    const add = button("Add device", true)
    add.addEventListener("click", () => void this.add())
    if (this.adding) add.setAttribute("disabled", "")
    const rows = devices.map((d) => {
      const actions = h("div", { class: "row-actions" }, h("span", { class: `badge${d.online && !d.this ? " on" : ""}` }, seen(d)))
      if (!d.this) {
        const remove = h("button", { class: "btn danger", type: "button" }, "Remove")
        confirmAction(remove, `Remove ${d.name ?? d.id.slice(0, 8)}? It stops syncing and can’t rejoin with what it holds.`, "Remove device", () => this.remove(d))
        actions.append(remove)
      }
      return h("div", { class: "item", role: "listitem" }, h("span", { class: "text" }, h("span", { class: "title" }, d.name ?? d.id.slice(0, 8)), h("span", { class: "detail" }, d.id.slice(0, 16))), actions)
    })
    this.pane.replaceChildren(
      h("h2", {}, "Devices"),
      ...(this.said ? [note(this.said.text, this.said.danger)] : []),
      this.adding ? this.codeCard(this.adding) : h("div", { class: "toolbar" }, add),
      h("div", { class: "list", role: "list" }, ...rows),
    )
  }

  private codeCard(shown: { code: string; expires: number }): HTMLElement {
    const cancel = button("Cancel")
    cancel.addEventListener("click", () => {
      void ask("device-add-cancel").catch(() => null)
      this.adding = null
      void this.render()
    })
    const minutes = Math.max(1, Math.round((shown.expires - Date.now() / 1000) / 60))
    return h(
      "div",
      { class: "code-shown" },
      heading("Add device", "On the new device, choose Join and type this code. Using it is the approval."),
      h("div", { class: "code", "aria-label": "Code" }, shown.code.split("-").join(" ")),
      h("p", { class: "muted" }, `Waiting for the new device… The code works for ${minutes} min, once.`),
      h("div", { class: "row-actions" }, cancel),
    )
  }

  private async add() {
    this.said = null
    try {
      this.adding = await ask<{ code: string; expires: number }>("device-add")
    } catch (err) {
      this.said = { text: (err as Error).message, danger: true }
      return this.render()
    }
    announce(`The code is ${this.adding.code.split("-").join(" ")}`)
    await this.render()
    try {
      const added = await ask<{ id: string; name: string | null }>("device-add-wait")
      this.said = { text: `${added.name ?? "The new device"} was added. It has the vault now.`, danger: false }
    } catch (err) {
      if ((err as Error).message !== "cancelled") this.said = { text: (err as Error).message, danger: true }
    }
    this.adding = null
    await this.render()
  }

  private async remove(device: Device) {
    const name = device.name ?? "this device"
    try {
      await ask("device-remove", { id: device.id })
      this.said = { text: `${name} was removed.`, danger: false }
    } catch (err) {
      this.said = { text: (err as Error).message, danger: true }
    }
    await this.render()
  }
}
