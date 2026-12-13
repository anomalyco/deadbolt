// The unlocked vault: a rail with Items, Devices and Settings, and one pane.

import { h, icon } from "../ui/dom"
import { Devices } from "./devices"
import { Items } from "./items"
import type { DeviceStatus } from "./request"
import { Settings } from "./settings"

type Section = "items" | "devices" | "settings"

export class VaultApp {
  private section: Section = location.hash === "#devices" ? "devices" : location.hash === "#settings" ? "settings" : "items"
  private pane = h("section", { class: "pane" })
  private items = new Items(this.pane)
  private devices = new Devices(this.pane)
  private settings = new Settings(this.pane)

  constructor(
    private root: HTMLElement,
    private status: DeviceStatus,
  ) {}

  async render() {
    const rail = h("nav", { class: "rail", "aria-label": "Deadbolt" }, h("div", { class: "brand" }, icon("keyhole"), this.status.vault ?? "Deadbolt"))
    for (const [section, label] of [["items", "Items"], ["devices", "Devices"], ["settings", "Settings"]] as const) {
      const b = h("button", { type: "button", ...(section === this.section ? { "aria-current": "page" } : {}) }, label)
      b.addEventListener("click", () => {
        this.section = section
        history.replaceState(null, "", `#${section}`)
        void this.render()
      })
      rail.append(b)
    }
    rail.append(h("span", { class: "spacer" }), h("span", { class: "faint" }, this.status.device ?? ""))
    this.root.replaceChildren(h("div", { class: "vault" }, rail, this.pane))
    await this.refresh()
  }

  /** The vault changed (a sync, an edit elsewhere): the pane shows it again. */
  async refresh() {
    if (this.section === "items") await this.items.render()
    else if (this.section === "devices") await this.devices.render()
    else await this.settings.render()
  }
}
