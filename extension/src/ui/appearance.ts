// Settings' Appearance: whether login rows show their site's icon, in the
// inline menu and in the vault.

import { h } from "./dom"
import { setIconSetting, type IconSettings } from "./icon-store"

/** The two switches, set from `icons`; each change is saved at once and every open page follows it. */
export function appearanceRows(icons: IconSettings, announce: (message: string) => void): HTMLElement[] {
  const row = (which: keyof IconSettings, title: string, sub: string, on: string, off: string) => {
    const id = `icons-${which}-hint`
    // The switch's name is the title alone; the hint is a description, so a
    // screen reader doesn't read the whole paragraph as its label.
    const input = h("input", { type: "checkbox", role: "switch", "aria-label": title, "aria-describedby": id, "data-focus": `icons-${which}`, ...(icons[which] ? { checked: "" } : {}) })
    input.addEventListener("change", async () => {
      const next = input.checked
      if (!(await setIconSetting(which, next))) {
        input.checked = !next
        announce("Couldn't change site icons.")
        return
      }
      icons[which] = next
      announce(next ? on : off)
    })
    return h("label", { class: "switch-row" }, h("span", { class: "text" }, h("span", { class: "title" }, title), h("span", { class: "sub", id }, sub)), input)
  }
  return [
    row("menu", "Site icons in the fill menu", "Every login there is for the page you're on, so it's off by default.", "The fill menu shows site icons.", "The fill menu shows titles, usernames and bundled brand marks only."),
    row("vault", "Site icons in the vault", "From a site after Deadbolt fills a login there, or bundled. Deadbolt never looks them up.", "The vault shows site icons.", "The vault shows letters."),
  ]
}
