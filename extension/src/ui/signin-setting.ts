// Settings' "Automatic sign-in": lets the popup's settings turn sign-in offers
// on or off.

import { SIGNIN_SETTING } from "../auth-state"
import { h } from "./dom"

/** The switch, set from storage (on unless turned off); each change is saved at once and every page follows it. */
export function signInRow(checked: boolean, announce: (message: string) => void): HTMLElement {
  const id = "signin-hint"
  const toggle = h("input", { type: "checkbox", role: "switch", "aria-label": "Automatic sign-in", "data-focus": "automatic", "aria-describedby": id })
  toggle.checked = checked
  toggle.addEventListener("change", async () => {
    try {
      await chrome.storage.local.set({ [SIGNIN_SETTING]: toggle.checked })
      announce(toggle.checked ? "Picking an account signs you in." : "Picking an account only fills.")
    } catch {
      toggle.checked = !toggle.checked
      announce("Couldn't change signing in.")
    }
  })
  return h("label", { class: "switch-row" }, h("span", { class: "text" },
    h("span", { class: "title" }, "Automatic sign-in"),
    h("span", { class: "sub", id }, "Choosing a login can submit each step. Esc stops it.")), toggle)
}
