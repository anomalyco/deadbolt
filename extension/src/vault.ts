// The vault page (vault.html): this extension's own Deadbolt device. First
// run (vault/onboarding.ts) when it isn't set up, the passphrase when it's
// locked, else the vault: Items, Devices and Settings (vault/app.ts).
// Everything it asks goes to the background (`db:vault`), which alone talks
// to the vault (bg/local.ts).

import type { StatusChanged } from "./messages"
import { h } from "./ui/dom"
import { VaultApp } from "./vault/app"
import { Onboarding } from "./vault/onboarding"
import { ask, status, type DeviceStatus } from "./vault/request"
import { heading, note, page, panel, secretInput, button } from "./vault/ui"

const root = document.getElementById("app")!
let shown: DeviceStatus["state"] | null = null
let app: VaultApp | null = null

function unlockScreen(): HTMLElement {
  const { box, input } = secretInput("Passphrase", "current-password")
  input.setAttribute("data-autofocus", "")
  const go = button("Unlock", true, true)
  const said = h("div")
  const submit = async () => {
    if (!input.value) return input.focus()
    go.setAttribute("disabled", "")
    go.textContent = "Unlocking…"
    said.replaceChildren()
    try {
      await ask("unlock", { passphrase: input.value })
      input.value = ""
      await route()
    } catch (err) {
      go.removeAttribute("disabled")
      go.textContent = "Unlock"
      input.select()
      const code = (err as { code?: string }).code
      said.replaceChildren(note(code === "wrong_passphrase" ? "That’s not the passphrase." : (err as Error).message, true))
    }
  }
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void submit()
  })
  go.addEventListener("click", () => void submit())
  return page(panel(h("h1", { class: "wordmark" }, "Deadbolt"), heading("Deadbolt is locked", "Unlock it with this device’s passphrase."), box, said, h("div", { class: "row-actions" }, go)))
}

async function route() {
  let now: DeviceStatus
  try {
    now = await status()
  } catch (err) {
    root.replaceChildren(page(panel(heading("Deadbolt couldn’t start", (err as Error).message))))
    shown = "unavailable"
    return
  }
  // Mid-step first run stays where it is; anything else follows the status.
  if (now.state === shown && (now.state !== "not-set-up" || app === null)) return
  shown = now.state
  app = null
  if (now.state === "ready") {
    app = new VaultApp(root, now)
    await app.render()
  } else if (now.state === "locked") {
    root.replaceChildren(unlockScreen())
  } else if (now.state === "not-set-up") {
    new Onboarding(root, () => void route(), now).render()
  } else {
    root.replaceChildren(page(panel(heading("Deadbolt couldn’t start", "Reload the extension and try again."))))
  }
  root.querySelector<HTMLElement>("[data-autofocus]")?.focus()
}

chrome.runtime.onMessage.addListener((message: StatusChanged) => {
  if (message?.type !== "db:status") return
  if (message.status.state === "ready" && shown === "ready" && message.change === "items") return void app?.refresh()
  if (message.status.state !== shown && shown !== "not-set-up") void route()
})

void route()
