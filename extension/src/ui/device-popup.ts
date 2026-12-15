// The popup's screens for the extension's own vault (bg/local.ts): set it up
// (the vault page), unlock it with the passphrase here, in the extension's
// own popup, never beside a page's fields, or say why it couldn't start.

import type { Status } from "../messages"
import { h, icon, send } from "./dom"

type PageReply = { ok: unknown } | { error: { code: string | null; message: string } }

function openVault(hash = "") {
  void chrome.tabs.create({ url: chrome.runtime.getURL(`vault.html${hash}`) })
  window.close()
}

function screen(title: string, ...body: Array<Node | null>): HTMLElement {
  return h("section", { class: "state tray" }, h("h2", {}, title), ...body.filter((b): b is Node => b !== null))
}

const line = (text: string) => h("p", { class: "muted" }, text)

/** The unlock form: the passphrase, and Unlock. `unlocked` repaints. */
export function unlockForm(unlocked: () => void): HTMLElement {
  const input = h("input", { type: "password", class: "passphrase", placeholder: "Passphrase", "aria-label": "Passphrase", autocomplete: "current-password", "data-focus": "passphrase" })
  const button = h("button", { class: "btn primary", type: "submit" }, "Unlock")
  const error = h("p", { class: "unlock-error", role: "status", "aria-live": "polite" })
  const form = h("form", { class: "unlock-form" }, input, button, error)
  form.addEventListener("submit", (event) => {
    event.preventDefault()
    const passphrase = input.value
    if (!passphrase) return input.focus()
    button.setAttribute("disabled", "")
    button.textContent = "Unlocking…"
    error.textContent = ""
    void send<PageReply>({ type: "db:vault", request: { type: "unlock", passphrase } }).then((reply) => {
      if (reply && "ok" in reply) return unlocked()
      button.removeAttribute("disabled")
      button.textContent = "Unlock"
      input.select()
      error.textContent = reply && "error" in reply ? (reply.error.code === "wrong_passphrase" ? "That’s not the passphrase." : reply.error.message) : "Deadbolt didn’t answer. Try again."
    })
  })
  queueMicrotask(() => input.focus())
  return form
}

/** The body for a status of this device, or undefined when the popup's own applies (ready). */
export function deviceBody(status: Status, unlocked: () => void): HTMLElement | undefined {
  switch (status.state) {
    case "not-set-up": {
      const go = h("button", { class: "btn primary", type: "button" }, "Set up Deadbolt")
      go.addEventListener("click", () => openVault())
      return screen("Set up Deadbolt", line("Create a vault here, or join the one on your other devices."), go)
    }
    case "locked":
      return screen("Deadbolt is locked", unlockForm(unlocked))
    case "unavailable": {
      const reload = h("button", { class: "btn", type: "button" }, "Reload Deadbolt")
      reload.addEventListener("click", () => chrome.runtime.reload())
      return screen("Deadbolt couldn’t start", line(status.detail || "Its vault didn’t start."), reload)
    }
    default:
      return undefined
  }
}

/** The ready popup's footer: the vault page and Lock. */
export function deviceFooter(locked: () => void): HTMLElement {
  const open = h("button", { class: "link", type: "button" }, "Open Deadbolt", icon("arrow"))
  open.addEventListener("click", () => openVault())
  const lock = h("button", { class: "link", type: "button", "data-focus": "lock" }, "Lock")
  lock.addEventListener("click", () => void send({ type: "db:vault", request: { type: "lock" } }).then(locked))
  return h("footer", { class: "bottom device" }, open, lock)
}
