// The popup's passkey prompt: a page's passkey call, asked here rather than in
// the page. Without Touch ID to verify the user, it asks for the vault's
// passphrase instead, and a wrong one keeps the prompt up: the page's own
// call never fails for a typo.

import type { PasskeyChoice, PasskeyPrompt, PasskeyReply } from "../messages"
import { h, icon, send } from "./dom"

export interface PasskeyCardHooks {
  /** In-page ceremonies supply the existing menu's trusted-event/visibility gate. */
  authorize?: (event: Event) => Promise<boolean>
  answer?: (choice: PasskeyChoice) => Promise<PasskeyReply | null>
  /** The background took `choice`: the ceremony (Touch ID, the passphrase, or the page) takes it from here. */
  chosen: (choice: PasskeyChoice) => void
  /** The request had already ended: show what's current. */
  ended: () => void
}

/** "Sign in to acme.com with a passkey?" or "Save a passkey for acme.com?". */
export function passkeyCard(prompt: PasskeyPrompt, tabId: number | undefined, hooks: PasskeyCardHooks): HTMLElement {
  const status = h("p", { class: "error", role: "status", id: "passkey-status" })
  status.hidden = true
  const card = h("section", { class: "passkey-prompt tray", "aria-label": prompt.kind === "get" ? "Sign in with a passkey" : "Save a passkey" })
  /** Every button, disabled while the daemon checks an answer. */
  const buttons: HTMLButtonElement[] = []
  /** The default action, which Enter in the passphrase box submits. */
  let primaryChoice: PasskeyChoice | undefined
  /** The passphrase, typed here and nowhere else: it's read when a choice goes, and never kept. */
  const passphrase =
    prompt.passphrase && !(prompt.kind === "create" && prompt.registered)
      ? h("input", {
          id: "passkey-passphrase",
          class: "passphrase",
          type: "password",
          autocomplete: "off",
          autocapitalize: "off",
          spellcheck: "false",
          "aria-describedby": status.id,
        })
      : null

  const busy = (on: boolean) => {
    card.classList.toggle("busy", on)
    for (const b of buttons) b.disabled = on
    if (passphrase) passphrase.disabled = on
  }
  /** A wrong passphrase: say why, empty the box, and leave the prompt up. */
  const retry = (message: string) => {
    status.textContent = message
    status.hidden = false
    // Enabled first: a disabled input takes no focus.
    busy(false)
    if (passphrase) {
      passphrase.value = ""
      passphrase.focus({ preventScroll: true })
    }
  }
  const answer = hooks.answer ?? ((choice: PasskeyChoice) => send<PasskeyReply>({ type: "pk:popup-choose", tabId: tabId!, id: prompt.id, choice }))
  let choosing = false
  const choose = async (choice: PasskeyChoice, event: Event) => {
    if (choosing) return
    choosing = true
    try {
      if (hooks.authorize && !await hooks.authorize(event)) return
      if (tabId === undefined && !hooks.answer) return
      if (passphrase && (choice.action === "save" || choice.action === "use")) {
        if (!passphrase.value) return retry("Enter your passphrase.")
        choice = { ...choice, passphrase: passphrase.value }
      }
      // Whatever was typed goes with the answer, a cancel or a fallback too.
      if (passphrase) passphrase.value = ""
      status.hidden = true
      busy(true)
      const reply = await answer(choice)
      if (reply?.ok) return hooks.chosen(choice)
      // A wrong passphrase, or the guess backoff: the prompt is still waiting.
      if (reply?.retry && passphrase) return retry(reply.message ?? "That passphrase didn't work. Try again.")
      status.textContent = "This request has ended."
      status.hidden = false
      setTimeout(hooks.ended, 1200)
    } finally {
      choosing = false
    }
  }
  const button = (label: string, choice: PasskeyChoice, isPrimary = false) => {
    const b = h("button", { class: `btn${isPrimary ? " primary" : ""}`, type: "button" }, label)
    b.addEventListener("click", (event) => void choose(choice, event))
    buttons.push(b)
    if (isPrimary) primaryChoice = choice
    return b
  }
  /** The passphrase box, above the choices it goes with. */
  const field = passphrase ? h("label", { class: "field" }, h("span", { class: "muted" }, "Passphrase"), passphrase) : null
  if (passphrase) {
    passphrase.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return
      event.preventDefault()
      if (primaryChoice) void choose(primaryChoice, event)
    })
  }
  const next = prompt.verify ? "Deadbolt asks for Touch ID next." : ""
  const note = next ? h("p", { class: "note" }, icon("lock"), h("span", {}, next)) : ""
  const other = button("Use another device", { action: "fallback" })
  if (prompt.kind === "get") {
    card.append(
      h("h2", {}, `Sign in to ${prompt.rpId} with a passkey?`),
      ...(field ? [field] : []),
      h(
        "div",
        { class: "passkeys" },
        ...prompt.passkeys.map((k, i) =>
          h(
            "div",
            { class: "account" },
            h("span", { class: "tile", "aria-hidden": "true" }, icon("passkey")),
            h("div", { class: "account-text" }, h("div", { class: "account-title", title: k.username || "Passkey" }, k.username || "Passkey"), h("div", { class: "account-sub" }, `Passkey · ${k.vault}`)),
            button("Sign in", { action: "use", ref: k.ref }, i === 0),
          ),
        ),
      ),
      status,
      note,
      h("div", { class: "buttons" }, other, button("Cancel", { action: "cancel" })),
    )
  } else if (prompt.registered) {
    card.append(
      h("h2", {}, "This passkey is already saved"),
      h("p", { class: "muted" }, `Deadbolt already has a passkey for this account on ${prompt.rpId}.`),
      status,
      h("div", { class: "buttons" }, other, button("OK", { action: "cancel" }, true)),
    )
  } else {
    card.append(
      h("h2", {}, `Save a passkey for ${prompt.rpId}?`),
      h("div", { class: "account" },
        h("span", { class: "tile", "aria-hidden": "true" }, icon("passkey")),
        h("div", { class: "account-text" },
          h("div", { class: "account-title", title: prompt.username }, prompt.username || "No username"),
          h("div", { class: "account-sub" }, "Passkey"),
        ),
      ),
      ...(field ? [field] : []),
      status,
      note,
      h("div", { class: "buttons" }, other, button("Cancel", { action: "cancel" }), button("Save", { action: "save" }, true)),
    )
  }
  // The popup may focus the field; in-page prompts require guarded keyboard entry.
  if (passphrase && !hooks.authorize) requestAnimationFrame(() => passphrase.isConnected && passphrase.focus({ preventScroll: true }))
  return card
}

/**
 * Where keyboard focus lands in a prompt: the passphrase it needs, else its
 * default action, else its first button, never "Use another device" first.
 */
export function passkeyFocus(root: ParentNode): HTMLElement | null {
  return root.querySelector<HTMLElement>("input.passphrase") ?? root.querySelector<HTMLElement>("button.primary") ?? root.querySelector<HTMLElement>("button")
}
