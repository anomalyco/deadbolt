import { h } from "./dom"

/** Replace the invoking control in place, leaving the rest of the form live. */
export function confirmAction(trigger: HTMLButtonElement, question: string, verb: string, apply: () => Promise<unknown>) {
  trigger.addEventListener("click", () => {
    const cancel = h("button", { type: "button", class: "btn" }, "Cancel")
    const accept = h("button", { type: "button", class: "btn danger" }, verb)
    const message = h("p", { role: "status" }, question)
    const panel = h("div", { class: "confirm-action", role: "group", "aria-label": question }, message, cancel, accept)
    const back = () => {
      if (accept.disabled) return
      panel.replaceWith(trigger)
      trigger.focus({ preventScroll: true })
    }
    cancel.addEventListener("click", back)
    panel.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return
      event.preventDefault()
      event.stopPropagation()
      back()
    })
    accept.addEventListener("click", async () => {
      accept.disabled = cancel.disabled = true
      try {
        await apply()
      } catch (error) {
        message.textContent = (error as Error).message
        accept.disabled = cancel.disabled = false
        cancel.focus()
      }
    })
    trigger.replaceWith(panel)
    cancel.focus({ preventScroll: true })
  })
}
