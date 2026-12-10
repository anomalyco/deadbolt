// The popup's save offer: "Save login for acme.com?", in browser UI where the
// page can't see it. The native popup and the browser-only vault show it.

import type { ChooseReply, OfferChoice, SaveOffer, SaveWhat } from "../messages"
import { h, icon, send } from "./dom"
import { morphLabel, reducedMotion, timing } from "./motion"

/** The words for each kind of form offer: the title's noun, and what its one line names. */
const FORM_WORDS: Record<SaveWhat, { noun: string; line: string }> = {
  signin: { noun: "sign-in", line: "Sign in" },
  card: { noun: "card", line: "Card" },
  address: { noun: "address", line: "Address" },
  details: { noun: "details", line: "Details" },
}

/** "Save login for acme.com?": browser UI, where the page can't see it. */
export function offerCard(offer: SaveOffer, tabId: number | undefined, render: (changed: true) => void): HTMLElement {
  const status = h("p", { class: "error", role: "status" })
  status.hidden = true
  const form = offer.what ? FORM_WORDS[offer.what] : null
  const choices = accountChoices(offer)
  const hasPicker = !!choices
  let selectedAccount: string | null | undefined = choices?.[0].ref
  // The accounts to choose from: the browser's own radios (arrow keys, Space, "2 of 3"), drawn as the theme's.
  const picker = choices
    ? h(
        "div",
        { class: "offer-accounts", role: "radiogroup", "aria-label": "Account" },
        ...choices.map((choice, i) => {
          const radio = h("input", { type: "radio", name: `sso-account-${offer.id}`, value: choice.ref ?? "" })
          radio.checked = i === 0
          radio.addEventListener("change", () => radio.checked && (selectedAccount = choice.ref))
          return h("label", { class: "offer-account" }, radio, h("span", { class: "offer-account-label" }, choice.label))
        }),
      )
    : null
  // A card or identity: its label ("Visa •••• 4242") and the site; never a number beyond the last four digits.
  // With accounts to choose from, the first line names only the provider, and the list under the site says which account.
  const lines = form
    ? [
        h("div", { class: "line" }, h("span", { class: "muted" }, form.line), h("span", { class: "value" }, (choices && providerOf(offer)) || offer.username)),
        offer.change ? h("div", { class: "line" }, h("span", { class: "muted" }, "Change"), h("span", { class: "value" }, offer.change)) : null,
        h("div", { class: "line" }, h("span", { class: "muted" }, "Site"), h("span", { class: "value" }, offer.site)),
        picker,
      ]
    : [
        h("div", { class: "line" }, h("span", { class: "muted" }, offer.update ? "Site" : "Username"), h("span", { class: "value" }, offer.update ? offer.site : offer.username)),
        h("div", { class: "line" }, h("span", { class: "muted" }, offer.update ? "New password" : "Password"), h("span", { class: "value dots" }, "••••••••••")),
      ]
  const card = h(
    "section",
    { class: "offer", "aria-label": offerTitle(offer).slice(0, -1) },
    h("h2", {}, formHeading(offer) ?? (offer.update ? `Update password for ${offer.username}?` : `Save login for ${offer.site}?`)),
    h("div", { class: "box" }, ...lines),
    status,
  )
  const choose = async (choice: OfferChoice, button: HTMLElement) => {
    if (tabId === undefined) return
    card.classList.add("busy")
    button.setAttribute("disabled", "")
    if (choice === "save") morphLabel(saveLabel, "Saving…")
    const reply = await send<ChooseReply>({ type: "db:popup-offer", tabId, id: offer.id, choice, ...(hasPicker ? { accountRef: selectedAccount } : {}) })
    card.classList.remove("busy")
    button.removeAttribute("disabled")
    if (choice === "save" && !reply?.ok) morphLabel(saveLabel, primary)
    // Another offer took this one's place: show that one instead.
    if (reply && !reply.ok && reply.gone) return void render(true)
    if (!reply?.ok) {
      status.textContent = reply?.message || "Couldn't save."
      status.hidden = false
      return
    }
    if (choice !== "save" && choice !== "new") return void render(true)
    const doneEl = h("div", { class: "done" }, h("span", { class: "done-mark" }, icon("check")), h("span", {}, reply.message))
    card.replaceChildren(doneEl)
    doneEl.animate(reducedMotion() ? [{ opacity: 0 }, { opacity: 1 }] : [{ opacity: 0, transform: "scale(0.96)" }, { opacity: 1, transform: "none" }], timing(0.3))
    setTimeout(() => void render(true), 1200)
  }
  const never = h("button", { class: "link", type: "button" }, "Never for this site")
  const later = h("button", { class: "btn", type: "button" }, "Not now")
  // An update says so on its button, and may be kept as a new item instead.
  const primary = offer.update ? "Update" : "Save"
  const saveLabel = h("span", { class: "morph-label" }, primary)
  saveLabel.dataset.text = primary
  const save = h("button", { class: "btn primary", type: "button" }, saveLabel)
  const asNew = offer.saveNew ? h("button", { class: "btn new", type: "button" }, "Save as new") : null
  never.addEventListener("click", () => void choose("never", never))
  later.addEventListener("click", () => void choose("later", later))
  save.addEventListener("click", () => void choose("save", save))
  asNew?.addEventListener("click", () => void choose("new", asNew))
  card.append(h("div", { class: "buttons" }, never, later, asNew, save))
  return card
}

/** "Save card for shop.com?", "Update phone for Alex Mercer?", "Update Visa •••• 4242?": a form offer's heading in the popup. */
function formHeading(offer: SaveOffer): string | null {
  if (!offer.what) return null
  if (offer.what === "signin") return "Save sign-in?"
  if (!offer.update) return `Save ${FORM_WORDS[offer.what].noun} for ${offer.site}?`
  return offer.what === "card" ? `Update ${offer.username}?` : `Update ${offer.changes || FORM_WORDS[offer.what].noun} for ${offer.username}?`
}

/** "Save login?", or for a card or identity typed into a form, "Save card?", "Update address?". */
export function offerTitle(offer: { update: boolean; what?: SaveWhat; changes?: string }): string {
  // An identity's update names what changes: "Update phone?".
  if (offer.update && offer.changes && offer.what !== "card") return `Update ${offer.changes}?`
  switch (offer.what) {
    case "signin":
      return "Save sign-in?"
    case "card":
      return offer.update ? "Update card?" : "Save card?"
    case "address":
      return offer.update ? "Update address?" : "Save address?"
    case "details":
      return offer.update ? "Update details?" : "Save details?"
  }
  return offer.update ? "Update password?" : "Save login?"
}

/** The accounts a sign-in may be saved with, when there are two or more to choose from: each saved one, then the provider alone ("Google only"). */
export function accountChoices(offer: { candidates?: Array<{ ref: string; label: string }>; providerOnly?: string }): Array<{ ref: string | null; label: string }> | null {
  if (!offer.candidates || offer.candidates.length < 2) return null
  return [...offer.candidates, ...(offer.providerOnly ? [{ ref: null, label: offer.providerOnly }] : [])]
}

/** "Google": the provider of an offer with accounts to choose from, whichever is picked. */
export function providerOf(offer: { providerOnly?: string }): string | null {
  return offer.providerOnly?.replace(/ only$/, "") || null
}
