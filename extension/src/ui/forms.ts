// The popup's cards and addresses: a row each, with Fill where the tab's page
// shows fields for one, and for a card, a copy of its number, expiry and
// security code for the pages whose fields Deadbolt can't write. A copy is
// the host's: it puts the value on the clipboard as a secret and clears it
// (bg/forms.ts popupCopyCard), so the value never comes to this page.

import { shortExpiry, type CopyReply, type PickReply } from "../messages"
import type { CardCopyField, FormCard, FormIdentity, FormKind } from "../protocol"
import { avatar, h, icon, send } from "./dom"

export interface FormRowHost {
  tab(): number | undefined
  announce(text: string): void
  error(message: string): void
  /** A fill went in: the popup is done. */
  filled(): void
  /** Says a copy happened beside the section's name ("Copied · clears in 30s"). */
  copied(text: string): void
  /** Writes `text` to the clipboard: whether it could. Only for a host that can't copy itself. */
  write(text: string): Promise<boolean>
}

export interface RowOptions {
  /** The page shows fields for it: the row gets Fill. */
  fill: boolean
  /** Its Fill is the popup's one primary button. */
  primary: boolean
}

/** A card's copies, as its row names them and a screen reader says them. */
const COPIES: Array<{ field: CardCopyField; label: string; name: string; title: string }> = [
  { field: "number", label: "Number", name: "card number", title: "Copy card number" },
  { field: "expiry", label: "Expiry", name: "expiry", title: "Copy expiry (MM/YY)" },
  { field: "cvv", label: "CVV", name: "CVV", title: "Copy CVV" },
]

/** "Visa ••4242 · 08/28", less what the card's name already says. */
export function cardSub(card: FormCard): string {
  const title = card.title.toLowerCase()
  const parts = [
    card.brand && !title.includes(card.brand.toLowerCase()) ? card.brand : "",
    card.last4 && !card.title.includes(card.last4) ? `••${card.last4}` : "",
    card.expiry ? shortExpiry(card.expiry) : "",
  ].filter(Boolean)
  // A brand reads on to its digits ("Visa ••4242"); the rest is set apart.
  const [first, second, ...rest] = parts
  const lead = first === card.brand && second?.startsWith("••") ? [`${first} ${second}`, ...rest] : parts
  return lead.join(" · ") || card.cardholder || ""
}

function fillButton(host: FormRowHost, kind: FormKind, ref: string, title: string, primary: boolean): HTMLButtonElement {
  const fill = h("button", { class: `btn${primary ? " primary" : ""}`, type: "button", "aria-label": `Fill ${title}` }, "Fill")
  fill.addEventListener("click", async () => {
    const tabId = host.tab()
    if (tabId === undefined) return
    fill.disabled = true
    const reply = await send<PickReply>({ type: "db:popup-form-fill", tabId, kind, ref })
    if (reply?.ok) return host.filled()
    fill.disabled = false
    host.error(reply?.message || "Couldn't fill.")
  })
  return fill
}

/**
 * Number, Expiry and CVV: quiet keys under the card's title; one press
 * copies. A copy the card has nothing for (one saved without its CVV) is no
 * key at all, only its unseen place, so the keys line up row to row.
 */
function copySet(host: FormRowHost, card: FormCard): HTMLElement | null {
  const keys = COPIES.map((copy) => (card.fields.includes(copy.field) ? copyKey(copy) : h("span", { class: "copy-gap", "aria-hidden": "true" }, copy.label)))
  const pills = keys.filter((k): k is HTMLButtonElement => k instanceof HTMLButtonElement)
  if (!pills.length) return null

  function copyKey({ field, label, name, title }: (typeof COPIES)[number]): HTMLButtonElement {
    const pill = h("button", { class: "copy-pill", type: "button", title, "aria-label": `${title} for ${card.title}` }, label)
    pill.addEventListener("click", async () => {
      const tabId = host.tab()
      if (tabId === undefined) return
      // One at a time: Touch ID may be asking for this one.
      const others = pills.filter((p) => !p.disabled)
      for (const p of others) p.disabled = true
      const reply = await send<CopyReply>({ type: "db:popup-card-copy", tabId, ref: card.ref, field })
      for (const p of others) p.disabled = false
      if (!reply?.ok) return host.error(reply?.message || "Couldn't copy.")
      if (reply.text !== undefined && !(await host.write(reply.text))) return host.error("Couldn't copy.")
      const clears = reply.clearSecs ? `clears in ${reply.clearSecs}s` : ""
      pill.replaceChildren(icon("check"))
      pill.classList.add("confirmed")
      setTimeout(() => {
        pill.replaceChildren(label)
        pill.classList.remove("confirmed")
      }, 1400)
      host.copied(clears ? `Copied · ${clears}` : "Copied")
      host.announce(`Copied the ${name}${reply.clearSecs ? `. The clipboard clears in ${reply.clearSecs} seconds` : ""}`)
    })
    return pill
  }
  return h("div", { class: "copy-set", role: "group", "aria-label": `Copy from ${card.title}` }, ...keys)
}

export function cardRow(host: FormRowHost, card: FormCard, options: RowOptions): HTMLElement {
  const sub = cardSub(card)
  const keys = copySet(host, card)
  return h(
    "div",
    { class: `form-item card-row${options.fill ? " fillable" : ""}` },
    avatar(card.title, icon("card")),
    h(
      "div",
      { class: "form-text" },
      h("div", { class: "form-title", title: card.title }, card.title),
      h("div", { class: "card-meta" }, sub ? h("div", { class: "form-sub", title: sub }, sub) : null, options.fill ? keys : null),
    ),
    options.fill ? fillButton(host, "card", card.ref, card.title, options.primary) : keys,
  )
}

/**
 * The page has an address form and the vault has no address: said in the
 * list's place, with the one way to add one (in Deadbolt, where items are made).
 */
export function noAddressesRow(open: () => void): HTMLElement {
  const add = h("button", { class: "link", type: "button" }, "Open Deadbolt")
  add.addEventListener("click", open)
  return h("div", { class: "empty empty-row" }, h("span", {}, "No addresses saved yet."), add)
}

export function identityRow(host: FormRowHost, identity: FormIdentity, options: RowOptions): HTMLElement {
  return h(
    "div",
    { class: "form-item identity-row" },
    avatar(identity.title, icon("person")),
    h("div", { class: "form-text" }, h("div", { class: "form-title" }, identity.title), identity.summary ? h("div", { class: "form-sub", title: identity.summary }, identity.summary) : null),
    options.fill ? fillButton(host, "identity", identity.ref, identity.title, options.primary) : null,
  )
}
