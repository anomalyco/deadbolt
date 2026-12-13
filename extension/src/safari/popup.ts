// Safari toolbar / Page Settings popup for Deadbolt on iOS/iPadOS.
//
// Lists logins matching the active tab's site (fetched via background.ts ->
// SafariWebExtensionHandler with Face ID) and fills the chosen login into the
// page when tapped. Never sees or stores passwords.

import type { FieldRole } from "../messages"
import { h, icon, monogram } from "../ui/dom"
import type {
  SafariAccount,
  SafariPopupFillReply,
  SafariPopupLoadReply,
  SafariToBackground,
} from "./protocol"

const root = document.getElementById("app")!
let activeTabId: number | undefined
let filling = false

function ask<T>(message: SafariToBackground): Promise<T | null> {
  try {
    return chrome.runtime.sendMessage(message).catch(() => null) as Promise<T | null>
  } catch {
    return Promise.resolve(null)
  }
}

function header(site?: string): HTMLElement {
  return h(
    "header",
    { class: "top" },
    h("span", { class: "logo" }, icon("keyhole")),
    h("h1", { class: "brand" }, "Deadbolt"),
    site ? h("span", { class: "top-site" }, site) : null,
  )
}

function stateView(
  site: string | undefined,
  heading: string,
  detail: string,
  action?: { label: string; onClick: () => void },
): HTMLElement {
  let btn: HTMLButtonElement | null = null
  if (action) {
    btn = h("button", { class: "btn primary", type: "button" }, action.label)
    btn.addEventListener("click", action.onClick)
  }
  return h(
    "div",
    {},
    header(site),
    h("section", { class: "state tray" }, h("h2", {}, heading), h("p", {}, detail), btn),
  )
}

function filledSummary(roles: FieldRole[]): string {
  const hasUser = roles.some((r) => r === "username" || r === "email" || r === "phone")
  const hasPw = roles.includes("password")
  const hasOtp = roles.includes("otp")
  if (hasUser && hasPw) return "Filled username and password"
  if (hasPw) return "Filled password"
  if (hasUser) return "Filled username"
  if (hasOtp) return "Filled one-time code"
  return "Filled login"
}

function renderAccounts(reply: Extract<SafariPopupLoadReply, { state: "ready" }>, errorText?: string) {
  const section = h("section", { class: "site" })

  if (reply.accounts.length === 0) {
    section.append(
      h(
        "div",
        { class: "group group-empty" },
        h(
          "div",
          { class: "section-head" },
          h("span", { class: "label" }, "Logins"),
        ),
        h("div", { class: "tray" },
          h("span", { class: "empty" }, "None saved"),
          h("p", { class: "empty-hint" }, `No logins saved for ${reply.site}.`),
        ),
      ),
    )
  } else {
    const list = h("div", { class: "list" })
    for (const acc of reply.accounts) {
      list.append(accountRow(acc, reply.origin, reply))
    }
    section.append(
      h(
        "div",
        { class: "group" },
        h(
          "div",
          { class: "section-head" },
          h("span", { class: "label" }, "Logins"),
          h("span", { class: "mono" }, reply.hasForm ? "Tap to fill" : "No form detected"),
        ),
        h("div", { class: "tray" }, list),
      ),
    )
  }

  if (errorText) {
    section.append(h("p", { class: "error", role: "alert" }, errorText))
  } else if (!reply.reachable) {
    section.append(
      h("p", { class: "note" }, "Reload this page or grant Deadbolt access in Safari to fill fields."),
    )
  } else if (reply.accounts.length > 0 && !reply.hasForm) {
    section.append(
      h("p", { class: "note" }, "Open the site's sign-in form, then tap a login to fill it."),
    )
  }

  root.replaceChildren(header(reply.site), section)
}

function accountRow(
  acc: SafariAccount,
  origin: string,
  loadReply: Extract<SafariPopupLoadReply, { state: "ready" }>,
): HTMLButtonElement {
  const sub = acc.username || acc.vault || "Login"
  const badge = acc.hasTotp ? h("span", { class: "safari-tag" }, "2FA") : null
  const pill = h("span", { class: "safari-fill-label" }, "Fill")
  const row = h(
    "button",
    {
      class: "account safari-account",
      type: "button",
    },
    monogram(acc.title),
    h(
      "div",
      { class: "account-text" },
      h("div", { class: "account-title" }, acc.title),
      h("div", { class: "account-sub" }, sub),
    ),
    badge,
    pill,
  )
  row.addEventListener("click", () => {
    if (filling || activeTabId === undefined) return
    void fillAccount(acc, origin, loadReply)
  })
  return row
}

async function fillAccount(
  acc: SafariAccount,
  origin: string,
  loadReply: Extract<SafariPopupLoadReply, { state: "ready" }>,
) {
  if (activeTabId === undefined) return
  filling = true
  root.replaceChildren(
    stateView(loadReply.site, `Filling ${acc.title}`, "Confirm with Face ID to fill this login."),
  )
  const reply = await ask<SafariPopupFillReply>({
    type: "db-safari:popup-fill",
    tabId: activeTabId,
    ref: acc.ref,
    expectedOrigin: origin,
  })
  filling = false

  if (reply?.ok) {
    root.replaceChildren(
      header(loadReply.site),
      h(
        "section",
        { class: "state" },
        h(
          "div",
          { class: "done" },
          h("span", { class: "done-mark" }, icon("check")),
          h("span", {}, filledSummary(reply.filled)),
        ),
      ),
    )
    setTimeout(() => window.close(), 450)
    return
  }

  const msg = reply?.message ?? "Couldn't fill that login."
  renderAccounts(loadReply, msg)
}

async function load() {
  root.replaceChildren(stateView(undefined, "Unlocking Deadbolt", "Confirm with Face ID to list logins for this site."))
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => [])
  if (tab?.id === undefined) {
    root.replaceChildren(stateView(undefined, "No active tab", "Open a website in Safari to use Deadbolt."))
    return
  }
  activeTabId = tab.id

  const reply = await ask<SafariPopupLoadReply>({ type: "db-safari:popup-load", tabId: tab.id })
  if (!reply) {
    root.replaceChildren(
      stateView(undefined, "Deadbolt didn't respond", "Try opening Deadbolt from the Safari toolbar again.", {
        label: "Try again",
        onClick: () => void load(),
      }),
    )
    return
  }

  if (reply.state === "unfillable") {
    root.replaceChildren(stateView(reply.site, "Can't fill on this page", reply.reason))
    return
  }

  if (reply.state === "error") {
    const heading =
      reply.code === "cancelled"
        ? "Locked"
        : reply.code === "expired"
          ? "Keys expired"
          : reply.code === "no_vaults"
            ? "No vaults yet"
            : "Deadbolt unavailable"
    const retry =
      reply.code === "cancelled" || reply.code === "failed"
        ? { label: "Unlock with Face ID", onClick: () => void load() }
        : undefined
    root.replaceChildren(stateView(reply.site, heading, reply.message, retry))
    return
  }

  renderAccounts(reply)
}

void load()
