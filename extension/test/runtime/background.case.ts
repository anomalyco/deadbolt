import { expect, spyOn, test } from "bun:test"
import { Host } from "../../src/bg/host"
import { Autofill } from "../../src/bg/autofill"
import { UniversalSignIn } from "../../src/bg/universal"
import { SIGNIN_SETTING } from "../../src/auth-state"
import { ACCOUNTS, deliver, fakeHost, installChrome, POPUP_URL, SITE } from "../chrome"
import type { PopupReply } from "../../src/messages"

test("popup-load appends provider rows without contaminating the site's cached list", async () => {
  const fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener() {} } })
  const event = { addListener() {} }
  Object.assign(chrome.webNavigation, { onCommitted: event, onCreatedNavigationTarget: event, onDOMContentLoaded: event, onHistoryStateUpdated: event })
  Object.assign(chrome.tabs, { onRemoved: event })
  fake.local[SIGNIN_SETTING] = true
  const backend = fakeHost()
  const connect = spyOn(Host.prototype, "connect").mockImplementation(async function (this: Host) { this.status = { state: "ready", version: "1" } })
  const reconnect = spyOn(Host.prototype, "reconnectNow").mockImplementation(async function (this: Host) { this.status = { state: "ready", version: "1" } })
  const send = spyOn(Host.prototype, "send").mockImplementation(backend.host.send)
  const extra = { ...ACCOUNTS[0], ref: "provider-ref", hasPassword: false, signIn: { provider: "google", account: "alex@gmail.com" } }
  const provider = spyOn(UniversalSignIn.prototype, "popupProviderAccounts").mockResolvedValue([extra])
  let instance: Autofill | undefined
  const original = Autofill.prototype.popupLoad
  const capture = spyOn(Autofill.prototype, "popupLoad").mockImplementation(function (this: Autofill, id) { instance = this; return original.call(this, id) })
  try {
    await import("../../src/background")
    const reply = await deliver(fake, { type: "db:popup-load", tabId: 1 }, { id: chrome.runtime.id, url: POPUP_URL }) as PopupReply
    expect(reply.accounts?.some((a) => a.ref === extra.ref)).toBe(true)
    expect((await instance!.list(SITE)).accounts.some((a) => a.ref === extra.ref)).toBe(false)
    const again = await deliver(fake, { type: "db:popup-load", tabId: 1 }, { id: chrome.runtime.id, url: POPUP_URL }) as PopupReply
    expect(again.accounts?.filter((a) => a.ref === extra.ref)).toHaveLength(1)
  } finally {
    capture.mockRestore(); provider.mockRestore(); send.mockRestore(); reconnect.mockRestore(); connect.mockRestore()
  }
})
