import { expect, spyOn, test } from "bun:test"
import { LocalVault } from "../../src/bg/local"
import { Autofill } from "../../src/bg/autofill"
import { UniversalSignIn } from "../../src/bg/universal"
import { SIGNIN_SETTING } from "../../src/auth-state"
import { ACCOUNTS, deliver, fakeHost, installChrome, pageSender, POPUP_URL, settle, SITE, type FakeChrome } from "../chrome"
import type { PopupReply, QueryReply } from "../../src/messages"

let activeFake!: FakeChrome

test("popup-load appends provider rows without contaminating the site's cached list", async () => {
  const fake = (activeFake = installChrome())
  Object.assign(chrome.storage, { onChanged: { addListener() {} } })
  const event = { addListener() {} }
  Object.assign(chrome.webNavigation, { onBeforeNavigate: event, onCommitted: event, onCreatedNavigationTarget: event, onDOMContentLoaded: event, onHistoryStateUpdated: event })
  Object.assign(chrome.tabs, { onRemoved: event })
  Object.assign(chrome, { alarms: { create: async () => {}, onAlarm: event }, idle: { onStateChanged: event } })
  fake.local[SIGNIN_SETTING] = true
  const backend = fakeHost()
  const connect = spyOn(LocalVault.prototype, "connect").mockImplementation(async function (this: LocalVault) { this.status = { state: "ready", version: "1" } })
  const reconnect = spyOn(LocalVault.prototype, "reconnectNow").mockImplementation(async function (this: LocalVault) { this.status = { state: "ready", version: "1" } })
  const send = spyOn(LocalVault.prototype, "send").mockImplementation(backend.host.send)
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

test("background db:query defers passive subframe focus under a corner offer, but opens on the first explicit subframe click", async () => {
  const backend = fakeHost()
  const connect = spyOn(LocalVault.prototype, "connect").mockImplementation(async function (this: LocalVault) { this.status = { state: "ready", version: "1" } })
  const send = spyOn(LocalVault.prototype, "send").mockImplementation(backend.host.send)
  const box = { left: 100, top: 100, right: 340, bottom: 136 }
  activeFake.frames = {
    "1:0": { url: `${SITE}/login`, documentId: "top-doc", parentFrameId: -1 },
    "1:2": { url: `${SITE}/frame-login`, documentId: "frame-doc", parentFrameId: 0 },
  }
  activeFake.answer = (m) => {
    if (m.type === "db:auth-probe") {
      return { loginForm: false, loginRoute: true, entry: false, signOut: false, accountMenu: false, appShell: false, challenge: false, uncertain: false, providers: [] }
    }
    if (m.type === "db:frame-child") return { boxes: [box] }
    return true
  }
  const frameSender = pageSender({ frameId: 2, url: `${SITE}/frame-login`, origin: SITE, documentId: "frame-doc" })
  try {
    await deliver(activeFake, { type: "db:page", kind: "login", roles: ["username", "password"], form: 1, stepped: false }, frameSender)
    await settle()
    const offer = activeFake.delivered.find((d) => d.message.type === "db:signin-offer")
    expect(offer).toBeDefined()

    // Passive focus (explicit omitted/false) defers while the corner offer is showing.
    const passive = (await deliver(
      activeFake,
      { type: "db:query", roles: ["username", "password"], focused: "username", form: 1, kind: "login", box },
      frameSender,
    )) as QueryReply
    expect(passive).toEqual({ rows: 0, deferred: true })

    // First explicit click (explicit: true, force omitted) dismisses the corner offer and opens the field menu.
    const clicked = (await deliver(
      activeFake,
      { type: "db:query", roles: ["username", "password"], focused: "username", form: 1, kind: "login", explicit: true, box },
      frameSender,
    )) as QueryReply
    expect(clicked).toEqual({ rows: ACCOUNTS.length })
    expect(activeFake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === offer!.message.token)).toBe(true)
    expect(activeFake.delivered.some((d) => d.message.type === "db:open-at")).toBe(true)
  } finally {
    send.mockRestore()
    connect.mockRestore()
  }
})
