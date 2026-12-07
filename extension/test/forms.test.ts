import { afterEach, beforeEach, describe, expect, jest, test } from "bun:test"
import { Forms, formsTargetFor } from "../src/bg/forms"
import type { Status } from "../src/messages"
import { HostError } from "../src/bg/backend"
import { TOLD_MS } from "../src/bg/unlock"
import { CARDS, HOME_REF, IDENTITIES, SITE, VISA_REF, fakeHost, installChrome, menuSender, pageSender, type FakeChrome, type FakeHost } from "./chrome"

let fake: FakeChrome, host: FakeHost, forms: Forms

beforeEach(() => {
  fake = installChrome()
  host = fakeHost()
  forms = new Forms(host.host)
  fake.answer = (m) => {
    if (m.type === "db:forms-approve") return { approval: "approval-1", roles: ["given-name"] }
    if (m.type === "db:forms-fill") return { filled: ["given-name"] }
    return true
  }
})

afterEach(() => {
  forms.unlocker.clear()
})

/** Opens the identity menu on the top page's name field; its token. */
async function menu(): Promise<string> {
  const reply = await forms.query(pageSender(), "identity", 0, "s0", true, undefined, ["given-name"])
  if (!reply.token) throw new Error("no menu")
  return reply.token
}

describe("locking", () => {
  test("drops every open menu's token and what each tab last filled", async () => {
    const picked = await menu()
    expect(await forms.menuLoad(picked, menuSender(), SITE)).toMatchObject({ kind: "forms" })
    expect(await forms.menuPick(picked, HOME_REF, menuSender())).toEqual({ ok: true })
    expect(forms.filledFrom(1)).toEqual({ card: undefined, identity: HOME_REF })
    const open = await menu()
    expect(forms.owns(open)).toBe(true)

    const sent = fake.delivered.length
    host.setStatus({ state: "locked", version: "0.0.0" } as Status)
    expect(forms.owns(open)).toBe(false)
    expect(forms.owns(picked)).toBe(false)
    await new Promise((resolve) => setTimeout(resolve, 0))
    // The open menu closes on the page rather than staying up locked.
    const closes = fake.delivered.slice(sent).filter((d) => d.message.type === "db:close-menu")
    expect(closes.map((d) => [d.message.token, (d.options as { documentId: string }).documentId])).toEqual([[picked, "top-doc"], [open, "top-doc"]])
    expect(forms.filledFrom(1)).toEqual({})
    expect(await forms.menuPick(open, HOME_REF, menuSender())).toEqual({ ok: false, message: "This menu has expired." })
  })

  test("a change that leaves the vault ready keeps them", async () => {
    const open = await menu()
    host.setStatus({ state: "ready", version: "0.0.1" } as Status)
    expect(forms.owns(open)).toBe(true)
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(fake.delivered.some((d) => d.message.type === "db:close-menu")).toBe(false)
  })
})

describe("what a reload waits for", () => {
  test("an open menu and a pick's fill in flight are busy; a picked pill is not", async () => {
    expect(forms.busy()).toBe(false)
    const token = await menu()
    expect(forms.busy()).toBe(true)
    await forms.menuLoad(token, menuSender(), SITE)
    const release = host.holdFills()
    const picking = forms.menuPick(token, HOME_REF, menuSender())
    expect(forms.busy()).toBe(true)
    release()
    expect(await picking).toEqual({ ok: true })
    // The pill says how the fill went: nothing waits on the user.
    expect(forms.busy()).toBe(false)
  })
})

test("a picked menu still resizes and dismisses until its owner closes it", async () => {
  const token = await menu()
  await forms.menuLoad(token, menuSender(), SITE)
  const release = host.holdFills()
  const picking = forms.menuPick(token, HOME_REF, menuSender())
  expect(await forms.menuPick(token, HOME_REF, menuSender())).toEqual({ ok: false, message: "This menu has expired." })
  expect(forms.owns(token)).toBe(true)
  expect(await forms.menuLoad(token, menuSender(), SITE)).toBeNull()
  await forms.menuResize(token, 42, menuSender(), 240, "pill")
  await forms.menuDismiss(token, menuSender())
  expect(fake.delivered.filter((d) => d.message.token === token).map((d) => d.message)).toContainEqual({ type: "db:resize-menu", token, height: 42, width: 240, mode: "pill" })
  expect(fake.delivered.some((d) => d.message.type === "db:close-menu" && d.message.token === token)).toBe(true)
  release()
  expect(await picking).toEqual({ ok: true })
  await forms.menuClose(token, pageSender())
  expect(forms.owns(token)).toBe(false)
})

test("a locked form menu offers one-click unlock and refreshes in place once unlocked", async () => {
  host.host.capabilities.push("unlock-prompt")
  const origSend = host.host.send.bind(host.host)
  host.host.send = (async (req: Parameters<typeof origSend>[0], options?: Parameters<typeof origSend>[1]) => {
    if (req.type === "unlock-prompt") {
      host.requests.push(req)
      return { type: "unlock-prompt", app: false }
    }
    return origSend(req, options)
  }) as typeof host.host.send
  host.setStatus({ state: "locked", touchId: true })

  const token = await menu()
  expect(await forms.menuLoad(token, menuSender(), SITE)).toEqual({
    kind: "status",
    status: { state: "locked", touchId: true },
    unlock: true,
  })
  expect(await forms.menuUnlock(token, menuSender())).toEqual({ ok: true, app: false })
  expect(host.requests.some((r) => r.type === "unlock-prompt")).toBe(true)

  host.setStatus({ state: "ready", version: "0.0.0" })
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(fake.sent).toContainEqual({ type: "db:menu-refresh", token })
  expect(fake.delivered.some((d) => d.message.type === "db:menu-resumed" && d.message.token === token)).toBe(true)
  expect(await forms.menuLoad(token, menuSender(), SITE)).toMatchObject({ kind: "forms", form: "identity" })
})

/**
 * The toolbar popup's cards and addresses: what it lists, the one party a
 * Fill goes to, and a card field's copy, which the host makes itself.
 */
describe("from the popup", () => {
  const BOX = { left: 10, top: 20, right: 210, bottom: 50 }
  const VISA: Record<string, string> = { number: "4242424242424242", expiry: "2028-08", cardholder: "Alex Mercer", cvv: "123" }
  /** Content scripts by document: `${documentId} ${type}` to the answer, or a function of the message. */
  let scripts: Record<string, unknown>
  const delivered = (type: string) => fake.delivered.filter((d) => d.message.type === type).map((d) => [(d.options as { documentId: string }).documentId, d.message] as const)
  const frame = (frameId: number, url: string, documentId: string) => pageSender({ frameId, url, origin: new URL(url).origin, documentId })
  /** A payment provider's card frame in the page, shown, with the fields it reports. */
  async function providerFrame(frameId: number, url: string, documentId: string, roles: string[]) {
    fake.frames[`1:${frameId}`] = { url, documentId, parentFrameId: 0 }
    Object.assign(scripts, {
      [`${documentId} db:forms-approve`]: { approval: `${documentId}-ok`, roles, boxes: [BOX] },
      [`${documentId} db:forms-approved`]: { boxes: [BOX] },
      [`${documentId} db:frame-announce`]: true,
      [`${documentId} db:forms-fill`]: { filled: roles },
    })
    await forms.page(frame(frameId, url, documentId), ["card"], frameId)
  }

  beforeEach(() => {
    fake.frames["1:0"] = { url: "https://www.example.com/checkout", documentId: "top-doc", parentFrameId: -1 }
    scripts = { "top-doc db:frame-child": { boxes: [BOX] }, "top-doc db:forms-frames": true }
    fake.answer = (message, documentId) => {
      const key = `${documentId} ${message.type}`
      if (!(key in scripts)) throw new Error("no content script")
      const a = scripts[key]
      return typeof a === "function" ? a(message) : a
    }
    // The card's values, for the fields asked.
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req: { type: string; ref?: string; fields?: string[] }, options?: unknown) => {
      if (req.type !== "fill-form" || req.ref !== VISA_REF) return send(req as never, options as never)
      host.requests.push(req as never)
      return { type: "fill-form", verified: true, values: Object.fromEntries((req.fields ?? []).filter((k) => k in VISA).map((k) => [k, VISA[k]])) }
    }) as typeof host.host.send
  })

  test("lists the vault's cards on any page, and says what the page has fields for", async () => {
    // No form reported: cards still list (their copy needs no fields), with no Fill.
    expect(await forms.popupState(1, SITE, false)).toEqual({ cards: CARDS, identities: IDENTITIES, canVerify: true })
    await forms.page(pageSender(), ["identity", "card"], 0)
    expect(await forms.popupState(1, SITE, true)).toEqual({ cards: CARDS, identities: IDENTITIES, canVerify: true, cardFill: {}, identityFill: true, loginForm: true })
    // A provider's frame is where the card would go: the popup names it.
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    expect(await forms.popupState(1, SITE, false)).toMatchObject({ cardFill: { into: "Stripe" } })
    expect(host.requests.every((r) => r.type !== "forms" || r.origin === SITE)).toBe(true)
  })

  test("lists nothing for a vault that can't fill forms, or has neither", async () => {
    host.host.capabilities = ["list", "fill"]
    expect(await forms.popupState(1, SITE, false)).toBeUndefined()
    host.host.capabilities = ["forms"]
    host.host.send = (async () => ({ type: "forms", canVerify: false, identities: [], cards: [] })) as unknown as typeof host.host.send
    host.setStatus({ state: "ready", version: "0.0.1" } as Status)
    expect(await forms.popupState(1, SITE, false)).toBeUndefined()
  })

  test("an identity fills the top page's fields, as a menu pick would", async () => {
    Object.assign(scripts, { "top-doc db:forms-approve": { approval: "top-ok", roles: ["given-name", "postal-code"] }, "top-doc db:forms-fill": { filled: ["given-name", "postal-code"] } })
    await forms.page(pageSender(), ["identity"], 4)
    expect(await forms.popupFill(1, "identity", HOME_REF)).toEqual({ ok: true })
    expect(host.requests.at(-1)).toEqual({ type: "fill-form", origin: SITE, ref: HOME_REF, fields: ["given-name", "postal-code"] })
    expect(delivered("db:forms-approve")).toEqual([["top-doc", { type: "db:forms-approve", form: 4, kind: "identity", measure: false }]])
    expect(delivered("db:forms-fill")).toMatchObject([["top-doc", { form: 4, approval: "top-ok", values: { "given-name": "Alex", "postal-code": "11201" } }]])
    expect(forms.filledFrom(1)).toMatchObject({ identity: HOME_REF })
  })

  test("an identity never goes into a provider's frame", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    expect(await forms.popupFill(1, "identity", HOME_REF)).toEqual({ ok: false, message: "No address fields to fill on this page." })
    expect(delivered("db:forms-approve")).toEqual([])
  })

  test("a card goes to the provider's frames alone: every one of them, and never the page too", async () => {
    Object.assign(scripts, { "top-doc db:forms-approve": { approval: "top-ok", roles: ["cc-name"] }, "top-doc db:forms-fill": { filled: ["cc-name"] } })
    await forms.page(pageSender(), ["card"], 0)
    // Braintree: a frame a field.
    await providerFrame(3, "https://assets.braintreegateway.com/web/hosted-fields-frame.html#number", "bt-number", ["cc-number"])
    await providerFrame(4, "https://assets.braintreegateway.com/web/hosted-fields-frame.html#exp", "bt-exp", ["cc-exp"])
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: true })
    expect(host.requests.at(-1)).toEqual({ type: "fill-form", origin: SITE, ref: VISA_REF, fields: ["number", "expiry"] })
    expect(delivered("db:forms-fill").map(([doc, m]) => [doc, m.values])).toEqual([["bt-number", { number: VISA.number }], ["bt-exp", { expiry: VISA.expiry }]])
    // Each was measured, and checked again once the values were in hand.
    expect(delivered("db:forms-approve").map(([doc, m]) => [doc, m.measure])).toEqual([["bt-number", true], ["bt-exp", true]])
    expect(delivered("db:forms-approved").map(([doc]) => doc)).toEqual(["bt-number", "bt-exp"])
    expect(forms.filledFrom(1)).toMatchObject({ card: VISA_REF })
  })

  test("two providers' frames: the card goes to one of them", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    await providerFrame(4, "https://assets.braintreegateway.com/web/hosted-fields-frame.html", "bt-doc", ["cc-number"])
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: true })
    expect(delivered("db:forms-fill").map(([doc]) => doc)).toEqual(["stripe-doc"])
  })

  test("a provider's frame that doesn't show gets nothing: the page's own fields do", async () => {
    Object.assign(scripts, { "top-doc db:forms-approve": { approval: "top-ok", roles: ["cc-number", "cc-csc"] }, "top-doc db:forms-fill": { filled: ["cc-number", "cc-csc"] } })
    await forms.page(pageSender(), ["card"], 0)
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    // The top page doesn't find the frame's element showing.
    scripts["top-doc db:frame-child"] = null
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: true })
    expect(delivered("db:forms-fill").map(([doc, m]) => [doc, m.values])).toEqual([["top-doc", { number: VISA.number, cvv: VISA.cvv }]])
  })

  test("a provider's frame is checked through the page as a login frame is: unsandboxed and tracked, then placed for the menu", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    // The top page answers only what it was asked to check: a sandboxed frame
    // element, or one asked about without a visibility reading, shows nothing.
    const asked: Array<Record<string, unknown>> = []
    scripts["top-doc db:frame-child"] = (m: Record<string, unknown>) => (asked.push(m), m.unsandboxed === true && (m.track === true || m.place === true) ? { boxes: [BOX] } : null)
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: true })
    expect(delivered("db:forms-fill").map(([doc]) => doc)).toEqual(["stripe-doc"])
    // Approved, then checked again once the values were in hand: both with LOGIN_FRAME.
    expect(asked.map((m) => [m.track, m.unsandboxed, m.place])).toEqual([[true, true, undefined], [true, true, undefined]])
    // A click into the frame's field: the menu's place is checked with
    // LOGIN_FRAME_PLACE (Deadbolt's own surface isn't a cover there).
    asked.length = 0
    scripts["top-doc db:open-at"] = true
    const reply = await forms.query(frame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc"), "card", 0, "s0", true, BOX, ["cc-number"])
    expect(reply.rows).toBeGreaterThan(0)
    expect(asked.map((m) => [m.track, m.unsandboxed, m.place])).toEqual([[undefined, true, true]])
  })

  test("a provider's frame in a sandboxed frame element gets nothing", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    // What embed.ts answers for `<iframe sandbox>` when asked `unsandboxed`.
    scripts["top-doc db:frame-child"] = (m: Record<string, unknown>) => (m.unsandboxed === true ? null : { boxes: [BOX] })
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: expect.any(String) })
    expect(delivered("db:forms-fill")).toEqual([])
    expect(await forms.query(frame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc"), "card", 0, "s0", true, BOX, ["cc-number"])).toEqual({ rows: 0 })
  })

  test("a frame that stops showing while Touch ID is asked gets nothing", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    scripts["stripe-doc db:forms-approved"] = null
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: "That form isn't fully visible. Nothing was filled." })
    expect(delivered("db:forms-fill")).toEqual([])
  })

  test("nothing to fill, an item that's gone, and Touch ID turned down each say so", async () => {
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: "No card fields to fill on this page." })
    expect(await forms.popupFill(1, "card", HOME_REF)).toEqual({ ok: false, message: "That isn't here anymore." })
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    host.host.send = (async (req: { type: string }) => {
      if (req.type === "fill-form") throw new HostError("failed", "no")
      return { type: "forms", canVerify: true, identities: IDENTITIES, cards: CARDS }
    }) as unknown as typeof host.host.send
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: "Touch ID didn't confirm it's you. Nothing was filled." })
    expect(delivered("db:forms-fill")).toEqual([])
    // A page Deadbolt doesn't fill at all.
    fake.frames["1:0"] = { url: "http://intranet.example/pay", documentId: "top-doc", parentFrameId: -1 }
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: "Deadbolt can't fill this page." })
  })

  test("a card with none of what the page's fields take isn't asked for", async () => {
    // The page asks only for a security code; the listed card has none.
    Object.assign(scripts, { "top-doc db:forms-approve": { approval: "top-ok", roles: ["cc-csc"] }, "top-doc db:forms-fill": { filled: ["cc-csc"] } })
    await forms.page(pageSender(), ["card"], 0)
    expect(await forms.popupFill(1, "card", VISA_REF)).toEqual({ ok: false, message: "That card has none of those fields." })
    expect(host.requests.some((r) => r.type === "fill-form")).toBe(false)
    expect(delivered("db:forms-fill")).toEqual([])
  })

  test("an open popup hears when a tab's fields change", async () => {
    await forms.page(pageSender(), ["card"], 0)
    expect(fake.sent).toContainEqual({ type: "db:forms-changed", tabId: 1 })
    // A frame that may get nothing reports nothing.
    const sent = fake.sent.length
    fake.frames["1:9"] = { url: "https://pay.evil.example/card", documentId: "evil-doc", parentFrameId: 0 }
    await forms.page(frame(9, "https://pay.evil.example/card", "evil-doc"), ["card"], 0)
    expect(fake.sent.length).toBe(sent)
  })

  describe("the menu for a field in a provider's frame", () => {
    const BT = "https://assets.braintreegateway.com/web/hosted-fields-frame.html#number"
    const field = () => frame(3, BT, "bt-number")
    /** Opens the card menu for the frame's number field; its token, as the top page got it. */
    async function framedMenu(): Promise<string> {
      await providerFrame(3, BT, "bt-number", ["cc-number"])
      Object.assign(scripts, { "top-doc db:open-at": true, "top-doc db:close-menu": true, "top-doc db:move-at": true, "bt-number db:menu-gone": true })
      expect(await forms.query(field(), "card", 3, "s0", true, BOX, ["cc-number"])).toEqual({ rows: 1 })
      return String(delivered("db:open-at").at(-1)![1].token)
    }

    test("goes when the frame says the user left the field, and only on that frame's word", async () => {
      const token = await framedMenu()
      await forms.menuAway(frame(4, BT, "bt-other"))
      await forms.menuAway(pageSender())
      await forms.menuAway({ ...field(), id: "another-extension" })
      expect(forms.owns(token)).toBe(true)
      await forms.menuAway(field())
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:close-menu")).toEqual([["top-doc", { type: "db:close-menu", token }]])
    })

    test("follows the field when it moves in its frame, and goes when it no longer shows", async () => {
      const token = await framedMenu()
      const moved = { left: 10, top: 80, right: 210, bottom: 110 }
      expect(await forms.menuMove(field(), moved)).toBe(true)
      // Where the top page says the box shows, through the frame.
      expect(delivered("db:move-at")).toEqual([["top-doc", { type: "db:move-at", token, box: BOX }]])
      expect(forms.owns(token)).toBe(true)
      scripts["top-doc db:frame-child"] = null
      expect(await forms.menuMove(field(), moved)).toBe(false)
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:close-menu")).toEqual([["top-doc", { type: "db:close-menu", token }]])
      expect(await forms.menuMove(field(), moved)).toBe(false)
    })

    test("a picked menu is a pill: the frame's word doesn't take it away", async () => {
      const token = await framedMenu()
      expect(await forms.menuLoad(token, menuSender(), SITE)).toMatchObject({ kind: "forms", into: "Braintree" })
      expect(await forms.menuPick(token, VISA_REF, menuSender())).toEqual({ ok: true })
      await forms.menuAway(field())
      expect(await forms.menuMove(field(), BOX)).toBe(false)
      expect(forms.owns(token)).toBe(true)
      expect(delivered("db:close-menu")).toEqual([])
    })

    test("the frame hears when the top page closes it; a top page field's menu has no frame to tell", async () => {
      const token = await framedMenu()
      await forms.menuClose(token, pageSender())
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:menu-gone")).toEqual([["bt-number", { type: "db:menu-gone" }]])
      const own = await menu()
      await forms.menuClose(own, pageSender())
      expect(forms.owns(own)).toBe(false)
      expect(delivered("db:menu-gone").length).toBe(1)
    })

    test("a menu the top page closes late doesn't take the frame's newer one with it", async () => {
      const first = await framedMenu()
      // The field asks again (a click on it) before the top page has put the first away.
      expect(await forms.query(field(), "card", 3, "s0", true, BOX, ["cc-number"])).toEqual({ rows: 1 })
      const second = String(delivered("db:open-at").at(-1)![1].token)
      expect(second).not.toBe(first)
      await forms.menuClose(first, pageSender())
      expect(forms.owns(first)).toBe(false)
      expect(delivered("db:menu-gone")).toEqual([])
      // The newer one is still the frame's to put away, and the frame hears when it goes.
      await forms.menuClose(second, pageSender())
      expect(delivered("db:menu-gone")).toEqual([["bt-number", { type: "db:menu-gone" }]])
    })

    test("a pill's going says nothing to the frame, which let go of it when it filled", async () => {
      const token = await framedMenu()
      await forms.menuLoad(token, menuSender(), SITE)
      expect(await forms.menuPick(token, VISA_REF, menuSender())).toEqual({ ok: true })
      await forms.menuClose(token, pageSender())
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:menu-gone")).toEqual([])
    })

    test("a pick Touch ID turned down filled nothing: the frame still hears when its menu goes", async () => {
      const token = await framedMenu()
      await forms.menuLoad(token, menuSender(), SITE)
      host.host.send = (async (req: { type: string }) => {
        if (req.type === "fill-form") throw new HostError("failed", "no")
        return { type: "forms", canVerify: true, identities: IDENTITIES, cards: CARDS }
      }) as unknown as typeof host.host.send
      expect(await forms.menuPick(token, VISA_REF, menuSender())).toEqual({ ok: false, message: "Touch ID didn't confirm it's you. Nothing was filled." })
      expect(delivered("db:forms-fill")).toEqual([])
      await forms.menuClose(token, pageSender())
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:menu-gone")).toEqual([["bt-number", { type: "db:menu-gone" }]])
    })

    test("locking closes it and tells the frame; a pill's frame, which let go of it, hears nothing", async () => {
      const token = await framedMenu()
      host.setStatus({ state: "locked", version: "0.0.0" } as Status)
      await new Promise((resolve) => setTimeout(resolve, 0))
      expect(forms.owns(token)).toBe(false)
      expect(delivered("db:close-menu")).toEqual([["top-doc", { type: "db:close-menu", token }]])
      expect(delivered("db:menu-gone")).toEqual([["bt-number", { type: "db:menu-gone" }]])

      host.setStatus({ state: "ready", version: "0.0.0" } as Status)
      const pill = await framedMenu()
      await forms.menuLoad(pill, menuSender(), SITE)
      expect(await forms.menuPick(pill, VISA_REF, menuSender())).toEqual({ ok: true })
      host.setStatus({ state: "locked", version: "0.0.0" } as Status)
      await new Promise((resolve) => setTimeout(resolve, 0))
      expect(forms.owns(pill)).toBe(false)
      expect(delivered("db:menu-gone").length).toBe(1)
    })
  })

  test("a fill on its way holds off a reload", async () => {
    await providerFrame(3, "https://js.stripe.com/v3/elements-inner-card.html", "stripe-doc", ["cc-number"])
    const filling = forms.popupFill(1, "card", VISA_REF)
    expect(forms.busy()).toBe(true)
    await filling
    expect(forms.busy()).toBe(false)
  })

  describe("a card field's copy", () => {
    test("is the host's: it's asked to copy, and no value comes back", async () => {
      host.host.capabilities = ["forms", "card-copy"]
      const send = host.host.send.bind(host.host)
      host.host.send = (async (req: { type: string }, options?: unknown) => {
        if (req.type !== "copy-card") return send(req as never, options as never)
        host.requests.push(req as never)
        return { type: "copied-card", verified: true, clearSecs: 30 }
      }) as typeof host.host.send
      expect(await forms.popupCopyCard(1, VISA_REF, "number")).toEqual({ ok: true, clearSecs: 30 })
      expect(host.requests.at(-1)).toEqual({ type: "copy-card", origin: SITE, ref: VISA_REF, field: "number" })
      expect(host.requests.some((r) => r.type === "fill-form")).toBe(false)
    })

    test("from a host that can't copy, comes back for the popup to copy, the expiry as the card shows it", async () => {
      expect(await forms.popupCopyCard(1, VISA_REF, "expiry")).toEqual({ ok: true, text: "08/28" })
      expect(host.requests.at(-1)).toEqual({ type: "fill-form", origin: SITE, ref: VISA_REF, fields: ["expiry"] })
      expect(await forms.popupCopyCard(1, VISA_REF, "number")).toEqual({ ok: true, text: VISA.number })
    })

    test("is refused for a field the card lacks, a card that's gone, and anything that isn't one of the three", async () => {
      // The listed card has no security code.
      expect(await forms.popupCopyCard(1, VISA_REF, "cvv")).toEqual({ ok: false, message: "That card has no security code." })
      expect(await forms.popupCopyCard(1, HOME_REF, "number")).toEqual({ ok: false, message: "That card isn't here anymore." })
      expect(await forms.popupCopyCard(1, VISA_REF, "cardholder" as never)).toEqual({ ok: false, message: "Deadbolt can't copy that here." })
      expect(host.requests.some((r) => r.type === "fill-form" || (r.type as string) === "copy-card")).toBe(false)
    })

    test("says when Touch ID turned it down", async () => {
      host.host.capabilities = ["forms", "card-copy"]
      const send = host.host.send.bind(host.host)
      host.host.send = (async (req: { type: string }, options?: unknown) => {
        if (req.type === "copy-card") throw new HostError("failed", "no")
        return send(req as never, options as never)
      }) as typeof host.host.send
      expect(await forms.popupCopyCard(1, VISA_REF, "number")).toEqual({ ok: false, message: "Touch ID didn't confirm it's you. Nothing was copied." })
    })
  })
})

describe("a daemon that isn't running", () => {
  const unlockable = () => {
    host.host.capabilities.push("unlock-prompt")
    const send = host.host.send.bind(host.host)
    host.host.send = (async (req: Parameters<typeof send>[0], options?: Parameters<typeof send>[1]) => {
      if (req.type !== "unlock-prompt") return send(req, options)
      host.requests.push(req)
      throw new HostError("failed", "a newer Deadbolt daemon is running (protocol 9, this is 8)")
    }) as typeof host.host.send
  }

  test("is not a locked vault: its menu offers no unlock, and none is asked of the host", async () => {
    unlockable()
    host.setStatus({ state: "stopped" })
    const reply = await forms.query(pageSender(), "identity", 0, "s0", true, undefined, ["given-name"])
    if (reply.token) {
      expect(await forms.menuLoad(reply.token, menuSender(), SITE)).toEqual({ kind: "status", status: { state: "stopped" } })
      expect(await forms.menuUnlock(reply.token, menuSender())).toMatchObject({ ok: false })
    }
    expect(host.requests.some((r) => r.type === "unlock-prompt")).toBe(false)
  })

  test("closes an open list, but a menu just told why its unlock failed stays to be read", async () => {
    unlockable()
    const open = await menu()
    host.setStatus({ state: "locked", touchId: true })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(forms.owns(open)).toBe(false)

    const token = await menu()
    expect(await forms.menuLoad(token, menuSender(), SITE)).toMatchObject({ kind: "status", unlock: true })
    expect(await forms.menuUnlock(token, menuSender())).toEqual({ ok: false, message: "A newer Deadbolt is running than this browser helper. Update Deadbolt, then try again." })
    expect(host.asked).toEqual(["hello"])
    const sent = fake.delivered.length
    // hello's answer: the daemon this helper could unlock has gone.
    host.setStatus({ state: "stopped" })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(forms.owns(token)).toBe(true)
    expect(fake.delivered.slice(sent).some((d) => d.message.type === "db:close-menu")).toBe(false)
    expect(await forms.menuLoad(token, menuSender(), SITE)).toEqual({ kind: "status", status: { state: "stopped" } })
  })

  test("a menu kept to be read goes once read, so it holds no reload", async () => {
    unlockable()
    host.setStatus({ state: "locked", touchId: true })
    const token = await menu()
    await forms.menuLoad(token, menuSender(), SITE)
    jest.useFakeTimers()
    try {
      await forms.menuUnlock(token, menuSender())
      host.setStatus({ state: "stopped" })
      expect(forms.owns(token)).toBe(true)
      expect(forms.busy()).toBe(true)
      jest.advanceTimersByTime(TOLD_MS + 100)
      expect(forms.owns(token)).toBe(false)
      expect(forms.busy()).toBe(false)
    } finally {
      jest.useRealTimers()
    }
  })
})

describe("frame-chain hardening and stale reports", () => {
  const mkSender = (frameId: number, url: string, documentId: string) =>
    pageSender({ frameId, url, origin: new URL(url).origin, documentId })

  test("formsTargetFor walks full parentFrameId chain and rejects cross-site, broken, cyclic, and opaque ancestors", async () => {
    fake.frames["1:0"] = { url: "https://shop.example.com/checkout", documentId: "top-doc", parentFrameId: -1 }
    // Direct same-site child and direct Stripe child pass.
    fake.frames["1:2"] = { url: "https://sub.example.com/inner", documentId: "sub-doc", parentFrameId: 0 }
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-direct", parentFrameId: 0 }
    expect(await formsTargetFor(mkSender(2, "https://sub.example.com/inner", "sub-doc"), "identity")).toMatchObject({ frameId: 2 })
    expect(await formsTargetFor(mkSender(3, "https://js.stripe.com/v3/card.html", "stripe-direct"), "card")).toMatchObject({ frameId: 3, provider: "Stripe" })
    // shop -> same-site -> stripe passes.
    fake.frames["1:4"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-via-sub", parentFrameId: 2 }
    expect(await formsTargetFor(mkSender(4, "https://js.stripe.com/v3/card.html", "stripe-via-sub"), "card")).toMatchObject({ frameId: 4, provider: "Stripe" })

    // shop -> thirdparty -> stripe fails closed.
    fake.frames["1:5"] = { url: "https://thirdparty.evil.test/wrap", documentId: "tp-doc", parentFrameId: 0 }
    fake.frames["1:6"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-via-tp", parentFrameId: 5 }
    expect(await formsTargetFor(mkSender(6, "https://js.stripe.com/v3/card.html", "stripe-via-tp"), "card")).toBeNull()

    // shop -> thirdparty -> shop fails closed for both identity and card.
    fake.frames["1:7"] = { url: "https://shop.example.com/inner", documentId: "shop-via-tp", parentFrameId: 5 }
    expect(await formsTargetFor(mkSender(7, "https://shop.example.com/inner", "shop-via-tp"), "identity")).toBeNull()
    expect(await formsTargetFor(mkSender(7, "https://shop.example.com/inner", "shop-via-tp"), "card")).toBeNull()

    // Opaque intermediate ancestor (about:blank) fails closed.
    fake.frames["1:8"] = { url: "about:blank", documentId: "blank-doc", parentFrameId: 0 }
    fake.frames["1:9"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-via-blank", parentFrameId: 8 }
    expect(await formsTargetFor(mkSender(9, "https://js.stripe.com/v3/card.html", "stripe-via-blank"), "card")).toBeNull()

    // Broken parent chain fails closed.
    fake.frames["1:10"] = { url: "https://shop.example.com/orphan", documentId: "orphan-doc", parentFrameId: 99 }
    expect(await formsTargetFor(mkSender(10, "https://shop.example.com/orphan", "orphan-doc"), "identity")).toBeNull()

    // Cyclic parent chain fails closed.
    fake.frames["1:11"] = { url: "https://shop.example.com/a", documentId: "cyc-a", parentFrameId: 12 }
    fake.frames["1:12"] = { url: "https://shop.example.com/b", documentId: "cyc-b", parentFrameId: 11 }
    expect(await formsTargetFor(mkSender(11, "https://shop.example.com/a", "cyc-a"), "identity")).toBeNull()
  })

  test("payment-provider frame can clear a stale card report with an empty kinds list", async () => {
    fake.frames["1:0"] = { url: "https://www.example.com/checkout", documentId: "top-doc", parentFrameId: -1 }
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-doc", parentFrameId: 0 }
    const stripe = mkSender(3, "https://js.stripe.com/v3/card.html", "stripe-doc")
    await forms.page(stripe, ["card"], 1)
    expect(forms.reported(1)).toHaveLength(1)
    await forms.page(stripe, [], 1)
    await new Promise((r) => setTimeout(r, 0))
    expect(forms.reported(1)).toHaveLength(0)
    const framesMsgs = fake.delivered.filter((d) => d.message.type === "db:forms-frames")
    expect(framesMsgs.at(-1)?.message).toEqual({ type: "db:forms-frames", on: false })
  })

  test("navigating a subframe closes its open top-frame menu", async () => {
    fake.frames["1:0"] = { url: "https://www.example.com/checkout", documentId: "top-doc", parentFrameId: -1 }
    fake.frames["1:3"] = { url: "https://js.stripe.com/v3/card.html", documentId: "stripe-doc", parentFrameId: 0 }
    const box = { left: 10, top: 20, right: 210, bottom: 50 }
    fake.answer = (m) => {
      if (m.type === "db:frame-child") return { boxes: [box] }
      if (m.type === "db:frame-announce") return true
      return true
    }
    const stripe = mkSender(3, "https://js.stripe.com/v3/card.html", "stripe-doc")
    expect(await forms.query(stripe, "card", 0, "s0", true, box, ["cc-number"])).toEqual({ rows: 1 })
    const opened = fake.delivered.find((d) => d.message.type === "db:open-at")
    const token = opened?.message.token as string
    expect(token).toBeTruthy()
    expect(forms.owns(token)).toBe(true)

    const before = fake.delivered.length
    forms.navigated({ tabId: 1, frameId: 3 })
    await new Promise((r) => setTimeout(r, 0))
    expect(forms.owns(token)).toBe(false)
    expect(fake.delivered.slice(before).some((d) => d.message.type === "db:close-menu" && d.message.token === token && (d.options as { documentId: string }).documentId === "top-doc")).toBe(true)
  })
})