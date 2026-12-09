import { expect, test } from "bun:test"
import { SIGNIN_SETTING } from "../../src/auth-state"
import type { Approved, FillAck } from "../../src/messages"
import { deliver, installChrome, settle, type FakeChrome } from "../chrome"

let activeFake!: FakeChrome

test("hidden-tab signin-retry stays silent and retries immediately when visible", async () => {
  const fake = (activeFake = installChrome())
  Object.assign(chrome.storage, { onChanged: { addListener() {} } })
  fake.local[SIGNIN_SETTING] = true
  location.href = "https://app.test/login"
  document.body.innerHTML = '<a href="/login">Sign in</a>'
  let hidden = false
  Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden })
  let count = 0, poisoned = false, received!: () => void
  let check = new Promise<void>((resolve) => { received = resolve })
  fake.runtimeAnswer = (message) => {
    if ((message as { type: string }).type !== "db:signin-check") return null
    count++
    poisoned ||= hidden
    received()
    return "retry"
  }
  await import("../../src/content")
  document.dispatchEvent(new Event("DOMContentLoaded"))
  await check
  expect(count).toBe(1)
  await settle()
  hidden = true
  await deliver(fake, { type: "db:signin-retry" }, { id: chrome.runtime.id })
  await settle()
  expect(count).toBe(1)
  expect(poisoned).toBe(false)
  check = new Promise<void>((resolve) => { received = resolve })
  hidden = false
  document.dispatchEvent(new Event("visibilitychange"))
  await check
  expect(count).toBe(2)
})

test("transient retry reply schedules at most one timer retry for an unchanged signal", async () => {
  const realSetTimeout = globalThis.setTimeout
  const realNow = Date.now
  let clock = realNow() + 10_000
  Date.now = () => clock
  const delays: number[] = []
  globalThis.setTimeout = (((fn: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
    if (ms === 5000) {
      delays.push(ms)
      return realSetTimeout(() => { clock += 5000; fn(...args) }, 5)
    }
    return realSetTimeout(fn, ms, ...args)
  }) as unknown) as typeof setTimeout
  const prev = chrome.runtime.sendMessage
  try {
    location.href = "https://app.test/signin"
    let count = 0
    let done!: () => void
    const second = new Promise<void>((resolve) => { done = resolve })
    chrome.runtime.sendMessage = (async (message: { type?: string }) => {
      if (message?.type === "db:signin-check") {
        if (++count === 2) done()
        return "retry"
      }
      return prev(message)
    }) as typeof chrome.runtime.sendMessage
    window.dispatchEvent(new Event("resize"))
    await second
    await settle(20)
    await new Promise((r) => realSetTimeout(r, 25))
    expect(count).toBe(2)
    expect(delays).toEqual([5000])
  } finally {
    chrome.runtime.sendMessage = prev
    Date.now = realNow
    globalThis.setTimeout = realSetTimeout
  }
})

test("sessionSubmit tolerates in-place React re-render formId churn while rejecting form swaps and new empty fields", async () => {
  const sender = { id: chrome.runtime.id } as chrome.runtime.MessageSender
  const prevGetRect = Element.prototype.getBoundingClientRect
  const prevStyle = globalThis.getComputedStyle
  const prevPoint = document.elementFromPoint
  const prevPoints = document.elementsFromPoint
  const prevSecure = Object.getOwnPropertyDescriptor(window, "isSecureContext")
  const prevSend = chrome.runtime.sendMessage
  globalThis.getComputedStyle = window.getComputedStyle = ((el: Element, pseudo?: string | null) => {
    if (pseudo) return { content: "none", display: "none", getPropertyValue: () => "" } as unknown as CSSStyleDeclaration
    const s = prevStyle(el)
    const origGet = s.getPropertyValue.bind(s)
    return new Proxy(s, {
      get(target, prop, receiver) {
        if (prop === "getPropertyValue") return (name: string) => {
          const v = origGet(name)
          return v === "initial" ? "none" : v
        }
        const val = Reflect.get(target, prop, receiver)
        if (val === "initial") return "none"
        return typeof val === "function" ? val.bind(target) : val
      },
    })
  }) as typeof getComputedStyle
  let reportedForm = -1
  const boxOf = (el: Element): DOMRect => {
    const attr = el.getAttribute("data-box")
    if (attr) {
      const [x, y, w, h] = attr.split(" ").map(Number)
      return { x, y, left: x, top: y, width: w, height: h, right: x + w, bottom: y + h, toJSON() {} } as DOMRect
    }
    if (el.tagName.includes("-")) {
      return { x: 0, y: 0, left: 0, top: 0, width: 0, height: 0, right: 0, bottom: 0, toJSON() {} } as DOMRect
    }
    const base = prevGetRect.call(el)
    return base.width > 0 ? ({ x: 0, y: 0, left: 0, top: 0, width: 800, height: 600, right: 800, bottom: 600, toJSON() {} } as DOMRect) : base
  }
  Object.defineProperty(window, "isSecureContext", { value: true, configurable: true, writable: true })
  Element.prototype.getBoundingClientRect = function (this: Element) {
    return boxOf(this)
  }
  const hitAt = (x: number, y: number): Element[] =>
    Array.from(document.querySelectorAll("input, button"))
      .filter((el) => {
        const r = boxOf(el)
        return r.width > 0 && r.height > 0 && x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
      })
  document.elementFromPoint = (x: number, y: number) => hitAt(x, y)[0] ?? document.body
  document.elementsFromPoint = (x: number, y: number) => [...hitAt(x, y), document.body, document.documentElement]
  chrome.runtime.sendMessage = (async (message: { type?: string; form?: number }) => {
    if (message?.type === "db:page" && typeof message.form === "number") reportedForm = message.form
    return prevSend(message)
  }) as typeof chrome.runtime.sendMessage

  const mountAndFill = async () => {
    history.replaceState(null, "", "/login")
    document.title = "Sign in"
    document.body.innerHTML = `<form novalidate data-box="0 0 400 260">
      <h1>Log in</h1>
      <div id="e-wrap"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" data-box="20 40 240 32"></div>
      <div id="p-wrap"><label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" data-box="20 92 240 32"></div>
      <button id="go" type="button" data-box="20 150 120 36">Log in</button>
    </form>`
    let clicks = 0
    document.getElementById("go")!.addEventListener("click", () => { clicks++ })
    await deliver(activeFake, { type: "db:report" }, sender)
    const preFillForm = reportedForm
    const approved = (await deliver(activeFake, { type: "db:approve", form: preFillForm, measure: false }, sender)) as Approved
    expect(approved.roles.sort()).toEqual(["email", "password"])
    const ack = (await deliver(
      activeFake,
      {
        type: "db:fill",
        values: { username: "alex@acme.test", password: "SyntheticPassword!2026" },
        form: preFillForm,
        approval: approved.approval,
        automatic: true,
      },
      sender,
    )) as FillAck
    expect(ack.filled).toEqual(["email", "password"])
    return { preFillForm, getClicks: () => clicks }
  }

  try {
    // 1. Wrapper/parent re-render after db:fill bumps formId, yet db:signin-submit succeeds once.
    const case1 = await mountAndFill()
    const emailEl = document.getElementById("email") as HTMLInputElement
    const innerWrap = document.createElement("div")
    emailEl.replaceWith(innerWrap)
    innerWrap.append(emailEl)
    await deliver(activeFake, { type: "db:report" }, sender)
    expect(reportedForm).toBeGreaterThan(case1.preFillForm)
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case1.preFillForm, first: true }, sender)).toBe(true)
    expect(case1.getClicks()).toBe(1)
    // Duplicate submit on either pre-fill or post-render formId is refused.
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case1.preFillForm, first: true }, sender)).toBe(false)
    expect(await deliver(activeFake, { type: "db:signin-submit", form: reportedForm, first: true }, sender)).toBe(false)
    expect(case1.getClicks()).toBe(1)

    // 2. Full controlled <input> element re-mount inside the same <form> carrying the filled values succeeds.
    const case2 = await mountAndFill()
    document.getElementById("e-wrap")!.innerHTML = `<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" data-box="20 40 240 32">`
    document.getElementById("p-wrap")!.innerHTML = `<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" data-box="20 92 240 32">`
    ;(document.getElementById("email") as HTMLInputElement).value = "alex@acme.test"
    ;(document.getElementById("pw") as HTMLInputElement).value = "SyntheticPassword!2026"
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case2.preFillForm, first: true }, sender)).toBe(true)
    expect(case2.getClicks()).toBe(1)

    // 3. Security guard: swapping to a different <form> element carrying the same values refuses submit.
    const case3 = await mountAndFill()
    let swappedClicks = 0
    document.body.innerHTML = `<form novalidate data-box="0 0 400 260">
      <h1>Log in</h1>
      <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" data-box="20 40 240 32">
      <label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" data-box="20 92 240 32">
      <button id="go2" type="button" data-box="20 150 120 36">Log in</button>
    </form>`
    ;(document.getElementById("email") as HTMLInputElement).value = "alex@acme.test"
    ;(document.getElementById("pw") as HTMLInputElement).value = "SyntheticPassword!2026"
    document.getElementById("go2")!.addEventListener("click", () => { swappedClicks++ })
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case3.preFillForm, first: true }, sender)).toBe(false)
    expect(swappedClicks).toBe(0)

    // 4. Security guard: remounting an input at a non-overlapping screen location refuses submit.
    const case4a = await mountAndFill()
    document.getElementById("p-wrap")!.innerHTML = `<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" data-box="320 420 240 32">`
    ;(document.getElementById("pw") as HTMLInputElement).value = "SyntheticPassword!2026"
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case4a.preFillForm, first: true }, sender)).toBe(false)
    expect(case4a.getClicks()).toBe(0)

    // 5. Security guard: revealing an additional input in the same <form> after fill refuses submit.
    const case5 = await mountAndFill()
    const extra = document.createElement("input")
    extra.name = "otp"
    extra.autocomplete = "one-time-code"
    extra.setAttribute("data-box", "20 200 240 32")
    extra.value = "123456"
    document.querySelector("form")!.insertBefore(extra, document.getElementById("go"))
    expect(await deliver(activeFake, { type: "db:signin-submit", form: case5.preFillForm, first: true }, sender)).toBe(false)
    expect(case5.getClicks()).toBe(0)

    // 6. Form-less region (<div id="card">) tolerates in-place input remount, while rejecting a swapped region container.
    document.body.innerHTML = `<div id="card" data-box="0 0 400 260">
      <h1>Log in</h1>
      <div id="e-wrap"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" data-box="20 40 240 32"></div>
      <button id="go" type="button" data-box="20 120 120 36">Continue</button>
    </div>`
    let cardClicks = 0
    document.getElementById("go")!.addEventListener("click", () => { cardClicks++ })
    await deliver(activeFake, { type: "db:report" }, sender)
    const cardForm = reportedForm
    const cardApproved = (await deliver(activeFake, { type: "db:approve", form: cardForm, measure: false }, sender)) as Approved
    const cardAck = (await deliver(
      activeFake,
      { type: "db:fill", values: { username: "alex@acme.test" }, form: cardForm, approval: cardApproved.approval, automatic: true },
      sender,
    )) as FillAck
    expect(cardAck.filled).toEqual(["email"])
    document.getElementById("e-wrap")!.innerHTML = `<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" data-box="20 40 240 32">`
    ;(document.getElementById("email") as HTMLInputElement).value = "alex@acme.test"
    expect(await deliver(activeFake, { type: "db:signin-submit", form: cardForm, first: true }, sender)).toBe(true)
    expect(cardClicks).toBe(1)
  } finally {
    chrome.runtime.sendMessage = prevSend
    globalThis.getComputedStyle = window.getComputedStyle = prevStyle
    Element.prototype.getBoundingClientRect = prevGetRect
    document.elementFromPoint = prevPoint
    document.elementsFromPoint = prevPoints
    if (prevSecure) Object.defineProperty(window, "isSecureContext", prevSecure)
  }
})
