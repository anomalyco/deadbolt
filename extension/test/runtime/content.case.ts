import { expect, test } from "bun:test"
import { SIGNIN_SETTING } from "../../src/auth-state"
import { deliver, installChrome, settle } from "../chrome"

test("hidden-tab signin-retry stays silent and retries immediately when visible", async () => {
  const fake = installChrome()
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
