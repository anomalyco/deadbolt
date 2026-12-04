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
  window.dispatchEvent(new Event("pagehide"))
})
