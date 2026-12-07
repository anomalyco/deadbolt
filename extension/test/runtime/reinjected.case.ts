// A content script the background injected into a page that had already
// loaded (bg/reinject.ts): it works, and offers the passkey hook no port.
import { expect, test } from "bun:test"
import { claim } from "../../src/bg/reinject"
import { arrivedLate } from "../../src/content/lifetime"
import { RETIRE } from "../../src/messages"
import { installChrome } from "../chrome"

test("a script injected late reports the page's forms and offers no passkey port", async () => {
  const fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener() {} } })
  location.href = "https://app.test/claim"
  document.body.innerHTML = '<form><label for="first">*First Name</label><input id="first" autocomplete="given-name"><label for="city">*City</label><input id="city" autocomplete="address-level2"><label for="zip">*Zip Code</label><input id="zip" autocomplete="postal-code"></form>'
  const ports: unknown[] = []
  const post = window.postMessage.bind(window)
  window.postMessage = ((message: unknown, ...rest: unknown[]) => {
    if ((message as { deadbolt?: string })?.deadbolt === "passkey-port") return void ports.push(message)
    return (post as (...args: unknown[]) => void)(message, ...rest)
  }) as typeof window.postMessage
  let retired = 0
  window.addEventListener(RETIRE, () => retired++)

  // The background's probe: no live script here, so the world is marked and an orphan told to go.
  expect(claim(RETIRE)).toBe(true)
  expect(retired).toBe(1)
  await import("../../src/content")
  expect(arrivedLate()).toBe(true)
  await new Promise((r) => setTimeout(r, 200))
  // Page scripts ran before this one: the port could be theirs, so none is offered.
  expect(ports).toEqual([])
  expect(fake.sent.some((m) => (m as { type: string }).type === "db:forms-page")).toBe(true)
  // And now the probe finds it alive: nothing is injected twice.
  expect(claim(RETIRE)).toBe(false)
  expect(retired).toBe(1)
})