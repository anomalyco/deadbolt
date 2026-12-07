// A content script across an extension reload (content/lifetime.ts): a live
// one is the document's only one and ignores a page's word, an orphan takes
// everything it put on the page away.
import { expect, test } from "bun:test"
import { arrive, ended } from "../../src/content/lifetime"
import { RETIRE } from "../../src/messages"
import { ID, installChrome, settle } from "../chrome"

const pages = (sent: unknown[]) => sent.filter((m) => (m as { type: string }).type === "db:page").length
/** The page scan runs at most every 750 ms. */
const scanned = () => new Promise((r) => setTimeout(r, 900))

test("a live script claims its document once; an orphan retires and leaves nothing listening", async () => {
  const fake = installChrome()
  Object.assign(chrome.storage, { onChanged: { addListener() {} } })
  location.href = "https://app.test/login"
  document.body.innerHTML = '<form><input id="email" type="email" autocomplete="username"><input id="password" type="password" autocomplete="current-password"><button>Sign in</button></form>'
  const ports: unknown[] = []
  const post = window.postMessage.bind(window)
  window.postMessage = ((message: unknown, ...rest: unknown[]) => {
    if ((message as { deadbolt?: string })?.deadbolt === "passkey-port") return void ports.push(message)
    return (post as (...args: unknown[]) => void)(message, ...rest)
  }) as typeof window.postMessage

  await import("../../src/content")
  document.dispatchEvent(new Event("DOMContentLoaded"))
  await scanned()
  // Loaded by the browser at document_start: the hook gets its port, and the form is reported.
  expect(ports).toHaveLength(1)
  expect(pages(fake.sent)).toBe(1)
  const mark = (globalThis as unknown as { __deadbolt: { alive(): boolean } }).__deadbolt
  expect(mark.alive()).toBe(true)
  // A second copy in this world (injected into a page that has a live one) does nothing.
  expect(arrive()).toBe(false)

  // A page can dispatch the event too: a live script ignores it, and still scans.
  window.dispatchEvent(new Event(RETIRE))
  expect(ended()).toBe(false)
  document.querySelector("form")!.append(Object.assign(document.createElement("input"), { id: "code", autocomplete: "one-time-code" }))
  await scanned()
  expect(pages(fake.sent)).toBe(2)

  // A change the scan hasn't got to yet: its timer is still waiting when the script retires.
  document.querySelector("#code")!.remove()
  await Promise.resolve()
  expect(pages(fake.sent)).toBe(2)

  // The extension reloads: this script is cut off, and the next build says it has arrived.
  ;(chrome.runtime as unknown as { id?: string }).id = undefined
  expect(mark.alive()).toBe(false)
  window.dispatchEvent(new Event(RETIRE))
  expect(ended()).toBe(true)
  // Even with a runtime to talk to again, nothing of it is left to: no scan on
  // a change, a resize, a tab coming forward, a click, a submit or a key.
  ;(chrome.runtime as unknown as { id?: string }).id = ID
  const before = fake.sent.length
  document.querySelector("form")!.append(document.createElement("input"))
  for (const type of ["resize", "pageshow", "click", "submit", "keydown", "input", "pointermove", "pagehide"]) window.dispatchEvent(new Event(type, { bubbles: true }))
  for (const type of ["visibilitychange", "focusin", "pointerdown", "transitionend"]) document.dispatchEvent(new Event(type, { bubbles: true }))
  document.querySelector<HTMLInputElement>("#email")!.focus()
  await scanned()
  await settle()
  // Not the scan that was waiting either: it would have reported the form without its code field.
  expect(fake.sent.length).toBe(before)
  expect(pages(fake.sent)).toBe(2)
  expect(mark.alive()).toBe(false)
}, 10_000)