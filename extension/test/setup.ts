// A DOM for the detection tests. happy-dom does no layout, so boxes get a
// fixed size unless they, or an ancestor, are hidden.
import { afterEach } from "bun:test"
import { GlobalRegistrator } from "@happy-dom/global-registrator"

GlobalRegistrator.register({ url: "https://example.com/login" })

// scripts/build.ts defines DEADBOLT_NATIVE; tests run the extension as it ships.
;(globalThis as unknown as { DEADBOLT_NATIVE: boolean }).DEADBOLT_NATIVE = false

// Every test file shares this process: one document, and one content script's
// life (content/lifetime.ts). A script that finds its extension gone retires
// for good, so a test that lets that happen (a `chrome` fake with no
// `runtime.id`, and a listener an earlier file left on the document) would
// end whatever the files after it start. Which file that is depends on the
// order they run in, which differs by platform: so it fails here, where it
// happens, once. The tests that retire a script on purpose run in their own
// process (test/runtime/).
let retired = process.argv.some((arg) => arg.includes("test/runtime/"))
afterEach(async () => {
  if (retired) return
  const { ended } = await import("../src/content/lifetime")
  retired = ended()
  if (retired) throw new Error("this test retired the content script that every later test file shares: give its chrome fake a runtime.id")
})

function hidden(el: Element | null): boolean {
  for (let node = el; node; node = node.parentElement ?? ((node.getRootNode() as ShadowRoot).host ?? null)) {
    if (node.hasAttribute("hidden")) return true
    const style = getComputedStyle(node)
    if (style.display === "none" || style.visibility === "hidden") return true
  }
  return false
}

Element.prototype.getBoundingClientRect = function (this: Element) {
  const size = hidden(this) ? 0 : 1
  const width = 240 * size
  const height = 32 * size
  return { x: 0, y: 0, top: 0, left: 0, right: width, bottom: height, width, height, toJSON() {} } as DOMRect
}
