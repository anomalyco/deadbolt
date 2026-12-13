// The vault's worker, owned by the offscreen document: it loads the Rust
// device (crates/ext-core, built into wasm/ by scripts/wasm.sh), reads its
// files from IndexedDB, writes each batch of changes back in one
// transaction, and answers requests. The unlocked vault lives in this
// worker's memory and nowhere else: ending the worker locks it.

import type { WorkerRequest, WorkerResponse } from "./bg/vault-messages"
import { openStore, persist, readChunks } from "./vault/idb"

declare const DEADBOLT_E2E: boolean

interface Core {
  page(json: string): Promise<string>
  browser(json: string): Promise<string>
  lock(): void
}
interface Loader {
  add(path: string, at: number, bytes: Uint8Array): void
  start(persist: (ops: unknown[]) => Promise<void>, onEvent: (event: string) => void, version: string, fast: boolean): Core
}
interface Glue {
  default(init: { module_or_path: URL }): Promise<unknown>
  Loader: new () => Loader
}

const scope = self as unknown as {
  location: Location
  postMessage(message: WorkerResponse): void
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null
}

const GLUE = new URL("wasm/deadbolt_ext_core.js", scope.location.href)
let core: Promise<Core> | null = null
/** Set once the engine trapped: its memory is unusable, so nothing more runs here. */
let dead: string | null = null

function start(): Promise<Core> {
  core ??= (async () => {
    const glue = (await import(GLUE.href)) as Glue
    await glue.default({ module_or_path: new URL("deadbolt_ext_core_bg.wasm", GLUE) })
    // An offscreen document's worker can't read the manifest through chrome.runtime.
    const manifest = (await (await fetch(new URL("manifest.json", scope.location.href))).json()) as { version: string; version_name?: string }
    const db = await openStore()
    const loader = new glue.Loader()
    for (const [path, at, bytes] of await readChunks(db)) loader.add(path, at, bytes)
    return loader.start(
      (ops) => persist(db, ops as Parameters<typeof persist>[1]),
      (event) => scope.postMessage({ event: event as "locked" }),
      manifest.version_name ?? manifest.version,
      DEADBOLT_E2E,
    )
  })()
  // A failed start is tried again on the next request.
  core.catch(() => (core = null))
  return core
}

/** Background wasm tasks can trap outside any request's promise. */
function fatal(error: unknown, id?: number): boolean {
  if (!(error instanceof WebAssembly.RuntimeError)) return false
  dead = "Deadbolt's vault stopped. Unlock it again."
  scope.postMessage({ id, error: dead, fatal: true })
  return true
}

self.addEventListener("unhandledrejection", (event: PromiseRejectionEvent) => {
  if (fatal(event.reason)) event.preventDefault()
})
self.addEventListener("error", (event: ErrorEvent) => {
  if (fatal(event.error)) event.preventDefault()
})

scope.onmessage = async (event) => {
  const request = event.data
  if (dead) return scope.postMessage({ id: request.id, error: dead, fatal: true })
  let device: Core
  try {
    device = await start()
  } catch (err) {
    if (fatal(err, request.id)) return
    console.error("Deadbolt: the vault didn't start", err)
    return scope.postMessage({ id: request.id, error: "Deadbolt's vault didn't start. Reload the extension and try again." })
  }
  try {
    if (request.kind === "lock") {
      device.lock()
      return scope.postMessage({ id: request.id, json: "null" })
    }
    const json = request.kind === "page" ? await device.page(request.json) : await device.browser(request.json)
    scope.postMessage({ id: request.id, json })
  } catch (err) {
    // A trap (a Rust panic is one) leaves the engine's memory half-changed.
    if (fatal(err, request.id)) return
    scope.postMessage({ id: request.id, error: String((err as Error)?.message ?? err) })
  }
}
