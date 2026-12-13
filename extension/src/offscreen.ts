// The offscreen document: it only owns the vault's worker (vault-worker.ts),
// which holds the unlocked vault and runs its sync, and passes the service
// worker's requests to it as they come. Lock ends the worker, so the keys go
// with it; so does the engine failing (a WebAssembly trap). The next request
// starts a fresh, locked one. Only the service worker may ask (checked by its
// exact URL).

import { VAULT_EVENT, VAULT_LOCK, VAULT_REQUEST, type VaultEvent, type VaultEventMessage, type VaultRequest, type VaultResponse, type WorkerRequest, type WorkerResponse } from "./bg/vault-messages"

const BACKGROUND = chrome.runtime.getURL("background.js")

let worker: Worker | null = null
let nextId = 1
const pending = new Map<number, (response: VaultResponse) => void>()

function tell(event: VaultEvent) {
  void chrome.runtime.sendMessage({ type: VAULT_EVENT, event } satisfies VaultEventMessage).catch(() => {})
}

function start(): Worker {
  const w = new Worker(chrome.runtime.getURL("vault-worker.js"))
  w.onmessage = (event: MessageEvent<WorkerResponse>) => {
    if (w !== worker) return
    const m = event.data
    if ("event" in m) return tell(m.event)
    if ("error" in m && m.fatal) return fail(m.error)
    const answer = m.id === undefined ? undefined : pending.get(m.id)
    if (!answer || m.id === undefined) return
    pending.delete(m.id)
    answer("error" in m ? { error: m.error } : { json: m.json })
  }
  w.onerror = (event) => {
    event.preventDefault()
    if (w === worker) fail("Deadbolt's vault stopped. Unlock it again.")
  }
  return w
}

/** Ends the worker and fails everything waiting on it. */
function stop(message: string) {
  worker?.terminate()
  worker = null
  for (const answer of pending.values()) answer({ error: message })
  pending.clear()
}

function fail(message: string) {
  stop(message)
  tell("stopped")
}

type Unsent = { kind: "browser" | "page"; json: string } | { kind: "lock" }

function post(request: Unsent): Promise<VaultResponse> {
  worker ??= start()
  const w = worker
  const id = nextId++
  return new Promise((resolve) => {
    pending.set(id, resolve)
    w.postMessage({ ...request, id } as WorkerRequest)
  })
}

async function lock() {
  if (!worker) return
  // The worker locks the vault first, so its last writes are on their way.
  await Promise.race([post({ kind: "lock" }), new Promise((r) => setTimeout(r, 2_000))])
  stop("Deadbolt locked.")
  tell("locked")
}

chrome.runtime.onMessage.addListener((message: { type?: unknown }, sender, respond) => {
  if (message?.type !== VAULT_REQUEST && message?.type !== VAULT_LOCK) return
  if (sender.id !== chrome.runtime.id || sender.tab || sender.url !== BACKGROUND) return
  if (message.type === VAULT_LOCK) {
    void lock().then(() => respond(true))
    return true
  }
  const m = message as VaultRequest
  if ((m.kind !== "browser" && m.kind !== "page") || typeof m.json !== "string") {
    respond({ error: "Deadbolt didn't understand that request." } satisfies VaultResponse)
    return
  }
  void post({ kind: m.kind, json: m.json }).then(respond)
  return true
})
