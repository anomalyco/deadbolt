// Browser device for the cross-device e2e (`blood run deadbolt_e2e.main`): headless Chromium over
// raw CDP running deadbolt.wasm through apps/deadbolt-wasm/host.js, driven by JSON lines on stdin.
//   bun tools/e2e/browser.mjs <deadbolt.wasm>      (CHROME_BIN: Chromium; default: Playwright's cache)
// Requests (one JSON object per line): call {op, args} | pair {code, password, relay} | sync {relay} |
//   list | get {id} | add {title, username, password} | edit {id, ...fields} | device_id | quit
// Responses: one line each, {"ok":true,"text":"..."} or {"ok":false,"error":"..."}; the first is {"ok":true,"ready":true}.
// list and get render like the CLI (list: id<TAB>title<TAB>username<TAB>url; get: "name: value" lines,
// and "CONFLICT: <field> has N values" with "  [i] value" lines for a field with concurrent values).
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"

const root = resolve(import.meta.dir, "../..")
const wasm = resolve(process.argv[2] || join(root, ".build/deadbolt.wasm"))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN
  const cache = join(homedir(), ".cache/ms-playwright")
  if (existsSync(cache)) {
    for (const d of readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse()) {
      for (const p of ["chrome-linux64/chrome", "chrome-linux/chrome", "chrome-mac/Chromium.app/Contents/MacOS/Chromium"]) {
        if (existsSync(join(cache, d, p))) return join(cache, d, p)
      }
    }
  }
  return "chromium"
}

const files = {
  "/": [join(root, "apps/deadbolt-wasm/e2e/page.html"), "text/html"],
  "/host.js": [join(root, "apps/deadbolt-wasm/host.js"), "text/javascript"],
  "/deadbolt.wasm": [wasm, "application/wasm"],
}
const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch(req) {
  const f = files[new URL(req.url).pathname]
  return f ? new Response(Bun.file(f[0]), { headers: { "content-type": f[1] } }) : new Response("not found", { status: 404 })
}})

const profile = mkdtempSync(join(tmpdir(), "deadbolt-e2e-browser-"))
const chrome = Bun.spawn([findChrome(), "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + profile,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu", ...(process.env.CI ? ["--no-sandbox"] : []), "about:blank"],
  { stdout: "ignore", stderr: "pipe" })
let chromeErr = ""
;(async () => { for await (const c of chrome.stderr) chromeErr = (chromeErr + new TextDecoder().decode(c)).slice(-4000) })()

let ws, nextId = 1, session
const pending = new Map()
function send(method, params = {}, sessionId) {
  const id = nextId++
  ws.send(JSON.stringify({ id, method, params, sessionId }))
  return new Promise((res, rej) => pending.set(id, { res, rej, method }))
}
async function evaluate(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, session)
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text)
  return r.result.value
}
async function call(op, args = {}) {
  return JSON.parse(await evaluate(`JSON.stringify(window.dbw.call(${JSON.stringify(op)}, ${JSON.stringify(args)}))`))
}

async function start() {
  const portFile = join(profile, "DevToolsActivePort")
  for (let i = 0; i < 600 && !existsSync(portFile) && chrome.exitCode === null; i++) await sleep(100)
  if (!existsSync(portFile)) throw new Error("chromium did not start (exit " + chrome.exitCode + "):\n" + chromeErr)
  const [port, path] = readFileSync(portFile, "utf8").trim().split("\n")
  ws = new WebSocket("ws://127.0.0.1:" + port + path)
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data)
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id)
      pending.delete(m.id)
      m.error ? p.rej(new Error(p.method + ": " + m.error.message)) : p.res(m.result)
    }
  }
  await new Promise((r) => (ws.onopen = r))
  const { targetId } = await send("Target.createTarget", { url: `http://127.0.0.1:${server.port}/` })
  session = (await send("Target.attachToTarget", { targetId, flatten: true })).sessionId
  for (let i = 0; i < 300; i++) {
    if (await evaluate("window.dbwReady === true").catch(() => false)) return
    await sleep(100)
  }
  throw new Error("page did not load deadbolt.wasm")
}

// Drives the net pump until the device leaves its busy phases.
async function settle(ms = 120000) {
  await evaluate("window.dbw.start(), true")
  const end = Date.now() + ms
  for (;;) {
    const s = await call("sync_status")
    if (process.env.E2E_TRACE) console.error(JSON.stringify(s))
    if (["paired", "synced", "failed", "idle", "no other devices", "error"].includes(s.phase)) return s
    if (Date.now() > end) return { ...s, ok: false, error: "timed out in phase " + s.phase }
    await sleep(200)
  }
}

function render(item) {
  const lines = ["id: " + item.id, "title: " + item.title]
  const seen = new Map()
  for (const f of item.fields || []) seen.set(f.name, [f.value])
  for (const c of item.conflicts || []) seen.set(c.notes ? "notes" : c.field, c.values)
  for (const [name, values] of seen) {
    if (values.length === 1) lines.push(name + ": " + values[0])
    else lines.push("CONFLICT: " + name + " has " + values.length + " values", ...values.map((v, i) => "  [" + i + "] " + v))
  }
  if (item.conflict) lines.push("conflict: true")
  return lines.join("\n") + "\n"
}

async function handle(req) {
  if (req.cmd === "call") return await call(req.op, req.args || {})
  if (req.cmd === "list") {
    const { items } = await call("items")
    return { ok: true, text: items.map((i) => [i.id, i.title, i.username, i.url].join("\t") + "\n").join("") }
  }
  if (req.cmd === "get") return { ok: true, text: render(await call("item_get", { id: req.id })), raw: await call("item_get", { id: req.id }) }
  if (req.cmd === "add") return { ok: true, text: (await call("item_add", { title: req.title, username: req.username, password: req.password })).id }
  if (req.cmd === "edit") {
    const { cmd, ...fields } = req
    return { ok: true, text: (await call("item_edit", fields)).id }
  }
  if (req.cmd === "device_id") return { ok: true, text: (await call("devices")).devices.find((d) => d.current).id }
  if (req.cmd === "pair") {
    await call("pair", { code: req.code, password: req.password, relay: req.relay })
    const s = await settle()
    return s.phase === "paired" ? { ...s, text: s.phase } : { ok: false, error: "pair " + s.phase + ": " + s.error }
  }
  if (req.cmd === "sync") {
    await call("sync_now", req.relay ? { relay: req.relay } : {})
    const s = await settle()
    return s.phase === "synced" ? { ...s, text: "synced sent=" + s.sent + " recv=" + s.recv + " merged=" + s.merged } : { ok: false, error: "sync " + s.phase + ": " + s.error }
  }
  throw new Error("unknown cmd " + req.cmd)
}

const out = (o) => process.stdout.write(JSON.stringify(o) + "\n")
try {
  await start()
  out({ ok: true, ready: true, text: "ready" })
  let buf = ""
  outer: for await (const chunk of Bun.stdin.stream()) {
    buf += new TextDecoder().decode(chunk)
    let nl
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim()
      buf = buf.slice(nl + 1)
      if (!line) continue
      const req = JSON.parse(line)
      if (req.cmd === "quit") break outer
      try {
        out(await handle(req))
      } catch (e) {
        out({ ok: false, error: String(e.message ?? e) })
      }
    }
  }
} catch (e) {
  out({ ok: false, error: String(e.message ?? e) })
  process.exitCode = 1
} finally {
  try { ws?.close() } catch {}
  chrome.kill()
  server.stop(true)
  await sleep(200)
  rmSync(profile, { recursive: true, force: true })
}
