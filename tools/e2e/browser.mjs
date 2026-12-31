// Browser device for the cross-device e2e (`blood run deadbolt_e2e.main`): the real Chrome
// extension (extension/dist) in headless Chromium over raw CDP, driven through its popup the way a
// user would, by JSON lines on stdin.
//   bun tools/e2e/browser.mjs <extension/dist>    (CHROME_BIN: Chromium; default: Playwright's cache)
// Requests: pair {code, password, relay} | sync | list | get {title} | add {title, username, password} |
//   edit {title, field, value} | quit
// Replies: one line each, {"ok":true,"text":"..."} or {"ok":false,"error":"..."}; the first is {"ok":true,"text":"ready"}.
// list renders like the CLI with an empty id (<TAB>title<TAB>username<TAB>); get renders "name: value"
// lines, and "CONFLICT: <field> has N values" with "  [i] value" lines when the popup shows a conflict.
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"

const root = resolve(import.meta.dir, "../..")
const dist = resolve(process.argv[2] || join(root, "extension/dist"))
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

const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch() {
  return new Response("<!doctype html><title>e2e</title><p>e2e", { headers: { "content-type": "text/html" } })
}})

const profile = mkdtempSync(join(tmpdir(), "deadbolt-e2e-browser-"))
const chrome = Bun.spawn([findChrome(), "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + profile,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-features=DisableLoadExtensionCommandLineSwitch",
  ...(process.env.CI ? ["--no-sandbox"] : []), "--disable-extensions-except=" + dist, "--load-extension=" + dist, "about:blank"],
  { stdout: "ignore", stderr: "pipe" })
let chromeErr = ""
;(async () => { for await (const c of chrome.stderr) chromeErr = (chromeErr + new TextDecoder().decode(c)).slice(-4000) })()
// A Chromium that dies (crash, OOM, a stray pkill) would leave every CDP request waiting forever.
let quitting = false
chrome.exited.then((code) => {
  if (quitting) return
  console.error("chromium exited (" + code + "):\n" + chromeErr)
  process.exit(3)
})

let ws, nextId = 1, sw, tabTarget, popup
const pending = new Map()
function send(method, params = {}, sessionId) {
  const id = nextId++
  ws.send(JSON.stringify({ id, method, params, sessionId }))
  return new Promise((res, rej) => pending.set(id, { res, rej, method }))
}
async function evaluate(session, expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, session)
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text)
  return r.result.value
}
async function waitTarget(pred, ms = 15000) {
  const end = Date.now() + ms
  while (Date.now() < end) {
    const t = (await send("Target.getTargets")).targetInfos.find(pred)
    if (t) return t
    await sleep(100)
  }
  throw new Error("target not found")
}
async function attach(targetId) {
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true })
  await send("Runtime.enable", {}, sessionId).catch(() => {})
  return sessionId
}
async function waitFor(expr, ms = 15000) {
  const end = Date.now() + ms
  let last
  while (Date.now() < end) {
    try { last = await evaluate(popup.s, expr); if (last) return last } catch (e) { last = e.message }
    await sleep(100)
  }
  throw new Error("timed out waiting for " + expr + " (last: " + last + ")\npopup: " + (await evaluate(popup.s, "document.body.innerText").catch((e) => e.message)))
}

const H = `
  window.__t = (name, v) => { const el = document.querySelector('[name="' + name + '"]'); if (!el) throw new Error('no input ' + name);
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); return true; };
  window.__click = (text) => { const b = Array.from(document.querySelectorAll('button')).find((x) => x.textContent.trim() === text);
    if (!b) throw new Error('no button ' + text); b.click(); return true; };
  window.__has = (text) => Array.from(document.querySelectorAll('button')).some((x) => x.textContent.trim() === text);
  window.__text = () => document.body.textContent;
  window.__rows = () => Array.from(document.querySelectorAll('.list[data-key=items] .item-row, .list .item-main')).length;
  window.__open = (title) => { const b = Array.from(document.querySelectorAll('button.item-main')).find((x) => x.querySelector('.item-title')?.textContent === title);
    if (!b) throw new Error('no item ' + title); b.click(); return true; };
  true`

async function openPopup() {
  if (popup) {
    const alive = (await send("Target.getTargets")).targetInfos.some((t) => t.targetId === popup.id)
    if (alive) return popup
  }
  await send("Target.activateTarget", { targetId: tabTarget })
  await evaluate(sw, "chrome.action.openPopup().then(() => true)")
  const t = await waitTarget((t) => t.url.endsWith("/popup.html"))
  popup = { s: await attach(t.targetId), id: t.targetId }
  await waitFor("document.querySelector('[data-bw-hydrated]') && !document.body.innerText.includes('Loading')")
  await evaluate(popup.s, H)
  return popup
}

async function toItems() {
  await openPopup()
  if (await evaluate(popup.s, "__has('Back')")) await evaluate(popup.s, "__click('Back')")
  if (await evaluate(popup.s, "__has('Items')")) await evaluate(popup.s, "__click('Items')")
  await waitFor("__has('+ New')")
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
  await send("Target.setDiscoverTargets", { discover: true })
  sw = await attach((await waitTarget((t) => t.type === "service_worker" && t.url.endsWith("/blood-mv3-sw.js"))).targetId)
  tabTarget = (await send("Target.createTarget", { url: `http://127.0.0.1:${server.port}/` })).targetId
}

async function list() {
  await toItems()
  return await evaluate(popup.s, `Array.from(document.querySelectorAll('button.item-main')).map((b) =>
    '\\t' + b.querySelector('.item-title').textContent + '\\t' + (b.querySelector('.item-sub')?.textContent || '') + '\\t\\n').join('')`)
}

async function get(title) {
  await toItems()
  await evaluate(popup.s, `__open(${JSON.stringify(title)})`)
  await waitFor(`document.getElementById('detail-title')?.textContent === ${JSON.stringify(title)}`)
  if (await evaluate(popup.s, "__has('Show')")) await evaluate(popup.s, "__click('Show')")
  await waitFor("!__has('Show')")
  const text = await evaluate(popup.s, `(() => {
    const t = (id) => document.getElementById(id)?.textContent ?? ''
    const lines = ['title: ' + t('detail-title'), 'username: ' + t('detail-username'), 'password: ' + t('detail-password'), 'url: ' + t('detail-url')]
    const box = document.getElementById('detail-conflicts')
    if (box) {
      let i = 0
      for (const p of box.querySelectorAll('p')) {
        const m = p.textContent.match(/^Conflict: (.+) has (\\d+) values$/)
        if (m) { lines.push('CONFLICT: ' + m[1] + ' has ' + m[2] + ' values'); i = 0 }
        else if (p.classList.contains('mono')) lines.push('  [' + i++ + '] ' + p.textContent)
      }
    }
    return lines.join('\\n') + '\\n'
  })()`)
  await evaluate(popup.s, "__click('Back')")
  return text
}

async function handle(req) {
  if (req.cmd === "pair") {
    await evaluate(sw, `chrome.storage.local.set({ relay: ${JSON.stringify(req.relay)} }).then(() => true)`)
    await openPopup()
    await waitFor("!!document.querySelector('[name=pair-code]')")
    await evaluate(popup.s, `__t('pair-code', ${JSON.stringify(req.code)}), __t('pair-password', ${JSON.stringify(req.password)}), __click('Pair')`)
    await waitFor("__text().includes('Save your recovery kit') || __text().includes('Pairing failed')", 120000)
    if (await evaluate(popup.s, "__text().includes('Pairing failed')")) {
      return { ok: false, error: "pairing failed: " + await evaluate(popup.s, "document.getElementById('pair-status')?.textContent") }
    }
    await evaluate(popup.s, "__click('I saved it')")
    await waitFor("__has('+ New')")
    return { ok: true, text: "paired" }
  }
  if (req.cmd === "sync") {
    await toItems()
    await evaluate(popup.s, "__click('Devices')")
    await waitFor("!!document.getElementById('sync-status') && !__has('Syncing…')", 120000)
    await evaluate(popup.s, "__click('Sync now')")
    await waitFor("__has('Syncing…') || document.getElementById('sync-status')?.textContent !== ''", 10000).catch(() => {})
    await waitFor("!__has('Syncing…') && (document.getElementById('sync-status')?.textContent === 'Up to date' || /failed/.test(document.getElementById('sync-status')?.textContent))", 180000)
    const status = await evaluate(popup.s, "document.getElementById('sync-status').textContent + ' (' + document.getElementById('sync-status').title + ')'")
    await evaluate(popup.s, "__click('Items')")
    return status.startsWith("Up to date") ? { ok: true, text: status } : { ok: false, error: status }
  }
  if (req.cmd === "list") return { ok: true, text: await list() }
  if (req.cmd === "get") return { ok: true, text: await get(req.title) }
  if (req.cmd === "add") {
    await toItems()
    await evaluate(popup.s, "__click('+ New')")
    await waitFor("!!document.querySelector('[name=item-title]')")
    await evaluate(popup.s, `__t('item-title', ${JSON.stringify(req.title)}), __t('item-username', ${JSON.stringify(req.username)}), __t('item-password', ${JSON.stringify(req.password)}), __click('Save item')`)
    await waitFor(`!document.querySelector('[name=item-title]') && __text().includes(${JSON.stringify(req.title)})`)
    return { ok: true, text: req.title }
  }
  if (req.cmd === "edit") {
    await toItems()
    await evaluate(popup.s, `__open(${JSON.stringify(req.title)})`)
    await waitFor("__has('Edit')")
    await evaluate(popup.s, "__click('Edit')")
    await waitFor("!!document.querySelector('[name=item-title]')")
    await evaluate(popup.s, `__t('item-' + ${JSON.stringify(req.field)}, ${JSON.stringify(req.value)}), __click('Save item')`)
    await waitFor("!document.querySelector('[name=item-title]')")
    return { ok: true, text: "edited" }
  }
  throw new Error("unknown cmd " + req.cmd)
}

const out = (o) => process.stdout.write(JSON.stringify(o) + "\n")
try {
  await start()
  out({ ok: true, text: "ready" })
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
  quitting = true
  chrome.kill()
  server.stop(true)
  await sleep(200)
  rmSync(profile, { recursive: true, force: true })
}