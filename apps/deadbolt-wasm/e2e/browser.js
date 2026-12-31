// Headless Chromium proof: the browser device pairs with a CLI device over blood-p2p and syncs.
//   bun apps/deadbolt-wasm/e2e/browser.js
// Needs .build/deadbolt.wasm and .build/deadbolt (CLI), playwright-core (PLAYWRIGHT_CORE=/path to
// its package if not resolvable) and a Chromium (`bunx playwright-core install chromium`).
// DEADBOLT_RELAY picks the relay (default wss://p2p.dev.anoma.ly/ws).
import { spawn } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const root = new URL("../../../", import.meta.url).pathname
const relay = process.env.DEADBOLT_RELAY ?? "wss://p2p.dev.anoma.ly/ws"
const cli = process.env.DEADBOLT_CLI ?? join(root, ".build/deadbolt")
const { chromium } = await import(process.env.PLAYWRIGHT_CORE ?? "playwright-core")

const dir = mkdtempSync(join(tmpdir(), "dbw-e2e-"))
const vault = join(dir, "vault")
const env = { ...process.env, DEADBOLT_VAULT: vault, DEADBOLT_KDF: "fast", DEADBOLT_PASSWORD: "cli pw", DEADBOLT_RELAY: relay, HOME: dir }

function run(args, extra = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cli, args, { env: { ...env, ...extra } })
    let out = ""
    p.stdout.on("data", (b) => (out += b))
    p.stderr.on("data", (b) => (out += b))
    p.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`deadbolt ${args.join(" ")} -> ${code}\n${out}`))))
  })
}

function background(args, extra = {}) {
  const p = spawn(cli, args, { env: { ...env, ...extra } })
  p.out = ""
  p.stdout.on("data", (b) => (p.out += b))
  p.stderr.on("data", (b) => (p.out += b))
  return p
}

async function until(what, fn, ms = 120000) {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) throw new Error("timed out waiting for " + what)
    await new Promise((r) => setTimeout(r, 250))
  }
}

const server = Bun.serve({
  port: 0,
  fetch(req) {
    const p = new URL(req.url).pathname
    if (p === "/" || p === "/page.html") return new Response(Bun.file(join(root, "apps/deadbolt-wasm/e2e/page.html")), { headers: { "content-type": "text/html" } })
    if (p === "/host.js") return new Response(Bun.file(join(root, "apps/deadbolt-wasm/host.js")), { headers: { "content-type": "text/javascript" } })
    if (p === "/deadbolt.wasm") return new Response(Bun.file(join(root, ".build/deadbolt.wasm")), { headers: { "content-type": "application/wasm" } })
    return new Response("not found", { status: 404 })
  },
})

const browser = await chromium.launch()
const procs = []
try {
  // CLI device: a vault with one item.
  const init = await run(["init", "--password", "cli pw"])
  const secret = init.match(/secret_key[^0-9a-f]*([0-9a-f]{64})/)[1]
  env.DEADBOLT_SECRET_KEY = secret
  await run(["add", "--title", "From CLI", "--username", "cli-user", "--password", "cli-secret", "--url", "https://cli.example"])

  // Browser device.
  const page = await browser.newPage()
  page.on("console", (m) => console.log("[page]", m.text()))
  await page.goto(`http://127.0.0.1:${server.port}/page.html`)
  await page.waitForFunction(() => window.dbwReady === true)
  console.log("browser RTCPeerConnection:", await page.evaluate(() => window.dbw.rtc))

  // Pair: the CLI shows a four-word code, the browser joins with it.
  const host = background(["pair", "host", "--relay", relay, "--yes"])
  procs.push(host)
  const code = await until("pairing code", () => host.out.match(/\b([a-z]+[- ][a-z]+[- ][a-z]+[- ][a-z]+)\b/)?.[1])
  console.log("code:", code)
  await page.evaluate(([code, relay]) => { window.dbw.call("pair", { code, password: "browser pw", relay }); window.dbw.start() }, [code, relay])
  const paired = await until("paired", () => page.evaluate(() => {
    const s = window.dbw.status()
    if (s.phase === "failed") throw new Error("pair failed: " + s.error)
    return s.phase === "paired" ? s : null
  }))
  console.log("paired:", JSON.stringify({ ...paired, paired: undefined }))
  await until("pair host exit", () => host.exitCode !== null, 30000)

  // Sync: the CLI listens; the browser adds an item and syncs both ways.
  const listen = background(["listen", "--relay", relay])
  procs.push(listen)
  await new Promise((r) => setTimeout(r, 2000))
  await page.evaluate(() => window.dbw.call("item_add", { title: "From Browser", username: "web-user", password: "web-secret", url: "https://web.example" }))
  await page.evaluate((relay) => { window.dbw.call("sync_now", { relay }); window.dbw.pump() }, relay)
  const synced = await until("synced", () => page.evaluate(() => {
    const s = window.dbw.status()
    if (s.phase === "failed") throw new Error("sync failed: " + s.error)
    return s.phase === "synced" ? s : null
  }))
  console.log("synced:", JSON.stringify(synced))
  const titles = await page.evaluate(() => window.dbw.call("items").items.map((i) => i.title).sort())
  console.log("browser items:", titles)
  if (!titles.includes("From CLI") || !titles.includes("From Browser")) throw new Error("browser is missing items")
  listen.kill("SIGINT")
  await new Promise((r) => setTimeout(r, 500))
  const list = await run(["list"])
  console.log("cli items:\n" + list)
  if (!list.includes("From Browser")) throw new Error("CLI did not receive the browser item")
  console.log("OK: browser device paired with the CLI and synced both ways over blood-p2p")
} finally {
  for (const p of procs) if (p.exitCode === null) p.kill("SIGKILL")
  await browser.close()
  server.stop(true)
  rmSync(dir, { recursive: true, force: true })
}
