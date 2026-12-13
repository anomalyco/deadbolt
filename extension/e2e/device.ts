// End-to-end run of the extension as it ships: its own Deadbolt device, no
// native host. Two browsers, each a fresh profile with the extension loaded:
// the first creates a vault and saves a login, shows a code (Devices › Add
// device), the second joins with it and chooses its passphrase, the login
// arrives there and fills a page from the in-page menu, and logins replicate
// both ways over n0's relays. Needs the network (the relays
// and the pairing rendezvous) and Playwright's Chromium.
//
//   bun e2e/device.ts [--dist <dir>] [--idle-reset]
//
// It builds its own copy first (scripts/build.ts --e2e-device): a fast
// passphrase KDF, otherwise the extension as it ships.

import { chromium, type BrowserContext, type Page } from "playwright-core"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

const ID = "jhocodkhpifjndffenppfmdkmiolngal"
const root = join(import.meta.dir, "..")
const distArg = process.argv.indexOf("--dist")
const dist = distArg > 0 ? process.argv[distArg + 1] : await mkdtemp(join(tmpdir(), "deadbolt-e2e-device-"))
if (distArg < 0) {
  const built = Bun.spawnSync(["bun", join(root, "scripts", "build.ts"), "--e2e-device", dist], { stdout: "inherit", stderr: "inherit" })
  if (!built.success) throw new Error("the e2e build failed")
}

// A sign-in page on a local dev host, which Deadbolt fills over plain http.
const server = Bun.serve({
  port: 0,
  fetch: () =>
    new Response(
      `<!doctype html><title>Sign in</title><form action="/done" method="post"><label>Email <input id="email" name="email" type="email" autocomplete="username"></label><label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label><button>Sign in</button></form>`,
      { headers: { "content-type": "text/html" } },
    ),
})
const site = `http://localhost:${server.port}`

const dirs: string[] = []
const contexts: BrowserContext[] = []

async function browser(name: string): Promise<BrowserContext> {
  const dir = await mkdtemp(join(tmpdir(), `deadbolt-e2e-${name}-`))
  dirs.push(dir)
  const context = await chromium.launchPersistentContext(dir, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1000, height: 720 },
    args: [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
  })
  contexts.push(context)
  context.setDefaultTimeout(30_000)
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"))
  if (!worker.url().startsWith(`chrome-extension://${ID}/`)) throw new Error(`extension id is ${worker.url()}`)
  return context
}

async function vault(context: BrowserContext): Promise<Page> {
  // A new install opens the vault page itself.
  const opened = context.pages().find((p) => p.url().includes("/vault.html"))
  if (opened) return opened
  const page = await context.newPage()
  await page.goto(`chrome-extension://${ID}/vault.html`)
  return page
}

function step(what: string) {
  console.log(`· ${what}`)
}

/** Waits until `probe` holds, polling. */
async function until(what: string, probe: () => Promise<boolean>, ms = 90_000) {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await probe().catch(() => false)) return
    await new Promise((r) => setTimeout(r, 500))
  }
  throw new Error(`timed out: ${what}`)
}

/** A request for the vault, as the vault page makes it. */
function ask(page: Page, request: Record<string, unknown>) {
  return page.evaluate((request) => chrome.runtime.sendMessage({ type: "db:vault", request }), request) as Promise<{ ok?: unknown; error?: { code: string; message: string } }>
}

async function items(page: Page): Promise<string[]> {
  const reply = (await ask(page, { type: "items" })) as { ok?: { items: Array<{ label: string }> } }
  return reply.ok?.items.map((i) => i.label) ?? []
}

async function setPassphrase(page: Page, passphrase: string, submit: string) {
  await page.getByLabel("Passphrase", { exact: true }).fill(passphrase)
  await page.getByLabel("Repeat passphrase", { exact: true }).fill(passphrase)
  await page.getByRole("button", { name: submit }).click()
}

/** No native port, vault page or worker messages during the idle interval. */
async function idleReset(context: BrowserContext, first: Page) {
  const page = await context.newPage()
  await first.close()
  await page.route(`${site}/reset`, route => route.fulfill({ contentType: "text/html", body: `
    <style>input{display:block;width:350px;height:45px;margin:18px}</style>
    <main><h1>Reset your password</h1><form method="post" action="/login">
      <input id=new type=password autocomplete=new-password>
      <input id=confirm type=password autocomplete=new-password>
      <button>Reset password</button>
    </form></main>` }))
  const menu = async () => {
    const find = () => page.frames().find(f => f.url() === `chrome-extension://${ID}/menu.html`)
    await until("menu", async () => !!find(), 10_000)
    return find()!
  }
  await page.goto(`${site}/reset`)
  await page.click("#new")
  const generator = await menu()
  await generator.locator("#rows:not([aria-busy]) button.row").first().click()
  await until("generated pair", async () => {
    const value = await page.inputValue("#new")
    return !!value && value === await page.inputValue("#confirm")
  }, 8000)
  step("leave the vault closed past the 30s service worker idle timeout")
  await page.waitForTimeout(36_000)
  await page.evaluate(() => document.forms[0].submit())
  await page.waitForURL("**/login")
  const surface = await menu()
  await surface.locator(".offer-row .btn.primary").click()
  const opened = await vault(context)
  await until("login written to the vault", async () => (await items(opened)).length === 1, 12_000)
  console.log("ok: generated, idle, postback, save into local vault")
}

async function run() {
  const a = await browser("a")
  const first = await vault(a)

  step("A: create a vault")
  await first.getByRole("button", { name: "Create a vault" }).click()
  await first.getByLabel("Passphrase", { exact: true }).fill("short")
  if (await first.getByRole("button", { name: "Create vault" }).isEnabled()) throw new Error("a short passphrase is refused")
  await setPassphrase(first, "correct horse battery staple", "Create vault")
  await first.getByText("Recovery kit").waitFor()
  const kit = await first.locator(".kit > span").count()
  if (kit !== 24) throw new Error(`the kit has ${kit} words`)
  await first.getByRole("button", { name: "I’ve saved these words" }).click()
  await first.getByRole("heading", { name: "Items" }).waitFor()

  if (process.argv.includes("--idle-reset")) return idleReset(a, first)
  const b = await browser("b")
  step("A: save a login")
  const saved = await ask(first, { type: "item-new", kind: "login", name: "Example", fields: [{ name: "username", kind: null, value: "ada" }, { name: "password", kind: null, value: "hunter22!x" }, { name: "url", kind: null, value: site }] })
  if (saved.error) throw new Error(saved.error.message)

  step("A: Add device shows a code")
  await first.getByRole("button", { name: "Devices" }).click()
  await first.getByRole("button", { name: "Add device" }).click()
  const code = (await first.getByLabel("Code").textContent())?.trim() ?? ""
  if (code.split(" ").length !== 4) throw new Error(`the code is ${code}`)

  step("B: join with the code")
  const second = await vault(b)
  await second.getByRole("button", { name: "Join from another device" }).click()
  await second.getByRole("textbox", { name: "Code" }).fill(code)
  await second.getByRole("button", { name: "Join", exact: true }).click()
  await second.getByText("Create a passphrase").waitFor({ timeout: 120_000 })
  const before = (await ask(second, { type: "status" })) as { ok?: { state: string; joined?: unknown } }
  if (before.ok?.state !== "not-set-up" || !before.ok.joined) throw new Error("the vault waits in memory until the passphrase")
  await setPassphrase(second, "another good passphrase", "Open vault")
  await second.getByRole("heading", { name: "Items" }).waitFor()
  await first.getByText("was added").waitFor({ timeout: 60_000 })

  step("B: the login arrives")
  await until("A's login on B", async () => (await items(second)).includes("Example"))

  step("B: the login fills a page")
  const login = await b.newPage()
  await login.goto(`${site}/login`)
  await login.waitForTimeout(500)
  await login.click("#email")
  const menu = await (async () => {
    const end = Date.now() + 15_000
    while (Date.now() < end) {
      const frame = login.frames().find((f) => f.url().startsWith(`chrome-extension://${ID}/menu.html`))
      if (frame && (await frame.locator("button.row").count()) > 0) return frame
      await login.waitForTimeout(200)
    }
    throw new Error("no menu on the page")
  })()
  // The menu takes a pick once it has sat still and visible.
  await login.waitForTimeout(1200)
  await menu.locator("button.row", { hasText: "Example" }).first().click()
  await until("the page filled", async () => (await login.inputValue("#password")) === "hunter22!x", 15_000)
  if ((await login.inputValue("#email")) !== "ada") throw new Error("the username filled")
  await login.close()

  step("A: B's login arrives")
  await ask(second, { type: "item-new", kind: "login", name: "From B", fields: [{ name: "username", kind: null, value: "bob" }, { name: "password", kind: null, value: "pa55word!!" }] })
  await until("B's login on A", async () => (await items(first)).includes("From B"))

  step("B: lock, then unlock")
  await ask(second, { type: "lock" })
  await second.getByText("Deadbolt is locked").waitFor()
  await second.getByLabel("Passphrase", { exact: true }).fill("another good passphrase")
  await second.getByRole("button", { name: "Unlock" }).click()
  await second.getByRole("heading", { name: "Items" }).waitFor()
  if (!(await items(second)).includes("Example")) throw new Error("the vault is still there after unlocking")
  console.log("ok: create, add device, join, replicate, fill, lock and unlock")
}

try {
  await run()
} finally {
  server.stop(true)
  for (const c of contexts) await c.close().catch(() => {})
  for (const d of dirs) await rm(d, { recursive: true, force: true })
  if (distArg < 0) await rm(dist, { recursive: true, force: true })
}
