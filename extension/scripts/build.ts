// Builds the extension into dist/ (or a Safari iOS/iPadOS bundle with
// --safari [outdir]). Adapted from Foyer's build script
// (github.com/R44VC0RP/foyer, by Ryan Vogel).

import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises"
import { watch } from "node:fs"
import { join } from "node:path"

const root = join(import.meta.dir, "..")
// `--e2e <dir>` builds for the e2e runs only (e2e/run.ts, e2e/demo.ts), into
// that dir: DEADBOLT_E2E is true there, which lets provider pages be served
// on `.test` hosts over http (src/signin.ts). Every other build has it false,
// and that code drops out.
const e2eArg = process.argv.indexOf("--e2e")
const e2e = e2eArg > 0 ? process.argv[e2eArg + 1] : undefined
const safariArg = process.argv.indexOf("--safari")
const isSafari = safariArg > 0
const safariOutArg = isSafari && process.argv[safariArg + 1] && !process.argv[safariArg + 1].startsWith("-")
  ? process.argv[safariArg + 1]
  : undefined
const outdir = isSafari ? (safariOutArg ?? join(root, "dist-safari")) : (e2e ?? join(root, "dist"))
// The Chromium extension talks to `deadbolt browser-host` (bg/host.ts).
const chromiumEntries = ["background", "content", "passkey-hook", "popup", "menu"].map((name) =>
  join(root, "src", `${name}.ts`),
)
// The iOS/iPadOS Safari extension talks to DeadboltSafari's native handler via sendNativeMessage.
const safariEntries = ["background", "content", "popup"].map((name) => join(root, "src", "safari", `${name}.ts`))

async function buildChromium() {
  await rm(outdir, { recursive: true, force: true })
  await mkdir(outdir, { recursive: true })
  const result = await Bun.build({
    entrypoints: chromiumEntries,
    outdir,
    target: "browser",
    // Content scripts can't be ES modules, so every entry is a self-contained IIFE.
    format: "iife",
    // Readable identifiers for debugging; whitespace stripped (content.js runs on every page).
    minify: { whitespace: true, syntax: true, identifiers: false },
    sourcemap: "none",
    define: { DEADBOLT_E2E: e2e ? "true" : "false" },
  })
  if (!result.success) {
    for (const log of result.logs) console.error(log)
    throw new Error("build failed")
  }
  await cp(join(root, "static"), outdir, { recursive: true })
  // The key fixes the extension id to the one `deadbolt browser install`
  // allows (docs/autofill.md), so the native host accepts it.
  const manifest = JSON.parse(await readFile(join(root, "static", "manifest.json"), "utf8"))
  manifest.key = (await readFile(join(root, "manifest-key.txt"), "utf8")).trim()
  manifest.permissions.push("nativeMessaging")
  const release = process.env.DEADBOLT_VERSION
  if (release) Object.assign(manifest, releaseVersion(release))
  await writeFile(join(outdir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n")
  console.log(`built ${chromiumEntries.length} entries -> ${e2e ? outdir : "dist/"}${e2e ? " (e2e)" : ""}`)
}

async function buildSafari() {
  await rm(outdir, { recursive: true, force: true })
  await mkdir(outdir, { recursive: true })
  const result = await Bun.build({
    entrypoints: safariEntries,
    outdir,
    target: "browser",
    format: "iife",
    minify: { whitespace: true, syntax: true, identifiers: false },
    sourcemap: "none",
    define: { DEADBOLT_E2E: "false" },
  })
  if (!result.success) {
    for (const log of result.logs) console.error(log)
    throw new Error("safari build failed")
  }
  await Promise.all([
    cp(join(root, "static", "theme.css"), join(outdir, "theme.css")),
    cp(join(root, "static", "popup.css"), join(outdir, "popup.css")),
    cp(join(root, "static", "icons"), join(outdir, "icons"), { recursive: true }),
    cp(join(root, "static", "fonts"), join(outdir, "fonts"), { recursive: true }),
    cp(join(root, "src", "safari", "popup.html"), join(outdir, "popup.html")),
    cp(join(root, "src", "safari", "popup.css"), join(outdir, "safari-popup.css")),
  ])
  const base = JSON.parse(await readFile(join(root, "static", "manifest.json"), "utf8"))
  const manifest: Record<string, unknown> = {
    manifest_version: 3,
    name: base.name,
    short_name: base.short_name,
    version: base.version,
    description: "Fill logins from Deadbolt, the local-first password manager.",
    icons: base.icons,
    permissions: ["nativeMessaging", "webNavigation", "activeTab"],
    host_permissions: ["http://*/*", "https://*/*"],
    background: {
      service_worker: "background.js",
    },
    content_scripts: [
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["content.js"],
        run_at: "document_start",
        all_frames: true,
      },
    ],
    action: base.action,
  }
  const release = process.env.DEADBOLT_VERSION
  if (release) Object.assign(manifest, releaseVersion(release))
  await writeFile(join(outdir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n")
  console.log(`built ${safariEntries.length} safari entries -> ${outdir}`)
}

async function build() {
  if (isSafari) await buildSafari()
  else await buildChromium()
}

// Release builds (docs/releasing.md) stamp the release version. Chrome wants
// one to four dot-separated integers, so a dev build's 0.0.0-dev-<run> is
// version 0.0.0.<run> and X.Y.Z-beta.N is X.Y.Z.N, each shown as its release
// version.
function releaseVersion(release: string) {
  if (/^\d+\.\d+\.\d+$/.test(release)) return { version: release }
  const pre = /^(\d+\.\d+\.\d+)-(?:dev-|beta\.)(\d+)(?:\.\d+)?$/.exec(release)
  if (pre && Number(pre[2]) <= 65535) return { version: `${pre[1]}.${pre[2]}`, version_name: release }
  throw new Error(`DEADBOLT_VERSION ${release} has no extension version`)
}

await build()

if (process.argv.includes("--watch")) {
  let timer: Timer | undefined
  const rebuild = () => {
    clearTimeout(timer)
    timer = setTimeout(() => build().catch((err) => console.error(err)), 100)
  }
  watch(join(root, "src"), { recursive: true }, rebuild)
  watch(join(root, "static"), { recursive: true }, rebuild)
  console.log("watching src/ and static/")
}
