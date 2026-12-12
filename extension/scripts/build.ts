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
// and that code drops out. That suite drives the extension through a fake
// native host (e2e/fake-host.py), so its build talks to one (DEADBOLT_NATIVE,
// bg/host.ts); `--e2e-device <dir>` is an e2e build of the extension as it
// ships, its own device (e2e/device.ts), with a fast passphrase KDF.
// `--native` (`bun run build:native`) builds that native-host extension into
// dist-native/ for real use: the daemon's agent sign-ins and new-password
// fills (`deadbolt browser-fill`, `deadbolt browser-set-password`) reach a
// browser only through it.
//
// The extension's vault is crates/ext-core built to WebAssembly into wasm/
// (scripts/wasm.sh); a build makes it when it's missing, or with --wasm.
const e2eArg = process.argv.indexOf("--e2e")
const deviceArg = process.argv.indexOf("--e2e-device")
const e2e = e2eArg > 0 ? process.argv[e2eArg + 1] : deviceArg > 0 ? process.argv[deviceArg + 1] : undefined
const native = e2eArg > 0 || process.argv.includes("--native")
const safariArg = process.argv.indexOf("--safari")
const isSafari = safariArg > 0
const safariOutArg = isSafari && process.argv[safariArg + 1] && !process.argv[safariArg + 1].startsWith("-")
  ? process.argv[safariArg + 1]
  : undefined
const outdir = isSafari ? (safariOutArg ?? join(root, "dist-safari")) : (e2e ?? join(root, native ? "dist-native" : "dist"))
const chromiumEntries = ["background", "content", "passkey-hook", "popup", "menu", "vault", "offscreen", "vault-worker"].map((name) =>
  join(root, "src", `${name}.ts`),
)
const wasmDir = join(root, "wasm")

/** crates/ext-core as wasm/, built when it's missing (or always with --wasm). */
async function buildWasm() {
  if (!process.argv.includes("--wasm") && (await Bun.file(join(wasmDir, "deadbolt_ext_core_bg.wasm")).exists())) return
  const built = Bun.spawnSync(["sh", join(root, "..", "scripts", "wasm.sh"), "crates/ext-core", "extension/wasm"], { stdout: "inherit", stderr: "inherit" })
  if (!built.success) throw new Error("building crates/ext-core to wasm failed (scripts/wasm.sh)")
}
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
    define: { DEADBOLT_E2E: e2e ? "true" : "false", DEADBOLT_NATIVE: native ? "true" : "false" },
  })
  if (!result.success) {
    for (const log of result.logs) console.error(log)
    throw new Error("build failed")
  }
  await cp(join(root, "static"), outdir, { recursive: true })
  // The fake-host suite never starts the vault.
  if (!native) {
    await buildWasm()
    await mkdir(join(outdir, "wasm"), { recursive: true })
    for (const file of ["deadbolt_ext_core.js", "deadbolt_ext_core_bg.wasm"]) await cp(join(wasmDir, file), join(outdir, "wasm", file))
  }
  // The key fixes the extension id (docs/autofill.md).
  const manifest = JSON.parse(await readFile(join(root, "static", "manifest.json"), "utf8"))
  manifest.key = (await readFile(join(root, "manifest-key.txt"), "utf8")).trim()
  if (native) manifest.permissions.push("nativeMessaging")
  const release = process.env.DEADBOLT_VERSION
  if (release) Object.assign(manifest, releaseVersion(release))
  await writeFile(join(outdir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n")
  console.log(`built ${chromiumEntries.length} entries -> ${e2e ? outdir : native ? "dist-native/" : "dist/"}${e2e ? (native ? " (e2e, fake host)" : " (e2e, device)") : ""}`)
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
    define: { DEADBOLT_E2E: "false", DEADBOLT_NATIVE: "false" },
  })
  if (!result.success) {
    for (const log of result.logs) console.error(log)
    throw new Error("safari build failed")
  }
  await Promise.all([
    cp(join(root, "static", "theme.generated.css"), join(outdir, "theme.generated.css")),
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
    permissions: ["nativeMessaging", "activeTab", "scripting"],
    background: {
      service_worker: "background.js",
    },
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
