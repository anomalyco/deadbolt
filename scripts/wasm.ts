#!/usr/bin/env bun
// Builds a browser crate to WebAssembly and its JS glue (cross-platform twin of
// scripts/wasm.sh, safe with Windows paths and CRLF output):
//   bun scripts/wasm.ts <crate dir> <out dir>
// e.g. `bun scripts/wasm.ts crates/send-web site/src/receive/wasm`.
// Paths are relative to the repository root. Needs the wasm32-unknown-unknown
// target and wasm-bindgen-cli of the exact version the crate pins:
//   rustup target add wasm32-unknown-unknown
//   cargo install wasm-bindgen-cli --version <pinned> --locked

import fs from "node:fs"
import os from "node:os"
import path from "node:path"

function fail(message: string, code = 1): never {
  console.error(message)
  process.exit(code)
}

const args = process.argv.slice(2)
if (args.length !== 2) {
  fail("usage: bun scripts/wasm.ts <crate dir> <out dir>", 2)
}

const [crateDir, outDir] = args
const repoRoot = path.resolve(import.meta.dir, "..")
const manifestPath = path.resolve(repoRoot, crateDir, "Cargo.toml")

if (!fs.existsSync(manifestPath)) {
  fail(`${path.join(crateDir, "Cargo.toml")} does not exist`)
}

const manifestText = fs.readFileSync(manifestPath, "utf8")
const pkgMatch = manifestText.match(/^name\s*=\s*"([^"\r\n]+)"/m)
const bindgenMatch = manifestText.match(/^wasm-bindgen\s*=\s*"=([^"\r\n]+)"/m)
const pkgName = pkgMatch?.[1]?.trim() ?? ""
const wantVersion = bindgenMatch?.[1]?.trim() ?? ""

if (!pkgName || !wantVersion) {
  fail(
    `${path.join(crateDir, "Cargo.toml")} needs a package name and an exact wasm-bindgen pin (wasm-bindgen = "=x.y.z")`,
  )
}

const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), ".cargo")
const cargoBin = path.join(cargoHome, "bin")
const pathKey =
  Object.keys(process.env).find((key) => key.toLowerCase() === "path") ?? "PATH"
const currentPath = process.env[pathKey] ?? ""
const env: Record<string, string | undefined> = {
  ...process.env,
  [pathKey]: currentPath ? `${currentPath}${path.delimiter}${cargoBin}` : cargoBin,
}

let haveVersion = ""
try {
  const versionCheck = Bun.spawnSync(["wasm-bindgen", "--version"], {
    cwd: repoRoot,
    env,
    stdout: "pipe",
    stderr: "pipe",
  })
  if (versionCheck.exitCode === 0) {
    const line = new TextDecoder().decode(versionCheck.stdout).trim()
    haveVersion = line.split(/\s+/)[1]?.trim() ?? ""
  }
} catch {
  haveVersion = ""
}

if (haveVersion !== wantVersion) {
  console.error(`wasm-bindgen ${wantVersion} is needed (found: ${haveVersion || "none"}):`)
  console.error(`  cargo install wasm-bindgen-cli --version ${wantVersion} --locked`)
  process.exit(1)
}

// Browser downloads favour size; keep the native release profile unchanged.
// Apply this to dependencies too, including the public-suffix lookup tables.
const build = Bun.spawnSync(
  ["cargo", "build", "-p", pkgName, "--target", "wasm32-unknown-unknown", "--release", "--locked"],
  {
    cwd: repoRoot,
    env: { ...env, CARGO_PROFILE_RELEASE_OPT_LEVEL: "z" },
    stdio: ["inherit", "inherit", "inherit"],
  },
)
if (build.exitCode !== 0) {
  process.exit(build.exitCode ?? 1)
}

// Parse cargo metadata as JSON so Windows backslash escapes and custom
// CARGO_TARGET_DIR / build.target-dir paths decode cleanly.
const metadataRun = Bun.spawnSync(
  ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
  {
    cwd: repoRoot,
    env,
    stdout: "pipe",
    stderr: "inherit",
  },
)
if (metadataRun.exitCode !== 0) {
  process.exit(metadataRun.exitCode ?? 1)
}

let targetDir = ""
try {
  const metadata = JSON.parse(new TextDecoder().decode(metadataRun.stdout)) as {
    target_directory?: string
  }
  targetDir = metadata.target_directory?.trim() ?? ""
} catch (error) {
  fail(`failed to parse cargo metadata JSON: ${error instanceof Error ? error.message : String(error)}`)
}
if (!targetDir) {
  fail("cargo metadata did not return target_directory")
}

const wasmFile = path.join(
  targetDir,
  "wasm32-unknown-unknown",
  "release",
  `${pkgName.replaceAll("-", "_")}.wasm`,
)
const resolvedOut = path.resolve(repoRoot, outDir)

const bindgen = Bun.spawnSync(
  ["wasm-bindgen", "--target", "web", "--out-dir", resolvedOut, wasmFile],
  {
    cwd: repoRoot,
    env,
    stdio: ["inherit", "inherit", "inherit"],
  },
)
process.exit(bindgen.exitCode ?? 1)