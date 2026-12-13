#!/usr/bin/env node
// Cross-platform launcher shim for @deadbolt/cli.
// Runs this platform's in-place deadbolt / deadbolt.exe binary from its
// @deadbolt/cli-<platform> package so companion executables (deadbolt-ui.exe on
// Windows, deadbolt-ui on glibc Linux, deadbolt-enclave on macOS) remain right
// beside it without requiring privileged symlinks on Windows.
//
// If the package manager skipped postinstall (pnpm, bun, npm --ignore-scripts)
// or postinstall could not resolve the platform package yet, runs postinstall
// once (redirecting its output to stderr so stdout stays clean) and retries.

import childProcess from "node:child_process"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const selfPath = fs.realpathSync(fileURLToPath(import.meta.url))
const binDir = path.dirname(selfPath)
const packageDir = path.resolve(binDir, "..")
const targetPointer = path.join(binDir, "deadbolt.target")
const unixSymlink = path.join(binDir, "deadbolt")
const isWindows = process.platform === "win32"

function resolveLinkedBinary() {
  if (fs.existsSync(targetPointer)) {
    const raw = fs.readFileSync(targetPointer, "utf8").trim()
    if (raw) {
      const candidate = path.resolve(binDir, raw)
      if (fs.existsSync(candidate)) return candidate
    }
  }
  if (!isWindows) {
    try {
      if (fs.lstatSync(unixSymlink).isSymbolicLink()) {
        const real = fs.realpathSync(unixSymlink)
        if (fs.existsSync(real)) return real
      }
    } catch {}
  }
  return null
}

function ensureInstalled() {
  const existing = resolveLinkedBinary()
  if (existing) return existing

  const postinstall = path.join(packageDir, "postinstall.mjs")
  if (fs.existsSync(postinstall)) {
    const setup = childProcess.spawnSync(process.execPath, [postinstall], {
      stdio: ["ignore", "pipe", "inherit"],
    })
    if (setup.stdout && setup.stdout.length > 0) {
      process.stderr.write(setup.stdout)
    }
  }
  return resolveLinkedBinary()
}

const binary = ensureInstalled()
if (!binary) {
  console.error(
    "Error: @deadbolt/cli isn't fully installed: this platform's package couldn't be installed (above).",
  )
  console.error(
    "If @deadbolt/cli was just released, npm may not serve it yet; run deadbolt again in a few minutes.",
  )
  process.exit(1)
}

// Let the child handle Ctrl+C cleanly instead of exiting the launcher early.
process.on("SIGINT", () => {})
if (!isWindows) {
  process.on("SIGTERM", () => {})
}

const result = childProcess.spawnSync(binary, process.argv.slice(2), {
  stdio: "inherit",
})

if (result.error) {
  console.error(`deadbolt: failed to launch ${binary}: ${result.error.message}`)
  process.exit(1)
}
if (result.signal) {
  process.kill(process.pid, result.signal)
}
process.exit(result.status ?? 1)