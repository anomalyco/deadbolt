#!/usr/bin/env node
// Runs the `deadbolt` of the @deadbolt/cli-<platform> package npm installed beside this one.
const { spawnSync } = require("node:child_process")

const arch = process.arch === "arm64" || process.arch === "x64" ? process.arch : null
const os = process.platform
if (!arch || (os !== "darwin" && os !== "linux")) {
  console.error(`deadbolt: no npm build for ${os}-${process.arch}; see https://deadbolt.pw`)
  process.exit(1)
}
const pkg = `@deadbolt/cli-${os}-${arch}`
let bin
try {
  bin = require.resolve(`${pkg}/bin/deadbolt`)
} catch {
  console.error(`deadbolt: ${pkg} is not installed; reinstall with npm install -g @deadbolt/cli`)
  process.exit(1)
}
const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" })
if (result.error) {
  console.error(`deadbolt: ${result.error.message}`)
  process.exit(1)
}
process.exit(result.status === null ? 1 : result.status)
