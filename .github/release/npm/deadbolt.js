#!/usr/bin/env node
// Runs the `deadbolt` of the @deadbolt/cli-<platform> package npm installed beside this one.
const { spawnSync } = require("node:child_process")
const { familySync } = (() => {
  try {
    const report = process.report && process.report.getReport()
    const glibc = report && report.header && report.header.glibcVersionRuntime
    return { familySync: () => (glibc ? "glibc" : "musl") }
  } catch {
    return { familySync: () => "glibc" }
  }
})()

const arch = process.arch === "arm64" ? "arm64" : process.arch === "x64" ? "x64" : null
const os = process.platform
if (!arch || (os !== "darwin" && os !== "linux")) {
  console.error(`deadbolt: no npm build for ${os}-${process.arch}; see https://deadbolt.pw`)
  process.exit(1)
}
const candidates =
  os === "linux"
    ? familySync() === "musl"
      ? [`linux-${arch}-musl`, `linux-${arch}`]
      : [`linux-${arch}`, `linux-${arch}-musl`]
    : [`darwin-${arch}`]

let bin = null
for (const target of candidates) {
  try {
    bin = require.resolve(`@deadbolt/cli-${target}/bin/deadbolt`)
    break
  } catch {}
}
if (!bin) {
  console.error(`deadbolt: @deadbolt/cli-${candidates[0]} is not installed; reinstall with npm install -g @deadbolt/cli`)
  process.exit(1)
}
const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" })
if (result.error) {
  console.error(`deadbolt: ${result.error.message}`)
  process.exit(1)
}
process.exit(result.status === null ? 1 : result.status)