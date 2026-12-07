import { expect, test } from "bun:test"

// Entry points install global Chrome/DOM listeners. Isolate them so they cannot
// alter the other unit tests' page, host connection, or event handlers.
test.each(["background", "content", "lifecycle", "reinjected"])("%s entry-point regressions", async (name) => {
  const child = Bun.spawn([process.execPath, "test", `./test/runtime/${name}.case.ts`], { cwd: import.meta.dir + "/..", stdout: "pipe", stderr: "pipe" })
  const [out, err, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
  expect({ code, output: code ? out + err : "" }).toEqual({ code: 0, output: "" })
}, 10_000)
