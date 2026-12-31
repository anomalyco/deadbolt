// bun test apps/deadbolt-wasm/host.test.js  (needs .build/deadbolt.wasm; DEADBOLT_WASM overrides)
import { expect, test } from "bun:test"
import { loadDeadbolt } from "./host.js"

const path = process.env.DEADBOLT_WASM ?? new URL("../../.build/deadbolt.wasm", import.meta.url).pathname

test("device lifecycle through host.js", async () => {
  const db = await loadDeadbolt(await Bun.file(path).arrayBuffer())
  const d = db.device()
  expect(d.call("status")).toMatchObject({ vault: false, unlocked: false })
  const created = d.call("create", { password: "pw" })
  expect(created.secret_key).toHaveLength(64)
  const { id } = d.call("item_add", { title: "GitHub", username: "alice", password: "s3cret", url: "https://github.com" })
  d.call("item_add", { title: "Bank", username: "bob", password: "x", url: "https://bank.example" })
  expect(d.call("items").items).toHaveLength(2)
  expect(d.call("search", { query: "git" }).items.map((i) => i.id)).toEqual([id])
  expect(d.call("autofill", { url: "https://www.github.com/login" }).items[0].score).toBe(80)
  expect(d.call("item_get", { id }).fields.find((f) => f.name === "password").value).toBe("s3cret")
  expect(d.call("generate", { len: 32 }).value).toHaveLength(32)
  const { archive } = d.call("save")
  d.free()

  const d2 = db.device()
  d2.call("load", { archive })
  expect(() => d2.call("items")).toThrow("locked")
  d2.call("unlock", { password: "pw", secret_key: created.secret_key })
  expect(d2.call("items").items).toHaveLength(2)
  d2.free()
})
