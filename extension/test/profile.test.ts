import { expect, test } from "bun:test"
import { installSecret } from "../src/bg/profile"
import { installChrome } from "./chrome"

test("the install secret is made once, kept in local storage, and known at once after", async () => {
  const fake = installChrome()
  // A value that isn't a secret (hand-edited, say) is replaced, not sent.
  fake.local.deadboltProfile = "nope"
  const [first, second] = await Promise.all([installSecret(), installSecret()])
  expect(first).toMatch(/^[0-9a-f]{64}$/)
  expect(second).toBe(first)
  expect(fake.local.deadboltProfile).toBe(first)
  // Known now: no promise, so hello is written in the turn that asks.
  expect(installSecret()).toBe(first)
})
