// First run on the vault page (vault/onboarding.ts), as the desktop app's:
// Welcome, Create (passphrase twice, the kit once) and Join (the code, then
// this device's passphrase).

import { beforeEach, expect, test } from "bun:test"
import { Onboarding } from "../src/vault/onboarding"
import type { DeviceStatus } from "../src/vault/request"
import { installChrome, type FakeChrome } from "./chrome"

let fake: FakeChrome
let root: HTMLElement
let asked: Array<Record<string, unknown>>
let answers: Record<string, (request: Record<string, unknown>) => unknown>
let finished = 0

const settle = () => new Promise((r) => setTimeout(r, 0))
const button = (name: string) => [...root.querySelectorAll("button")].find((b) => b.textContent?.trim() === name) as HTMLButtonElement

beforeEach(() => {
  fake = installChrome()
  document.body.replaceChildren((root = document.createElement("main")))
  asked = []
  finished = 0
  answers = {
    strength: (r) => ({ ok: { strength: String(r.passphrase).length < 8 ? "too-short" : "strong" } }),
  }
  fake.runtimeAnswer = (message) => {
    const request = (message as { request: Record<string, unknown> }).request
    asked.push(request)
    return answers[String(request.type)]?.(request) ?? { ok: null }
  }
})

function start(status: DeviceStatus) {
  new Onboarding(root, () => void finished++, status).render()
}

async function type(input: HTMLInputElement, text: string) {
  input.value = text
  input.dispatchEvent(new Event("input"))
  await settle()
  await settle()
}

test("Welcome offers Create a vault and Join from another device", () => {
  start({ state: "not-set-up" })
  expect(button("Create a vault")).toBeTruthy()
  expect(button("Join from another device")).toBeTruthy()
})

test("Create takes a passphrase twice, refuses a short one, then shows the kit once", async () => {
  answers.create = () => ({ ok: { vault: "personal", kit: Array.from({ length: 24 }, (_, i) => `w${i}`).join(" ") } })
  start({ state: "not-set-up" })
  button("Create a vault").click()
  const [first, second] = root.querySelectorAll<HTMLInputElement>("input[type=password]")
  await type(first, "short")
  await type(second, "short")
  expect(button("Create vault").disabled).toBe(true)
  await type(first, "correct horse battery")
  await type(second, "correct horse battery")
  expect(button("Create vault").disabled).toBe(false)
  button("Create vault").click()
  await settle()
  await settle()
  expect(asked.find((a) => a.type === "create")).toMatchObject({ passphrase: "correct horse battery" })
  expect(root.querySelectorAll(".kit > span")).toHaveLength(24)
  button("I’ve saved these words").click()
  expect(finished).toBe(1)
})

test("a whole code pasted into the empty field joins at once, and the passphrase comes after", async () => {
  answers["join-start"] = () => ({ ok: { vault: "personal", inviter: "MacBook" } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  const code = root.querySelector<HTMLInputElement>("input")!
  const paste = new Event("paste", { cancelable: true }) as Event & { clipboardData: { getData(): string } }
  paste.clipboardData = { getData: () => "Violin-Garden-Tiger-Lamp" }
  code.dispatchEvent(paste)
  await settle()
  await settle()
  expect(asked.find((a) => a.type === "join-start")).toMatchObject({ code: "violin-garden-tiger-lamp" })
  expect(root.textContent).toContain("personal arrived from MacBook")
  expect(button("Open vault")).toBeTruthy()
})

test("a wrong code keeps its words and says why in one line", async () => {
  answers["join-start"] = () => ({ error: { code: null, message: "No device is showing that code." } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  const code = root.querySelector<HTMLInputElement>("input")!
  await type(code, "violin garden tiger lamp")
  button("Join").click()
  await settle()
  await settle()
  expect(root.textContent).toContain("No device is showing that code.")
  expect(root.querySelector<HTMLInputElement>("input")!.value).toBe("violin garden tiger lamp")
})

test("cancelling a join before the passphrase saves nothing", async () => {
  start({ state: "not-set-up", joined: { vault: "personal", inviter: "MacBook" } })
  expect(root.textContent).toContain("Nothing is saved on this device until you choose its passphrase")
  button("Cancel").click()
  await settle()
  await settle()
  expect(asked.some((a) => a.type === "join-cancel")).toBe(true)
  expect(root.textContent).toContain("Nothing was saved on this device.")
})
