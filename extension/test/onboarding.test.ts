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
  // The browser names the device itself: nothing asks for a name.
  expect(root.querySelectorAll("input")).toHaveLength(2)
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
  expect(root.textContent).toContain("Vault created")
  await new Promise((r) => setTimeout(r, 1000))
  expect(root.textContent).toContain("Your way back if every device is lost. Shown once.")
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
  // The same passphrase step as Create, with Cancel in the corner and Open vault.
  expect(root.textContent).toContain("Create a passphrase")
  expect(root.textContent).toContain("It unlocks Deadbolt on this device. There’s no reset.")
  expect(button("Cancel")).toBeTruthy()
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

test("cancelling a join before the passphrase saves nothing, and goes back to the code", async () => {
  start({ state: "not-set-up", joined: { vault: "personal", inviter: "MacBook" } })
  button("Cancel").click()
  await settle()
  await settle()
  expect(asked.some((a) => a.type === "join-cancel")).toBe(true)
  expect(root.textContent).toContain("Join cancelled. Nothing was saved.")
  expect(root.textContent).toContain("Join from another device")
})

test("anything else a join can't do is said after Couldn’t join., as a sentence", async () => {
  answers["join-start"] = () => ({ error: { code: null, message: "the other device refused: removed" } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
  button("Join").click()
  await settle()
  await settle()
  expect(root.textContent).toContain("Couldn’t join. The other device refused: removed.")
})

test("Join's code comes from the desktop's App, Mobile and CLI tabs", () => {
  start({ state: "not-set-up" })
  button("Join from another device").click()
  expect([...root.querySelectorAll("[role=tab]")].map((t) => t.textContent)).toEqual(["App", "Mobile", "CLI"])
  expect(root.textContent).toContain("Open Deadbolt on a device with your vault")
  expect(root.querySelector("input")!.getAttribute("placeholder")).toBe("violin garden tiger lamp")
  button("CLI").click()
  expect(root.textContent).toContain("Open a terminal on a machine with your vault")
  expect(root.textContent).toContain("deadbolt devices add")
})
