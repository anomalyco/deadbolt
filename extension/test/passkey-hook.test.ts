// The page-world hook over a fake navigator.credentials: what the extension
// and the browser's own flow each get from the page's options.
import { afterEach, expect, jest, test } from "bun:test"

const CHALLENGE = new Uint8Array(16)
const id = (n: number) => new Uint8Array([n, n >> 8, 7])
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

/** What the browser's WebAuthn read from the options: every list, as WebIDL reads a sequence. */
type Seen = { kind: string; allow?: unknown[]; exclude?: unknown[]; params?: unknown[]; user?: unknown; signal?: unknown }
function read(list: unknown) {
  if (list === undefined) return undefined
  if (typeof list !== "object" || list === null || typeof (list as Iterable<unknown>)[Symbol.iterator] !== "function") throw new TypeError("not a sequence")
  return Array.from(list as Iterable<unknown>)
}

// happy-dom has no isSecureContext; the page is https.
Object.defineProperty(window, "isSecureContext", { value: true, configurable: true })

let copies = 0
const copiesListening: Array<() => MessagePort> = []
// Each copy takes the first port offered after it loads; offer every copy
// one, so none takes a later test's.
afterEach(() => {
  for (const offer of copiesListening.splice(0)) offer().close()
})
/** A fresh copy of the hook, as a page gets it, over a fake CredentialsContainer. */
async function hooked(nativeGet?: (o: any) => Promise<unknown>) {
  const native: Seen[] = []
  class CredentialsContainer {
    async get(o: any) {
      if (nativeGet) return nativeGet(o)
      native.push({ kind: "get", allow: read(o.publicKey.allowCredentials), signal: o.signal })
      return "native"
    }
    async create(o: any) {
      native.push({ kind: "create", exclude: read(o.publicKey.excludeCredentials), params: read(o.publicKey.pubKeyCredParams), user: o.publicKey.user })
      return "native"
    }
  }
  const g = globalThis as { CredentialsContainer?: unknown }
  g.CredentialsContainer = CredentialsContainer
  // A query makes a new module instance; the hook installs on load.
  const path = `../src/passkey-hook.ts?copy=${++copies}`
  await import(path)
  delete g.CredentialsContainer
  const offer = (trusted = true) => {
    const channel = new MessageChannel()
    const event = new MessageEvent("message", { data: { deadbolt: "passkey-port" }, source: window, ports: [channel.port2] })
    if (trusted) Object.defineProperty(event, "isTrusted", { value: true })
    window.dispatchEvent(event)
    return channel.port1
  }
  copiesListening.push(offer)
  return { credentials: new CredentialsContainer(), native, offer }
}

/** A list that can be read once, as a page's generator. */
function once<T>(items: T[]) {
  const reads = { count: 0 }
  const list = (function* () {
    reads.count++
    yield* items
  })()
  return { list, reads }
}

const descriptors = (n: number) => Array.from({ length: n }, (_, i) => ({ type: "public-key", id: id(i) }))
const user = { id: id(9), name: "alex", displayName: "Alex" }

test("with the channel down, the browser gets every entry of a list the page could read only once", async () => {
  const { credentials, native } = await hooked()
  const allow = once(descriptors(65))
  const exclude = once(descriptors(3))
  const params = once([{ type: "public-key", alg: -257 }])
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: allow.list } })).toBe("native")
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: params.list, excludeCredentials: exclude.list } })).toBe("native")
  expect(native).toEqual([
    { kind: "get", allow: descriptors(65), signal: undefined },
    { kind: "create", exclude: descriptors(3), params: [{ type: "public-key", alg: -257 }], user },
  ])
  expect([allow.reads.count, exclude.reads.count, params.reads.count]).toEqual([1, 1, 1])
})

test("the extension and the browser get the same once-read list, whole", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    asked.push(e.data)
    port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
  }
  const allow = once(descriptors(65))
  const exclude = once([{ type: "public-key", id: id(1) }, { type: "future", id: id(2) }])
  const params = once([{ type: "public-key", alg: -7 }, { type: "other", alg: -7 }])
  const signal = new AbortController().signal
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: allow.list }, signal })).toBe("native")
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: params.list, excludeCredentials: exclude.list } })).toBe("native")
  port.close()
  expect(asked.map((m) => m.op)).toEqual(["get", "create"])
  expect(asked[0].payload.allow).toEqual(descriptors(65).map((d) => b64(d.id)))
  expect(asked[1].payload.exclude).toEqual([b64(id(1)), null])
  expect(asked[1].payload.algorithms).toEqual([-7, null])
  // The browser's flow after Deadbolt passed: the same entries, and the page's own signal.
  expect(native).toEqual([
    { kind: "get", allow: descriptors(65), signal },
    {
      kind: "create",
      exclude: [{ type: "public-key", id: id(1) }, { type: "future", id: id(2) }],
      params: [{ type: "public-key", alg: -7 }, { type: "other", alg: -7 }],
      user,
    },
  ])
  expect([allow.reads.count, exclude.reads.count, params.reads.count]).toEqual([1, 1, 1])
})

test("the page's abort listener goes when the call settles, and still ends it while it runs", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    asked.push(e.data)
  }
  const listeners = new Set<() => void>()
  const pageSignal = () => ({
    aborted: false,
    reason: undefined as unknown,
    addEventListener: (_: string, listener: () => void) => void listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => void listeners.delete(listener),
  })
  // Still running: the page's abort ends it, and the extension is told to cancel.
  const signal = pageSignal()
  const running = credentials.get({ publicKey: { challenge: CHALLENGE }, signal })
  // The port hears it at once; the page's signal is held from the call's start.
  expect(listeners.size).toBe(1)
  await Bun.sleep(5)
  expect(asked.map((m) => m.op)).toEqual(["get"])
  signal.aborted = true
  for (const listener of [...listeners]) listener()
  expect(await running.catch((e: Error) => e.name)).toBe("AbortError")
  await Bun.sleep(5)
  expect(asked.map((m) => m.op)).toEqual(["get", "cancel"])
  // Settled by an answer: nothing of the page's signal stays behind, for a get or a create.
  port.onmessage = (e) => {
    if (e.data.op !== "ack") port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
  }
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE }, signal: pageSignal() })).toBe("native")
  expect(listeners.size).toBe(0)
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [] }, signal: pageSignal() })).toBe("native")
  expect(listeners.size).toBe(0)
  port.close()
})

test("a page's extensions getter that throws never fails a passkey Deadbolt made", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    port.postMessage({
      id: e.data.id,
      ok: true,
      result: {
        credentialId: "AQID",
        clientDataJSON: b64(new Uint8Array([123, 125])),
        attestationObject: "YW8",
        authenticatorData: "YWQ",
        publicKey: "cGs",
      },
    })
  }
  const publicKey = Object.defineProperty({ challenge: CHALLENGE, user, pubKeyCredParams: [] }, "extensions", {
    get() {
      throw new Error("the page's own getter")
    },
  })
  const cred = (await credentials.create({ publicKey })) as unknown as PublicKeyCredential
  expect(cred.id).toBe("AQID")
  // Nothing of credProps was read, so nothing claims it.
  expect(cred.getClientExtensionResults()).toEqual({})
  // And with credProps itself throwing, the same.
  const credProps = Object.defineProperty({}, "credProps", {
    enumerable: true,
    get() {
      throw new Error("the page's own getter")
    },
  })
  const again = (await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [], extensions: credProps } })) as unknown as PublicKeyCredential
  expect(again.getClientExtensionResults()).toEqual({})
  port.close()
})

test("options the hook can't read are the browser's to refuse", async () => {
  const { credentials, native } = await hooked()
  const boom = new Error("page iterator threw")
  const throwing = {
    *[Symbol.iterator]() {
      yield { type: "public-key", id: id(1) }
      throw boom
    },
  }
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: throwing } }).catch((e: unknown) => e)).toBe(boom)
  expect(native).toEqual([])
  // Not iterable, or not an object: passed on as given, for the browser's TypeError.
  for (const allowCredentials of [{ length: 1, 0: { type: "public-key", id: id(1) } }, "AQID", 5]) expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials } }).catch((e: unknown) => e)).toBeInstanceOf(TypeError)
})

test("credential methods are writable and every own property is non-enumerable", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    port.postMessage({ id: e.data.id, ok: true, result: {
      credentialId: "Y3JlZA", clientDataJSON: "e30", authenticatorData: "YQ",
      attestationObject: "YQ", publicKey: "YQ",
    } })
  }
  const cred = await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } }) as any
  expect(Object.keys(cred)).toEqual([])
  expect(Object.keys(cred.response)).toEqual([])
  expect(Object.getOwnPropertyDescriptor(cred, "rawId")?.writable).toBe(false)
  expect(Object.getOwnPropertyDescriptor(cred, "toJSON")?.writable).toBe(true)
  const original = cred.toJSON
  cred.toJSON = () => ({ ...original(), patched: true })
  expect(cred.toJSON().patched).toBe(true)
  cred.response.getTransports = () => ["patched"]
  expect(cred.response.getTransports()).toEqual(["patched"])
  port.close()
})

test("L3 static hooks merge native capabilities and forward a once-read signal", async () => {
  const g = globalThis as any
  const old = g.PublicKeyCredential
  const nativeSignals: any[] = []
  class PKC {
    static async isUserVerifyingPlatformAuthenticatorAvailable() { return false }
    static async isConditionalMediationAvailable() { return false }
    static async getClientCapabilities() { return { hybridTransport: true, relatedOrigins: true } }
    static async signalUnknownCredential(o: unknown) { nativeSignals.push(o) }
  }
  g.PublicKeyCredential = PKC
  try {
    const { offer } = await hooked()
    const port = offer()
    const asked: any[] = []
    port.onmessage = (e) => {
      if (e.data.op === "ack") return
      asked.push(e.data)
      port.postMessage({ id: e.data.id, ok: true, result: e.data.op === "capabilities" ? { ready: true } : {} })
    }
    expect(await PKC.isUserVerifyingPlatformAuthenticatorAvailable()).toBe(true)
    expect(await PKC.isConditionalMediationAvailable()).toBe(true)
    expect(await PKC.getClientCapabilities()).toMatchObject({
      hybridTransport: true, relatedOrigins: false, conditionalGet: true, signalUnknownCredential: true,
    })
    let reads = 0
    await PKC.signalUnknownCredential({ rpId: "example.com", get credentialId() { reads++; return "Y3JlZA" } })
    expect(reads).toBe(1)
    expect(asked.at(-1).payload).toEqual({ kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" })
    expect(nativeSignals).toHaveLength(1)
    port.close()
  } finally {
    g.PublicKeyCredential = old
  }
})
test("Signal sequences reject primitives without asking either provider; fallback preserves the native dictionary", async () => {
  const g = globalThis as any
  const old = g.PublicKeyCredential
  const native: unknown[] = []
  class PKC {
    static async signalAllAcceptedCredentials(o: unknown) { native.push(o) }
  }
  g.PublicKeyCredential = PKC
  try {
    const { offer } = await hooked()
    const port = offer()
    const asked: unknown[] = []
    port.onmessage = (e) => {
      if (e.data.op === "ack") return
      asked.push(e.data.payload)
      port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
    }
    for (const ids of ["", "YQ", null, undefined, 0, false]) {
      await expect(PKC.signalAllAcceptedCredentials({ rpId: "example.com", userId: "YQ", allAcceptedCredentialIds: ids })).rejects.toBeInstanceOf(TypeError)
    }
    expect(asked).toEqual([])
    expect(native).toEqual([])
    const options = { rpId: "example.com", userId: "YQ", allAcceptedCredentialIds: ["Yg"] }
    await PKC.signalAllAcceptedCredentials(options)
    expect(native).toEqual([{ kind: "accepted", ...options }])
    // A missing native implementation cannot silently accept an invalid RP.
    const error = await (PKC as any).signalUnknownCredential({ rpId: "other.com", credentialId: "YQ" }).catch((error: Error) => error)
    expect(error.name).toBe("SecurityError")
    port.close()
  } finally {
    g.PublicKeyCredential = old
  }
})

test("Signals Deadbolt vouches for, or never answers, resolve without a native signal, and reach one that exists", async () => {
  const g = globalThis as any
  const old = g.PublicKeyCredential
  const native: unknown[] = []
  // An older browser: no native signalUnknownCredential, a native signalCurrentUserDetails.
  class PKC {
    static async signalCurrentUserDetails(o: unknown) { native.push(o) }
  }
  g.PublicKeyCredential = PKC
  jest.useFakeTimers()
  try {
    const { offer } = await hooked()
    const port = offer()
    let answer: unknown = {}
    port.onmessage = (e) => {
      if (e.data.op === "ack" || answer === undefined) return
      port.postMessage({ id: e.data.id, ok: true, result: answer })
    }
    const unknown = { rpId: "example.com", credentialId: "YQ" }
    const details = { rpId: "example.com", userId: "YQ", name: "alex", displayName: "Alex" }
    // Deadbolt vouched for the rpId (an incognito page's own, a signal past its limits).
    expect(await (PKC as any).signalUnknownCredential(unknown)).toBeUndefined()
    // The worker never wakes: no NotAllowedError, the browser's own signal instead.
    answer = undefined
    for (const call of [(PKC as any).signalUnknownCredential(unknown), (PKC as any).signalCurrentUserDetails(details)]) {
      jest.advanceTimersByTime(2001)
      expect(await call).toBeUndefined()
    }
    expect(native).toEqual([{ kind: "details", ...details }])
    port.close()
  } finally {
    jest.useRealTimers()
    g.PublicKeyCredential = old
  }
})

test("an autofill sign-in the browser got while Deadbolt was locked is taken back at the unlock, and the page's promise never notices", async () => {
  // The browser's conditional get: pending until its signal aborts or the test answers it.
  const calls: Array<{ signal: AbortSignal; mediation: unknown; resolve: (v: unknown) => void }> = []
  const { credentials, offer } = await hooked((o) => new Promise((resolve, reject) => {
    calls.push({ signal: o.signal, mediation: o.mediation, resolve })
    o.signal.addEventListener("abort", () => reject(o.signal.reason))
  }))
  const port = offer()
  const asked: string[] = []
  let answer: unknown = { fallback: true, later: true }
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    asked.push(e.data.op)
    if (e.data.op === "get" && answer) port.postMessage({ id: e.data.id, ok: true, result: answer })
  }
  const page = new AbortController()
  let settled: unknown = "pending"
  credentials.get({ mediation: "conditional", publicKey: { challenge: CHALLENGE }, signal: page.signal }).then((v) => (settled = v), (e) => (settled = e))
  await Bun.sleep(5)
  // Locked: the browser has it, with the page's options, on a signal of the hook's own.
  expect(calls.map((c) => c.mediation)).toEqual(["conditional"])
  expect(calls[0].signal).not.toBe(page.signal)
  // Still locked at a retry: the browser's call ends and the next one is the browser's again.
  port.postMessage({ op: "retry" })
  await Bun.sleep(5)
  expect([calls[0].signal.aborted, calls.length, settled]).toEqual([true, 2, "pending"])
  // Unlocked: Deadbolt holds the call (no answer), and the browser has none.
  answer = undefined
  port.postMessage({ op: "retry" })
  await Bun.sleep(5)
  expect(calls[1].signal.aborted).toBe(true)
  expect(asked).toEqual(["get", "get", "get"])
  expect([calls.length, settled]).toEqual([2, "pending"])
  // The page's own abort still ends it, as any held call.
  page.abort()
  await Bun.sleep(5)
  expect((settled as Error).name).toBe("AbortError")
  expect(asked.at(-1)).toBe("cancel")
  port.close()
})

test("left locked, a lent autofill sign-in is the browser's to the end: its answer, or the page's abort with the page's reason", async () => {
  const calls: Array<{ signal: AbortSignal; resolve: (v: unknown) => void }> = []
  const { credentials, offer } = await hooked((o) => new Promise((resolve, reject) => {
    calls.push({ signal: o.signal, resolve })
    o.signal.addEventListener("abort", () => reject(o.signal.reason))
  }))
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op === "get") port.postMessage({ id: e.data.id, ok: true, result: { fallback: true, later: true } })
  }
  const answered = credentials.get({ mediation: "conditional", publicKey: { challenge: CHALLENGE } })
  await Bun.sleep(5)
  calls[0].resolve("apple-passwords")
  expect(await answered).toBe("apple-passwords")
  // Nothing is left to take back.
  port.postMessage({ op: "retry" })
  await Bun.sleep(5)
  expect(calls).toHaveLength(1)
  const page = new AbortController()
  const aborted = credentials.get({ mediation: "conditional", publicKey: { challenge: CHALLENGE }, signal: page.signal }).catch((e: unknown) => e)
  await Bun.sleep(5)
  const why = new Error("the page moved on")
  page.abort(why)
  expect(await aborted).toBe(why)
  expect(calls[1].signal.aborted).toBe(true)
  port.close()
})

test("accept ignores untrusted synthetic MessageEvents and still takes the first trusted port", async () => {
  const { offer } = await hooked()
  const forged = offer(false)
  const forgedAcks: unknown[] = []
  forged.onmessage = (e) => forgedAcks.push(e.data)
  await Bun.sleep(5)
  expect(forgedAcks).toEqual([])

  const real = offer(true)
  const realAcks: unknown[] = []
  real.onmessage = (e) => realAcks.push(e.data)
  await Bun.sleep(5)
  expect(realAcks).toEqual([{ op: "ack" }])
  forged.close()
  real.close()
})

test.each([false, true])("skips a non-configurable PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable (writable: %s) and installs remaining hooks", async (writable) => {
  const g = globalThis as { PublicKeyCredential?: any }
  const old = g.PublicKeyCredential
  const frozen = async () => false
  class FakePKC {
    static isUserVerifyingPlatformAuthenticatorAvailable: () => Promise<boolean>
    static async isConditionalMediationAvailable() { return false }
    static async getClientCapabilities(): Promise<Record<string, unknown>> { return {} }
    static async signalUnknownCredential() {}
  }
  Object.defineProperty(FakePKC, "isUserVerifyingPlatformAuthenticatorAvailable", {
    value: frozen,
    writable,
    enumerable: true,
    configurable: false,
  })
  g.PublicKeyCredential = FakePKC
  try {
    const { credentials, offer } = await hooked()
    const port = offer()
    const ops: string[] = []
    port.onmessage = (e) => {
      if (e.data.op === "ack") return
      ops.push(e.data.op)
      if (e.data.op === "capabilities") return port.postMessage({ id: e.data.id, ok: true, result: { ready: true } })
      port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
    }
    // The non-configurable method was left untouched without throwing.
    expect(FakePKC.isUserVerifyingPlatformAuthenticatorAvailable).toBe(frozen)
    expect(await FakePKC.isUserVerifyingPlatformAuthenticatorAvailable()).toBe(false)
    // Remaining static hooks and CredentialsContainer.prototype hooks all installed.
    expect(await FakePKC.isConditionalMediationAvailable()).toBe(true)
    expect((await FakePKC.getClientCapabilities()).passkeyPlatformAuthenticator).toBe(true)
    expect(await credentials.get({ publicKey: { challenge: CHALLENGE } })).toBe("native")
    expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } })).toBe("native")
    expect(ops).toEqual(["capabilities", "capabilities", "get", "create"])
    port.close()
  } finally {
    g.PublicKeyCredential = old
  }
})

test("installMethod hooks read-only/configurable and getter-only CredentialsContainer.prototype.get, and tolerates non-extensible prototype", async () => {
  const g = globalThis as { CredentialsContainer?: any }
  const nativeGet = async () => "native-get"
  const nativeCreate = async () => "native-create"

  // Case 1: { writable: false, configurable: true } get + getter-only configurable create.
  class ReadOnlyCC {}
  Object.defineProperty(ReadOnlyCC.prototype, "get", { value: nativeGet, writable: false, enumerable: true, configurable: true })
  Object.defineProperty(ReadOnlyCC.prototype, "create", { get: () => nativeCreate, enumerable: true, configurable: true })
  g.CredentialsContainer = ReadOnlyCC
  await import(`../src/passkey-hook.ts?copy=${++copies}`)
  delete g.CredentialsContainer
  const roChannel = new MessageChannel()
  const roEv = new MessageEvent("message", { data: { deadbolt: "passkey-port" }, source: window, ports: [roChannel.port2] })
  Object.defineProperty(roEv, "isTrusted", { value: true })
  window.dispatchEvent(roEv)
  const ops: string[] = []
  roChannel.port1.onmessage = (e) => {
    if (e.data.op === "ack") return
    ops.push(e.data.op)
    roChannel.port1.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
  }
  const ro = new ReadOnlyCC() as any
  expect(await ro.get({ publicKey: { challenge: CHALLENGE } })).toBe("native-get")
  expect(await ro.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } })).toBe("native-create")
  expect(ops).toEqual(["get", "create"])
  expect(Object.getOwnPropertyDescriptor(ReadOnlyCC.prototype, "get")?.enumerable).toBe(true)
  roChannel.port1.close()

  // Case 2: Non-extensible CredentialsContainer.prototype does not throw on marker installation.
  class SealedCC {
    async get() { return "sealed-get" }
    async create() { return "sealed-create" }
  }
  Object.preventExtensions(SealedCC.prototype)
  g.CredentialsContainer = SealedCC
  await import(`../src/passkey-hook.ts?copy=${++copies}`)
  delete g.CredentialsContainer
  const sChannel = new MessageChannel()
  const sEv = new MessageEvent("message", { data: { deadbolt: "passkey-port" }, source: window, ports: [sChannel.port2] })
  Object.defineProperty(sEv, "isTrusted", { value: true })
  window.dispatchEvent(sEv)
  sChannel.port1.close()
  expect(typeof (new SealedCC() as any).get).toBe("function")
})