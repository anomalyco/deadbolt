// Runs in the page's own JS world (content_scripts world: MAIN), before any
// page script, and answers navigator.credentials.create/get for passkeys from
// Deadbolt. Ported from Foyer (github.com/R44VC0RP/foyer,
// src/passkey-hook.ts, by Ryan Vogel), without its call reporting and FedCM.
//
// The request goes to the extension, which checks the frame by the origin the
// browser reports, asks the user in the toolbar popup or the inline menu, and
// has the daemon sign. Private keys never enter the browser. When Deadbolt has
// no passkey for the site, can't make one the site accepts, or the user
// prefers, the browser's own WebAuthn runs instead.
//
// The isolated content script offers this script one MessagePort at
// document_start (see content/passkeys.ts). This script is listed first in
// the manifest, so its capturing listener sees that offer before any page
// listener can, and keeps the first port only. Nothing secret crosses the
// port: requests are the page's own options, answers the credential the page
// asked for.

import { serializeCreate, serializeGet, snapshot } from "./passkey-options"

type Reply = { id: number; ok: boolean; result?: any; error?: { name?: string; message?: string } }

const marker = Symbol.for("deadbolt.passkeys")
const proto = (globalThis as any).CredentialsContainer?.prototype
const ERRORS = new Set(["NotAllowedError", "SecurityError", "InvalidStateError", "AbortError", "NotSupportedError", "TypeError"])

let port: MessagePort | null = null
let seq = 0
const waiting = new Map<number, { resolve: (v: any) => void; reject: (e: unknown) => void }>()
/** Takes back each autofill sign-in lent to the browser while Deadbolt was locked (see lend). */
const lent = new Set<() => void>()

window.addEventListener(
  "message",
  function accept(event) {
    if (!event.isTrusted || port || event.source !== window || event.data?.deadbolt !== "passkey-port" || !event.ports?.[0]) return
    event.stopImmediatePropagation()
    window.removeEventListener("message", accept, true)
    port = event.ports[0]
    port.onmessage = (m: MessageEvent<Reply & { op?: string }>) => {
      if (m.data?.op === "retry") return [...lent].forEach((take) => take())
      const w = waiting.get(m.data?.id)
      if (!w) return
      waiting.delete(m.data.id)
      if (m.data.ok) return w.resolve(m.data.result)
      const name = m.data.error?.name && ERRORS.has(m.data.error.name) ? m.data.error.name : "NotAllowedError"
      if (name === "TypeError") return w.reject(new TypeError(m.data.error?.message))
      w.reject(new DOMException(m.data.error?.message || "The operation either timed out or was not allowed.", name))
    }
    port.postMessage({ op: "ack" })
  },
  true,
)

/** The page's `credProps` ask, read safely: a getter that throws answers nothing, never fails a made passkey. */
function asksCredProps(options: any): boolean {
  try {
    return !!options.publicKey.extensions?.credProps
  } catch {
    return false
  }
}

function ask(op: "get" | "create" | "capabilities" | "signal", payload: unknown, signal?: AbortSignal): Promise<any> {
  const id = ++seq
  return new Promise((resolve, reject) => {
    // The page's signal is heard only while the call runs: a listener left on
    // it after the answer would pile up on a page that reuses one signal.
    let timer: ReturnType<typeof setTimeout> | undefined
    const abort = () => {
      clearTimeout(timer)
      signal?.removeEventListener("abort", abort)
      if (!waiting.delete(id)) return
      port?.postMessage({ id, op: "cancel" })
      reject(signal?.reason ?? new DOMException("The operation was aborted.", "AbortError"))
    }
    const settled = <T>(settle: (v: T) => void) => (v: T) => {
      clearTimeout(timer)
      signal?.removeEventListener("abort", abort)
      settle(v)
    }
    waiting.set(id, { resolve: settled(resolve), reject: settled(reject) })
    // A worker that doesn't wake in time leaves these to the browser: no
    // capabilities of Deadbolt's, and a signal the browser's own.
    if (op === "capabilities" || op === "signal") timer = setTimeout(() => {
      const pending = waiting.get(id)
      waiting.delete(id)
      pending?.resolve({ unanswered: true })
    }, 2000)
    port!.postMessage({ id, op, payload })
    signal?.addEventListener("abort", abort)
  })
}

// ---- Encoding -----------------------------------------------------------------

function fromB64url(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

// ---- Credential objects ---------------------------------------------------------

const define = (target: object, props: Record<string, unknown>) => {
  for (const [key, value] of Object.entries(props)) Object.defineProperty(target, key, { value, writable: typeof value === "function", enumerable: false, configurable: true })
  return target
}

/** Installs a hook on a shared global/constructor, skipping non-configurable properties instead of aborting later hooks. */
const tryDefine = (target: object, key: PropertyKey, value: unknown): boolean => {
  try {
    const desc = Object.getOwnPropertyDescriptor(target, key)
    if (desc && desc.configurable === false) return false
    Object.defineProperty(target, key, {
      value,
      writable: typeof value === "function",
      enumerable: desc ? desc.enumerable : false,
      configurable: true,
    })
    return true
  } catch {
    return false
  }
}

const TRANSPORTS = ["internal"]

function credential(kind: "create" | "get", r: any, credProps: boolean): PublicKeyCredential {
  const PKC = (globalThis as any).PublicKeyCredential
  const rawId = fromB64url(r.credentialId)
  const clientDataJSON = fromB64url(r.clientDataJSON)
  let response: object
  let json: Record<string, unknown>
  if (kind === "create") {
    const authenticatorData = fromB64url(r.authenticatorData)
    const publicKey = fromB64url(r.publicKey)
    response = Object.create((globalThis as any).AuthenticatorAttestationResponse?.prototype ?? Object.prototype)
    define(response, {
      clientDataJSON,
      attestationObject: fromB64url(r.attestationObject),
      getTransports: () => TRANSPORTS.slice(),
      getAuthenticatorData: () => authenticatorData.slice(0),
      getPublicKey: () => publicKey.slice(0),
      getPublicKeyAlgorithm: () => -7,
    })
    json = {
      clientDataJSON: r.clientDataJSON,
      attestationObject: r.attestationObject,
      authenticatorData: r.authenticatorData,
      publicKey: r.publicKey,
      publicKeyAlgorithm: -7,
      transports: TRANSPORTS.slice(),
    }
  } else {
    response = Object.create((globalThis as any).AuthenticatorAssertionResponse?.prototype ?? Object.prototype)
    define(response, {
      clientDataJSON,
      authenticatorData: fromB64url(r.authenticatorData),
      signature: fromB64url(r.signature),
      userHandle: r.userHandle ? fromB64url(r.userHandle) : null,
    })
    json = { clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, signature: r.signature, userHandle: r.userHandle ?? null }
  }
  // Every Deadbolt passkey is discoverable.
  const extensions = kind === "create" && credProps ? { credProps: { rk: true } } : {}
  const cred = Object.create(PKC?.prototype ?? Object.prototype)
  define(cred, {
    id: r.credentialId,
    rawId,
    type: "public-key",
    response,
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({ ...extensions }),
    toJSON: () => ({
      id: r.credentialId,
      rawId: r.credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: { ...extensions },
      response: json,
    }),
  })
  return cred
}

// ---- Hooks -------------------------------------------------------------------------

if (proto && !proto[marker]) {
  tryDefine(proto, marker, true)
  const PKC = (globalThis as any).PublicKeyCredential
  if (PKC) {
    const ready = async () => {
      if (!port || !window.isSecureContext) return false
      return await ask("capabilities", null).then(value => value?.ready === true, () => false)
    }
    for (const name of ["isUserVerifyingPlatformAuthenticatorAvailable", "isConditionalMediationAvailable"]) {
      const native = PKC[name]
      tryDefine(PKC, name, async () => await ready() || (typeof native === "function" ? await native.call(PKC) : false))
    }
    const capabilities = PKC.getClientCapabilities
    tryDefine(PKC, "getClientCapabilities", async () => {
      const native = typeof capabilities === "function" ? await capabilities.call(PKC) : {}
      if (!await ready()) return native
      return { ...native, conditionalGet: true, passkeyPlatformAuthenticator: true,
        userVerifyingPlatformAuthenticator: true, signalUnknownCredential: true,
        signalAllAcceptedCredentials: true, signalCurrentUserDetails: true,
        relatedOrigins: false }
    })
    for (const [name, kind] of [["signalUnknownCredential", "unknown"], ["signalAllAcceptedCredentials", "accepted"], ["signalCurrentUserDetails", "details"]]) {
      const native = PKC[name!]
      tryDefine(PKC, name!, async (options: any) => {
        if (!port || !window.isSecureContext) {
          if (typeof native === "function") return native.call(PKC, options)
          throw new DOMException("No passkey provider is available.", "NotSupportedError")
        }
        // Materialize only the dictionary's own members, once, before IPC.
        let accepted: unknown[] | undefined
        if (kind === "accepted") {
          const ids = options.allAcceptedCredentialIds
          if ((typeof ids !== "object" && typeof ids !== "function") || ids === null)
            throw new TypeError("allAcceptedCredentialIds must be a sequence.")
          accepted = Array.from(ids)
        }
        const payload = { kind, rpId: options.rpId,
          ...(kind === "unknown" ? { credentialId: options.credentialId } :
            kind === "accepted" ? { userId: options.userId, allAcceptedCredentialIds: accepted } :
              { userId: options.userId, name: options.name, displayName: options.displayName }) }
        const r = await ask("signal", payload)
        // Only the browser can judge an rpId Deadbolt didn't vouch for.
        if (r?.fallback && typeof native !== "function") throw new DOMException("This relying party ID isn't this site's.", "SecurityError")
        if (typeof native === "function") await native.call(PKC, payload)
      })
    }
  }
  const originalGet = proto.get
  const originalCreate = proto.create

  // The page's options are read first, lists into arrays (`snapshot`), and
  // the browser's own flow gets that copy, whichever way the call goes.
  const hook = (kind: "get" | "create", original: (options?: any) => Promise<unknown>, self: CredentialsContainer, given: any) => {
    const publicKey = given?.publicKey
    if (!publicKey || (typeof publicKey !== "object" && typeof publicKey !== "function")) return original.call(self, given)
    let options: any
    try {
      options = snapshot(kind, given, publicKey)
    } catch (err) {
      // An iterator that throws: the browser's own reading would too.
      return Promise.reject(err)
    }
    const native = () => original.call(self, options)
    if (!port || !window.isSecureContext) return native()
    let payload: unknown
    try {
      payload = kind === "get" ? serializeGet(options) : serializeCreate(options)
    } catch {
      return native()
    }
    if (options.signal?.aborted) return Promise.reject(options.signal.reason ?? new DOMException("The operation was aborted.", "AbortError"))
    return (async () => {
      for (;;) {
        const r = await ask(kind, payload, options.signal)
        if (!r?.fallback) return credential(kind, r, kind === "create" && asksCredProps(options))
        if (!r.later) return native()
        const back = await lend(original, self, options)
        if ("result" in back) return back.result
      }
    })()
  }

  /**
   * An autofill sign-in made while Deadbolt is locked: the browser's, as if
   * Deadbolt weren't here, but on a signal of this script's own that follows
   * the page's. When Deadbolt unlocks, the browser's call is ended (its
   * dropdown, drawn above any page, would cover Deadbolt's menu) and the
   * extension is asked again; the page's promise stays as it was. Left
   * locked, the browser's call runs to its own end.
   */
  const lend = async (original: (options?: any) => Promise<unknown>, self: CredentialsContainer, options: any): Promise<{ result: unknown } | { taken: true }> => {
    const page: AbortSignal | undefined = options.signal
    const own = new AbortController()
    const follow = () => own.abort(page?.reason)
    let taken = false
    const take = () => {
      taken = true
      own.abort()
    }
    page?.addEventListener("abort", follow)
    if (page?.aborted) follow()
    lent.add(take)
    try {
      return { result: await original.call(self, Object.create(options, { signal: { value: own.signal, enumerable: true } })) }
    } catch (err) {
      if (!taken || page?.aborted) throw err
      return { taken: true }
    } finally {
      lent.delete(take)
      page?.removeEventListener("abort", follow)
    }
  }

  const installMethod = (name: "get" | "create", original: (options?: any) => Promise<unknown>) => {
    if (typeof original !== "function") return
    const fn = function (this: CredentialsContainer, options?: any) {
      return hook(name, original, this, options)
    }
    if (!tryDefine(proto, name, fn)) {
      try { proto[name] = fn } catch {}
    }
  }

  installMethod("get", originalGet)
  installMethod("create", originalCreate)
}
