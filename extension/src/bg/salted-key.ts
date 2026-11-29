// A hash under a salt kept in extension storage: what this extension keeps
// by site, login or host lists none of them by name, and a stored key can't
// be checked against a guessed name without the salt.

import { toHex } from "../hex"

/** Where the salt lives, and how many bytes of the digest are kept. */
export interface Salt {
  /** `session`: forgotten when the browser closes; `local`: kept with the install. */
  area: "local" | "session"
  /** The storage key the salt is kept under. */
  saltKey: string
  /** Bytes of the SHA-256 digest kept: 32 when omitted. */
  bytes?: number
}

/** A hasher for `salt`: SHA-256 of the salt and `text`, as hex. */
export function saltedKey({ area, saltKey, bytes = 32 }: Salt): (text: string) => Promise<string> {
  let salting: Promise<string> | undefined
  const salt = (): Promise<string> => {
    salting ??= (async () => {
      const stored = (await chrome.storage[area].get(saltKey))[saltKey]
      if (typeof stored === "string" && stored) return stored
      const made = toHex(crypto.getRandomValues(new Uint8Array(16)))
      await chrome.storage[area].set({ [saltKey]: made })
      return made
    })()
    salting.catch(() => (salting = undefined))
    return salting
  }
  return async (text) => {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${await salt()}\n${text}`))
    return toHex(new Uint8Array(digest), bytes)
  }
}
