// This browser profile's install secret: 32 random bytes made once and kept
// in chrome.storage.local, which every hello sends to the host. The daemon
// serves vault data only to a profile the person approved (Touch ID, or
// Deadbolt's approval card), so a browser started on a fresh profile with
// this extension loaded into it gets nothing until they do. It's this
// profile's own data: never synced, gone with the profile.

const KEY = "deadboltProfile"
const SECRET = /^[0-9a-f]{64}$/

let made: Promise<string> | null = null
let known: string | undefined

/** The secret, made and kept the first time it's asked for; at once (no promise) once known. */
export function installSecret(): string | Promise<string> {
  if (known) return known
  made ??= load().then(
    (secret) => (known = secret),
    (err) => {
      made = null
      throw err
    },
  )
  return made
}

async function load(): Promise<string> {
  const got = (await chrome.storage.local.get(KEY)) as Record<string, unknown>
  const kept = got[KEY]
  if (typeof kept === "string" && SECRET.test(kept)) return kept
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  const secret = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
  await chrome.storage.local.set({ [KEY]: secret })
  return secret
}
