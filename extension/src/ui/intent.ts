import type { Account } from "../protocol"
import type { Row } from "../menu/rows"

export const verbs = {
  signIn: "Sign in",
  fill: "Fill only",
  fillCode: "Fill code",
  generate: "Generate",
  usePasskey: "Use passkey",
  provider: "Sign in",
  unlock: "Unlock",
} as const
export type Intent = keyof typeof verbs

/** Only the action owner knows which accounts are eligible on this page. */
export function intent(row: Row, eligible: ReadonlySet<string>, code = false): Intent {
  if ("provider" in row) return "provider"
  if ("passkey" in row) return "usePasskey"
  if ("generate" in row) return "generate"
  if ("unlock" in row) return "unlock"
  if ("account" in row) {
    if (eligible.has(row.account.ref)) return "signIn"
    if (code) return "fillCode"
  }
  return "fill"
}

export function displayIdentity(account: Account) {
  return account.username?.trim() || account.title.trim() || "Login"
}
