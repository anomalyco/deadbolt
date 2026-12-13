// The picker snapshot describes what can be offered. A pick still has to
// match the current page and the current sign-in preference.
import type { FieldRole, MenuPasskey, PickReply, SurfaceKind } from "../../messages"
import type { Account, FieldRules } from "../../protocol"
import type { FrameTarget } from "../frames"

export interface MenuToken extends FrameTarget {
  /**
   * For a field in a frame below (see loginFrameTop): the top page, where the
   * menu is. The token itself names the frame, the only one it fills.
   */
  owner?: FrameTarget
  roles: FieldRole[]
  focused: FieldRole
  /** The form snapshot the menu opened on. */
  form: number
  /** A login form, as the content script took it: only a pick on one may sign in (see signsIn). */
  kind?: "login"
  /** Its password box asks for a new password by autocomplete: no pick on it signs in. */
  asksNew?: boolean
  createdAt: number
  /** The menu document that first loaded the token; only it may use it after. */
  menuDocumentId?: string
  /** On a sign-up/change-password box (or an explicit empty top-frame password box): generator rules. */
  generate?: FieldRules
  source?: { url: string; title: string; kind: SurfaceKind }
  /** Which field role a generator token fills (defaults to "new-password"). */
  generateRole?: "new-password" | "password"
  /** Validated password-box rules held across a locked menu opened with `again`. */
  fallbackRules?: FieldRules
  fallbackCheck?: Promise<boolean>
  /** Only these logins: the one the form's username names (see query). */
  only?: string[]
  /** A pill showing that a session's step filled, not a menu: it picks nothing. */
  notice?: { label: string; title: string }
  /** Picked: the menu folds into its pill and resizes it to say how the fill went, but answers nothing more. */
  picked?: boolean
  /** On fields the user asked to fill by hand: a pick teaches Deadbolt the form (bg/recipes.ts). */
  teach?: true
}

/** The login forms each tab's frames last reported. Filling from the popup needs one. */
export interface PageReport extends FrameTarget {
  kind: SurfaceKind | null
  roles: FieldRole[]
  form: number
  asksNew: boolean
}

/** Passkeys a waiting autofill sign-in offers in the inline menu (see bg/passkeys.ts). */
export interface MenuPasskeys {
  menuPasskeys(target: FrameTarget, focused: FieldRole): MenuPasskey[]
  /** Null when `ref` isn't one of them. */
  menuPick(target: FrameTarget, ref: string): Promise<PickReply | null>
}

export async function signInRefs(accounts: Account[], allowed: (account: Account) => Promise<boolean>): Promise<string[]> {
  const eligible = await Promise.all(accounts.map(a => (!a.signIn || a.hasPassword) && allowed(a)))
  return accounts.filter((_, i) => eligible[i]).map(a => a.ref)
}

export function changedIntent(): PickReply {
  return { ok: false, message: "Sign-in changed. Reopen the menu and choose again." }
}
