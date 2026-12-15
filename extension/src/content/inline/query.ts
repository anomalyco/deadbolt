import { GENERATE_KINDS, IDENTIFIER_ROLES, MENU_ROLES, type QueryReply } from "../../messages"
import type { PageState } from "../inline"
import { asksNewPassword, type Field, type FormControl } from "../detect"
import { offScreen, onScreen } from "../formfill"
import { sectionFields, type FormField } from "../forms"
import { fillable, ownValue, visibleBox } from "../fill"
import { fieldRules } from "../generate"
import { pageAccount, send } from "./dom"

/** Take one snapshot, after earlier lookups drain. Never carry field text in the queue. */
export async function queryField(state: PageState, el: FormControl, field: Field | undefined, isTop: boolean, explicit: boolean, again: boolean, force: boolean) {
  if (!field || !(el instanceof HTMLInputElement)) {
    const f = state.formFields().find((x) => x.el === el)
    if (!f) return
    const box = isTop ? undefined : fillable(el) ? visibleBox(el) : null
    if (box === null) return
    // What the menu says an identity fills: the fields on screen, and in the top page those of the same form it scrolls to (see offScreen).
    const fillsNow = (x: FormField) => f.kind !== "identity" || x.el === el || onScreen(x.el) || (isTop && offScreen(x.el, el))
    const roles = [...new Set(sectionFields(state.formFields(), f.section, f.kind).filter(fillsNow).map((x) => x.role))]
    return send<QueryReply>({ type: "db:forms-query", kind: f.kind, form: state.formsForm(), section: f.section, roles, explicit, ...(box ? { box } : {}) })
  }
  const t = field
  if (!MENU_ROLES.includes(t.role)) return
  const kind = state.kind()
  const generating = t.role === "new-password"
  if (generating && !(kind && GENERATE_KINDS.includes(kind))) return
  if (generating && state.targets().some(f => f.role === "new-password" && f.el.value)) return
  // In a frame, the background opens the menu in the top page, under where the field shows (see Autofill.query).
  const at = isTop ? undefined : fillable(el) ? visibleBox(el) : null
  if (at === null) return
  const roles = [...new Set(state.targets().map((x) => x.role))]
  // On a later step's field, the username the form holds: the menu narrows
  // to the login it names, or stays away when it names none (see Autofill.query).
  // Only a username the user typed (or Deadbolt filled) counts: one the
  // page put there itself mustn't decide whether a menu shows.
  const later = t.role === "password" || t.role === "otp"
  const box = later ? state.targets().find((x) => IDENTIFIER_ROLES.includes(x.role))?.el : undefined
  const named = box ? ownValue(box, box.value)?.slice(0, 500) : undefined
  // On a provider's own password step (accounts.google.com), the account
  // it shows narrows the menu too; the background checks the host again
  // and never hides the menu for it.
  const onPage = later && !named ? pageAccount(el, box) : undefined
  // A pattern outside what generate.ts reads, or lengths that can't meet: no generated password.
  const rules = generating ? fieldRules(state.targets()) : isTop && again && t.role === "password" && kind === "login" && state.targets().filter((x) => x.role === "password").length === 1 ? (fieldRules(state.targets(), "password") ?? undefined) : undefined
  return (
    rules === null
      ? null
      : await send<QueryReply>({ type: "db:query", roles, focused: t.role, form: state.form(), kind, rules, explicit, again, ...(force ? { force } : {}), ...(named ? { identifier: named } : {}), ...(onPage ? { pageAccount: onPage } : {}), ...(at ? { box: at } : {}), ...(asksNewPassword(state.targets()) ? { asksNew: true } : {}), ...(state.teaching?.() ? { teach: true } : {}) })
  )
}
