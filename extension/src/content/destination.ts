/** Value-free constraints that must survive an approval or controlled remount. */
export const inputShape = (el: HTMLInputElement) => JSON.stringify([
  el.id, el.name, el.type, el.autocomplete, el.minLength, el.maxLength, el.getAttribute("pattern"), el.getAttribute("passwordrules"),
])

/** The effective form action and every submit override, including external
 * form= buttons. Empty actions use the document URL, relative ones the base.
 * With `sameOrigin` (default, for password setting), a foreign destination is
 * refused; otherwise any credential-free HTTP(S) destination is pinned verbatim
 * so user-picked cross-origin login forms still fill while post-approval
 * mutations are refused. */
export function destination(form: HTMLFormElement | null, sameOrigin = true): string | null {
  if (!form) return location.origin
  const resolve = (raw: string | null) => {
    const url = new URL(raw || location.href, document.baseURI)
    if (url.username || url.password) return null
    if (sameOrigin) return url.protocol === location.protocol && url.origin === location.origin ? url.href : null
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null
  }
  try {
    const action = resolve(Element.prototype.getAttribute.call(form, "action"))
    if (!action) return null
    const actions = [action]
    const root = form.getRootNode() as Document | ShadowRoot
    for (const button of root.querySelectorAll<HTMLButtonElement | HTMLInputElement>("button[formaction], input[formaction]")) {
      if (button.form !== form) continue
      const override = resolve(button.getAttribute("formaction"))
      if (!override) return null
      actions.push(override)
    }
    return JSON.stringify(actions)
  } catch {
    return null
  }
}
