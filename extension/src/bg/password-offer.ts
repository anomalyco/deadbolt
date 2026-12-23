// No identifier on the reset form. A shared site's login is never an update
// target. When the account is ambiguous, offer a new entry, never guess.
import type { PasswordValue, Account } from "../protocol"
import type { VaultBackend } from "./backend"
import { siteOfUrl } from "./site"

type Source = { origin: string; site: string; tabSite: string; title: string; url: string }

export function resetOffer(host: VaultBackend, { origin, site, tabSite, title, url }: Source,
    secret: PasswordValue, accounts: Account[], matches?: string[]) {
  const own = accounts.filter(a => a.hasPassword &&
    a.urls.some(u => siteOfUrl(u.includes("://") ? u : `https://${u}`) === site))
  // A unique current-password match comes from the vault's origin-scoped
  // check. URLs in the list are display metadata and may be absent.
  // `matches` is passed when a current password was checked (or the lookup
  // failed): then anything but a unique match must never fall back to the
  // sole saved login, whose password was just shown not to be the current
  // one -- this may be another, unsaved account. Without a current
  // password (a reset link), the sole login saved for this site is the
  // one being reset.
  const match = matches === undefined
    ? own.length === 1 ? own[0] : undefined
    : matches.length === 1
      ? accounts.find(a => a.hasPassword && a.ref === matches[0])
      : undefined
  const entry = { title, url, username: "", ...secret }
  const asNew = {
    offer: { site: tabSite, username: tabSite, update: false },
    origin,
    save: () => host.send({ type: "save", origin, entry }),
  }
  // Only a generated secret has a no-identifier fallback.
  if (!match) return secret.generated ? asNew : undefined
  const username = match.username ?? ""
  return {
    offer: { site: tabSite, username: username || tabSite, update: true, saveNew: true },
    origin,
    fallback: asNew,
    save: () => host.send({ type: "save", origin, ref: match.ref, entry: { ...entry, username } }),
  }
}
