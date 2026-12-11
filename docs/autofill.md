# Browser & macOS AutoFill

Deadbolt fills and saves logins, passkeys, identities, and payment cards in
Chromium browsers (`extension/`) and on macOS via `DeadboltAutoFill.appex`
(`crates/app/autofill/`). The extension is a Deadbolt device of its own
([`docs/extension-device.md`](extension-device.md)): its background sends the
messages below to its own vault (`crates/ext-core`), which answers them with the
same checks `deadbolt browser-host` makes for the daemon. The native host
described below is no longer used by the shipped extension; it stays for the
fake-host e2e build and agent sign-ins until it's removed. For the native messaging wire
schema (`BROWSER_PROTOCOL_VERSION = 6`, `DAEMON_PROTOCOL_VERSION = 46`), see
[`docs/autofill-protocol.md`](autofill-protocol.md); for agent-triggered blind
browser sign-in (`deadbolt browser-fill`), see
[`docs/browser-fill.md`](browser-fill.md).

```text
web page ─ content script ─ extension ══ native messaging ══ deadbolt browser-host ── daemon
                                          (stdin/stdout)        (shape & rate limits)   (decides)
```

- **The daemon decides.** Domain matching, TOTP generation, password generation,
  constant-time credential checks, and passkey signing all live in the daemon
  (`crates/engine/src/autofill.rs`, `crates/core/src/site.rs`). Every request
  carries the browser-reported frame `origin`; nothing upstream can widen which
  site's items are returned.
- **The host is a pipe.** `deadbolt browser-host` (`crates/cli/src/browser/`)
  validates frame sizes, shapes, and token-bucket rate limits, maps messages to
  daemon commands, and forwards `watch` events as `changed` pushes.

## Install

```sh
deadbolt browser install                      # detected Chromium browsers
deadbolt browser install --browser brave      # chrome | brave | arc | edge | chromium | helium | all
deadbolt browser install --extension-dir ~/deadbolt-extension
deadbolt browser uninstall
```

`install` writes `anomaly.deadbolt.browser.json` into each browser's
`NativeMessagingHosts` directory pointing `path` directly at the `deadbolt`
binary (when invoked with a single `chrome-extension://<id>/` argument,
`deadbolt` runs `browser-host`). `extension/manifest-key.txt` pins the unpacked
extension ID `jhocodkhpifjndffenppfmdkmiolngal`, enforced in both
`allowed_origins` and `browser-host`. For local development, build with
`cd extension && bun install && bun run build` and load `extension/dist`
unpacked in `chrome://extensions`.

## Enrolled profiles

A browser profile gets nothing from the vault until you connect it once.
The extension makes a 32-byte install secret the first time it runs and keeps
it in that profile's `chrome.storage.local` (`extension/src/bg/profile.ts`);
`hello` sends it, and the host carries it on every daemon request it makes
for that connection (`Request.profile`). The daemon keeps only a keyed BLAKE3
hash of each approved secret in this device's sealed local state
(`cli/browser-profiles`, at most 64, newest first) and refuses
`not-enrolled` to a browser host whose profile isn't on that list
(`crates/cli/src/daemon/browser.rs`). Status, Touch ID unlock, watching,
opening the app, and enrolling stay open, so the menu still works.

- **Connecting:** unlocked, an unenrolled profile's `hello` answers `locked`
  with `enroll: true`, and the menu and popup show "Connect this browser".
  Picking it sends `unlock-prompt`, which asks the daemon to enroll: Touch ID
  when it's on for this store, otherwise an approval card in the Deadbolt app
  (any refusal blocks enrolling any profile for a minute, so a script can't
  re-ask with a fresh secret). An existing install connects with one click:
  one prompt if the vault is unlocked, or a Touch ID unlock followed by the
  connect prompt if it's locked. The card says what connecting does and
  offers only Connect or Deny, never a 15-minute lease.
- **Before hello:** the host refuses (`not_enrolled`) every request that
  reaches the vault until the extension's hello names its profile, so a
  modified extension that names none gets nothing, whichever browser runs
  it.
- **What it stops:** a script that starts a browser on a fresh profile with
  the extension loaded (`--load-extension`) can't list or fill your logins,
  because its profile has a new secret that you never approved. It doesn't
  stop a process running as you that reads the profile's own files (`docs/design.md`,
  "Callers").
- **Managing:** `deadbolt browser profiles [--json]` lists the connected
  profiles by id (the hash, never the secret) and label; `deadbolt browser
  forget <id-prefix>` disconnects one.
- **Who is held to it:** a caller that presents a profile is always held to
  it, and on macOS a browser host the daemon verifies by its code signature
  is held to one even if it presents none. Any caller may ask to enroll (the
  daemon can't verify browsers it doesn't list, such as Chrome Canary); the
  card names who asks.
- **Known limits:** with `unlock_method = "device-session"`, an unenrolled
  browser's `unlock-prompt` can unlock a locked vault with no prompt, as any
  process running as you can; enrollment can't be checked until the sealed
  state is open.

## Which logins a page gets

- **Eligible origins:** `https://` origins, plus `http://` on `localhost`,
  `127.0.0.1`, `*.localhost`, and `*.test`. Sandboxed/opaque frames (`"null"`),
  `file:`, `data:`, extension pages, and incognito tabs get nothing.
- **Site boundary:** the registrable domain under the Public Suffix List,
  including private suffixes (`psl` crate: `gist.github.com` -> `github.com`,
  while `alice.github.io` != `bob.github.io`). Bare public suffixes match
  nothing.
- **URL matching & ranking:** WHATWG host parsing (`url` crate, punycode IDNs).
  All `url`-typed fields on a login participate across all unlocked vaults,
  addressed as `<vault_id>:<item_id>`. Matches rank by URL closeness (exact
  origin, host, subdomain/sibling, site), then `favorite`, device recency,
  title, and username.
- **Shared accounts:** Apple's bundled credential groups also match for listing
  and filling, supplemented by `apple.com` ↔ `icloud.com`. Password health uses
  the same groups. Shared matches never grant cross-site saves or updates,
  passkey access, or permission to embed a login frame.

## Inline menu, universal sign-in, and provider accounts

- **One guarded surface (`extension/src/content/inline.ts`).** Focusing a login,
  card, or identity field after a user gesture opens an extension iframe inside
  a closed shadow root in the top layer (using a randomized custom-element tag
  and `:popover-open` guards). When Deadbolt is locked, the menu offers
  **Unlock Deadbolt** (`unlock-prompt`): quick unlock (Touch ID or With this
  Mac) unlocks directly via the daemon when ready, and otherwise `deadbolt app` brings Deadbolt's own window
  forward so vault passphrases are never typed into web pages.
- **Visibility & anti-clickjacking checks.** A menu pick requires `>= 500 ms` of
  unobscured, unmoved `IntersectionObserver` v2 (`trackVisibility`) dwell before
  the press, plus a fresh `400 ms` post-press confirmation, `currentCSSZoom`
  compensation and device-pixel width checks, mutation/placement generation
  latches, and per-field hit-test and CSS filter/clip checks right before write.
  `⏎` picks only after the user explicitly entered the menu with `↓` or a
  verified press.
- **Frames (`extension/src/bg/frames.ts`).** Login fields require every ancestor
  to share their site, with one directional exception: `https://idmsa.apple.com`
  inside `https://icloud.com` or `https://www.icloud.com`, all on the default
  HTTPS port (`loginFrameTop`). Every ancestor is checked; third-party or
  sandboxed intermediates still block filling. Identity fields keep their
  same-site restriction and passkey ceremonies their same-origin restriction.
  The menu renders in the top document, while the credential request and fill
  use the login frame's origin and exact document. Visibility is checked through
  every iframe before requesting values and again before delivery. Verified
  same-site and trusted-auth login frames (`framedSignInTop`) may auto-submit
  when `signInAllowed` matches (pinned to the exact frame and origin, with
  non-provider cross-origin same-site embeds requiring saved URLs for both
  frame and top origins); otherwise the flow stays fills-only and follows the
  user's Continue.
  Submitted credentials keep the widget's credential site and origin for
  checks, saves, username narrowing and learned flows, separately from the
  verified top-page site for navigation, Never, save offers and rate limiting.
  Thus an Apple widget can settle and offer a save on iCloud without granting
  it permission to update an iCloud-only login: the engine's `find_owned`
  check still requires ownership by the credential site.
- **Taught forms (`save-recipe`).** Invoking `⌘⇧L` (`Ctrl+Shift+L`) or the
  context menu's "Fill with Deadbolt" and picking a login saves a value-free
  `autofill-recipe` (`<= 512` bytes) on that login for its exact origin and path
  shape (`extension/src/content/recipe.ts`).
- **Sign-in sessions & universal sign-in.** Picking an account starts a tab- and
  site-bound session for multi-step flows (username -> password -> authenticator
  TOTP; SMS/email delivery-code prompts and security questions are never
  filled). With **Offer to sign in** enabled (default on), a guarded pick from
  the top-right corner offer, inline menu, or popup fills and submits verified
  sign-in steps (`extension/src/content/signin-submit.ts`: at most 4 submits,
  20 s step window, blocked on re-auth/destructive headings, CAPTCHAs, errors,
  or non-same-origin targets). The corner offer lists every login up front:
  one row, or two rows' room for two or more, scrolling inside past the
  second (`LISTED_HEIGHT` in `extension/src/menu/corner.ts`), so a page that
  measures the frame learns only whether there is more than one login, never
  how many. While the vault is locked it offers "Unlock Deadbolt" instead, once
  per site, on a signed-out sign-in page, including one whose only sign-in is a
  verified login frame (App Store Connect's).

### Your provider accounts

Logins can store `sign-in-with` (provider ID such as `google`, `apple`,
`github`, `microsoft`, …) and `sign-in-account` (linked provider login ID).
When a page shows a known provider button, the corner offer can also offer
provider logins saved at that provider's exact HTTPS host (`savedAtProvider` in
`extension/src/signin.ts`).

Picking a linked or provider account runs a bounded provider chain
(`extension/src/bg/provider-chain.ts`, max 2 minutes / 8 actions, initial tab +
at most one popup): `webNavigation` verifies committed URLs on known provider
sign-in paths (`isSignInPage`) whose return parameters resolve back to the
site (`returnsTo`). **Deadbolt never clicks OAuth consent / "Allow" screens** —
new access, SMS/phone prompts, CAPTCHAs, and unknown screens hand off untouched
(and unlinked provider picks pause at the account chooser for the user's click).
After confirmed sign-in back on the site, Deadbolt links the site via `save`
with `signIn`.

## Saving, password generation, and site icons

- **Save offers (`extension/src/bg/save.ts`, `extension/src/content/outcome.ts`).**
  Trusted submits hold HMAC-verified user-typed credentials in service-worker
  memory (up to 3 minutes; wiped on lock or cross-site navigation) and run
  `check` only after the outcome judge sees sign-in succeed. To bound password
  oracles, unsolicited in-page corner offers are capped at **one check per
  registrable domain per 10 minutes**; additional offers badge the toolbar icon.
  Sites opted out via "Never for this site" stay in `neverSave`; fields marked
  `data-1p-ignore`, `data-lpignore="true"`, `data-bwignore`, or
  `data-deadbolt-ignore` are ignored.
- **Generated passwords.** Sign-up and change-password fields offer a strong
  generated password when field rules permit `>= 60` bits (`generate-check`),
  honoring vendored Apple `password-rules.json` quirks and safe `pattern`
  subsets without executing page regexes.
- **Site icons (`extension/src/bg/site-icons.ts`, `extension/src/ui/svg-safe.ts`).**
  Zero network requests are ever made for icons. Sources resolve locally in
  order: (1) cached same-origin SVG read `only-if-cached` after a fill or
  sign-in and rebuilt through an allowlist SVG sanitizer into a `blob:` `<img>`,
  (2) a bundled 511-domain Simple Icons subset, (3) Chrome's local `_favicon/`
  cache, or (4) a letter tile. With "Site icons in the fill menu" off (the
  default), the menu still shows (2), the bundled mark of a known brand, and
  never (1) or (3).

## Passkeys

Passkeys sync as `passkey` items (`rp-id`, `credential-id`, `user-handle`,
`private-key`, `username`, `display-name`, `created`). Private P-256 keys never
cross into browser JavaScript or Swift (`crates/core/src/webauthn.rs`, `crates/engine/src/passkeys.rs`).

- **Ceremony rules:** ES256 (COSE `-7`), `none` attestation, fixed AAGUID, sign
  counter `0` with `BE` and `BS` set, and daemon-built `clientDataJSON` from
  `sender.origin`. Requires every ancestor frame to share the frame's exact
  origin and `Permissions-Policy` allowance; unsupported algorithms or
  extensions (`prf`, `largeBlob`, enforced `credProtect`) and requests for
  `direct` or `enterprise` attestation fall back to the
  browser's native WebAuthn UI.
- **User verification (`UV`):** set only when verified by Touch ID or (when
  Touch ID is unavailable and `userVerification` is `"required"`) by checking
  the vault passphrase in the extension prompt against the daemon's rate-limited
  KDF backoff.
- **Conditional mediation:** where Deadbolt has logins or passkeys for a site,
  it holds `mediation: "conditional"` requests so passkeys appear alongside
  logins in Deadbolt's inline menu without browser dropdown overlap. The
  browser draws its dropdown (other providers' passkeys) in its own window,
  above anything a page or extension can show, so holding the request is the
  only way to keep it off the menu. A login frame on another origin (same
  site, or Apple's sign-in embed in iCloud) and a request asking for
  extension outputs Deadbolt doesn't make are held for the logins alone, with
  no Deadbolt passkey offered.
- **Locked, then unlocked:** while Deadbolt is locked or not running it has no
  menu, so a conditional request goes to the browser and its dropdown works
  as if Deadbolt weren't installed. The page hook keeps that browser request
  on an `AbortSignal` of its own (following the page's). At the unlock the
  background tells the documents it lent from (remembered in session storage,
  past a worker restart); each hook ends the browser's request and asks the
  extension again, which now holds it or hands it straight back. The page's
  promise never settles in between. Nothing is taken back while Deadbolt
  stays locked, and a held request whose worker stopped is asked again rather
  than dropped to the browser.

### Browser prompts and WebAuthn Level 3

Modal ceremonies first open a top-centre extension frame inside the existing
closed-shadow, top-layer surface. It retains the menu's 500 ms visibility/position
dwell, fresh visibility confirmation, painted-scale check, token/document
binding, and trusted input gate. Pressing ↓ on the page enters the prompt;
programmatic focus alone never authorizes a keyboard choice. Escape cancels.
Hidden tabs, fullscreen, page dialogs, undersized viewports, lost surfaces, and
loading failures use the toolbar popup. Both surfaces answer one ceremony;
choosing in either retires the other. Passphrase checks retain the five-minute
native ceremony deadline.

The static availability queries combine native support with an unlocked
Deadbolt provider. `getClientCapabilities()` preserves native capabilities,
advertises conditional get and the three Signal APIs, and does not claim
related-origin support. These queries have a bounded extension wait.
Credential data properties are non-enumerable and read-only; methods,
including `toJSON`, are writable for sites that wrap them.

Browser protocol 4 carries `signalUnknownCredential`,
`signalAllAcceptedCredentials`, and `signalCurrentUserDetails`. The extension
validates the browser-reported origin, RP ID, canonical base64url and input
bounds before replying; it never waits for credential lookup or mutation.
Signals therefore disclose no credential presence through their result.
The native host rechecks the RP and uses existing daemon commands (protocol 38).

New credentials are stored atomically with `unconfirmed=1`. Resolving
`create()` proves delivery, not acceptance by the RP, so it does not clear
that marker. The first successful assertion or an accepted-credentials signal
clears it. Unknown credentials get `rp-unknown=1`, including previously
confirmed credentials; signals never delete a private key. Accepted lists and
user-detail updates match both RP ID and user handle. These are advisory
metadata fields; a dedicated vault-list badge is not implemented here.

Bitwarden JSON imports map valid ES256/P-256 `fido2Credentials` into separate
passkey items, retaining the login. UUID and `b64.` credential IDs normalize to
base64url; reimports deduplicate by RP ID and credential ID. Unsupported key
types and malformed key material are counted in the import report.

## Forms

`extension/src/content/forms.ts` maps visible checkout and profile controls to
`identity` and `card` items using HTML `autocomplete` tokens, multilingual
labels, and control shapes (`extension/src/content/transform.ts`,
`address.ts`, `combobox.ts`). Listing (`forms`) sends no secret values; filling
(`fill-form`) requests only approved fields, requires Touch ID (when enabled)
before releasing `card.number` or `card.cvv`, and never overwrites user-typed
fields. Form saves (`save-form`) never capture or store `cvv` and never overwrite
an existing card's `number`.

### Frames and payment providers

Identities fill only in the top page and same-site frames. Payment cards also
fill into cross-origin HTTPS iframes on an HTTPS top page when the frame host
matches the exact PCI provider allowlist in `extension/src/payments.ts`:

| Provider | Allowed HTTPS card frame hosts |
| --- | --- |
| Stripe | `js.stripe.com` |
| Braintree | `assets.braintreegateway.com` |
| PayPal | `www.paypal.com` (paths under `/smart/card-field` only) |
| Adyen | `checkoutshopper-live.adyen.com`, `checkoutshopper-test.adyen.com`, `checkoutshopper-live-<region>.adyen.com` |
| Checkout.com | `js.checkout.com` |
| Square | `web.squarecdn.com`, `sandbox.web.squarecdn.com`, `pci-connect.squareup.com` |
| Shopify | `checkout.pci.shopifyinc.com` |

Each pick fills either the merchant's own site or a single payment provider's
frames, never both at once, naming both in the menu header (`Into Stripe on
shop.com`).

### Toolbar popup

The toolbar popup also lists saved payment cards (on every autofillable page,
with 1-click **Number**, **Expiry**, and **CVV** copy buttons and **Fill** when card
fields are detected) and addresses when address fields are detected. On checkout
pages without a login form, Cards and Addresses appear first. Popup **Fill**
follows the same single-party and visibility rules as inline picks; card copy
uses `copy-card` so the native host writes directly to the system's concealed
pasteboard and auto-clears after `clipboard_clear_secs` (surviving Touch ID
closing the popup; passwords are still never copied).

## Recording a site

When detector rules miss a form, **Record this tab** in the popup's Settings (or `⌥⇧R` /
`Alt+Shift+D`) logs value-free DOM snapshots and interaction timelines to
`~/.local/state/deadbolt/learn/<session>.jsonl` via `learn`
(`extension/src/content/learn.ts`, summarized by `extension/corpus/learned.ts`).
Typed text, emails, digit runs, keypad coordinates, and dynamic URL segments are
scrubbed via salted hashes before leaving the frame; password boxes record no
length or character timing. While recording, Deadbolt suppresses autofill UI on
that tab.

## macOS AutoFill

`DeadboltAutoFill.appex` (`crates/app/autofill/*.swift`, linked through
`crates/ffi`) talks to `crates/cli/src/daemon/macos_autofill.rs` over a `0600`
Unix socket in the Team-ID App Group container, syncing secret-free credential
metadata into `ASCredentialIdentityStore` and serving system AutoFill and
passkey requests without opening vault files in the extension process. Not yet
bundled in public releases.

On macOS 14+, the extension lists and completes passkey assertions and
registrations using the system-provided client-data hash, allowed/excluded
credential IDs and UV preference. The daemon performs key generation, signing,
RP checks and verification; Swift receives only public credential responses.
Silent requests that require unlock or verification return
`userInteractionRequired`. On macOS 15+, OTP identities and requests are also
supported. The identity store contains password lookup metadata, public passkey
IDs/user handles and OTP labels, never passwords, private keys or OTP seeds.
The identity-cache version changes so existing installations repopulate it.

## Threat model & current limits

- **Same-user local processes** have the same access while unlocked as CLI
  callers (`docs/design.md`, "Callers"); lock the vault when away. While locked,
  every host request except `hello`, `generate-check`, `learn*`,
  `unlock-prompt`, and `open-app` fails with `locked`. A profile you haven't
  connected gets `not_enrolled` for the same requests ("Enrolled profiles").
- **Untrusted web pages** cannot reach `browser-host`, forge `sender.origin`, or
  read closed shadow-root iframes. Visibility sampling (`<= 100 ms` cadence),
  same-site frame restrictions, and the 1-per-10-minute corner-offer budget cap
  clickjacking and password-check side channels.
- **Idle lock:** `fill`, `fill-form`, `copy-card`, `generate`, `save`,
  `save-form`, `save-recipe`, and passkey ceremonies count as vault activity;
  passive `hello`, `list`, `forms`, `check`, and `passkey-list` queries do not.
- **Current limits:** Chromium unpacked extension only (Firefox, Chrome Web
  Store listing, and released Safari/macOS AutoFill are not shipped yet); ES256
  passkeys without `prf`/`largeBlob` or CXF import/export; new browser saves go
  to the default vault.

Prior art: parts of DOM detection, Shadow DOM traversal, frame targeting, and
the WebAuthn `MessagePort` hook were adapted from Ryan Vogel's
[Foyer](https://github.com/R44VC0RP/foyer) (noted in file headers and
`extension/README.md`), with all secret storage, matching, and passkey signing
moved into the Deadbolt daemon.
