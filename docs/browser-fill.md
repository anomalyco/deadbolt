# deadbolt browser-fill

`deadbolt browser-fill` lets an agent ask Deadbolt to sign in to a site in your
own visible browser tab without ever learning a password, authenticator seed,
item title, or username.

```sh
deadbolt browser-fill \
  --origin https://app.example.com \
  --purpose "download Q4 statement" \
  --wait --json
```

```text
agent ── deadbolt browser-fill ──▶ daemon ── preflight ──▶ enrolled browser-host(s) ──▶ extension
                                     │                                                      │
                                     │◀───────────── candidates (ready / hidden / …) ───────┘
                                     │
                                     ├── ≥1 matching login & 1 ready tab?
                                     ├── Deadbolt confirmation card (login picker if 2+, + Touch ID)
                                     │
                                     └── go (winning browser, tab & documentId) ───────────▶ extension
                                     ◀──────────── status (submitted / needs_2fa / signed_in) ──┘
```

## Prerequisite: the native extension variant

Agent sign-ins (`browser-fill`, `browser-set-password`) reach a browser only
through the extension variant that talks to the daemon over native messaging.
The standalone published extension is a Deadbolt device of its own: it can
autofill in the tab, but its manifest has no `nativeMessaging` permission, so
it never connects to `deadbolt browser-host`, never enrolls a profile, and no
amount of focusing or reloading the tab changes that. With only the
standalone extension loaded, `deadbolt browser profiles` lists no connected
profile and agent actions refuse with `extension_asleep_reload_tab` — that
reason then means "no native extension is connected", not "the tab is
asleep".

To set up a browser profile for agent actions:

1. Build the native variant and load it unpacked (it replaces the standalone
   build in that profile; both share the pinned extension ID):

   ```sh
   cd extension && bun install && bun run build:native
   # load extension/dist-native unpacked in chrome://extensions
   ```

   To tell the variants apart, check the loaded extension's
   `manifest.json`: the native variant lists `nativeMessaging` in
   `permissions`, the standalone one does not.
2. Install the native host manifest if you haven't:
   `deadbolt browser install` (see `docs/autofill.md`, "Install").
3. Connect the profile once: with the vault unlocked, the extension menu and
   popup show "Connect this browser"; picking it asks for Touch ID or an
   approval card (see `docs/autofill.md`, "Enrolled profiles").
4. Verify with `deadbolt browser profiles`: the profile is listed as
   connected. Only then does `extension_asleep_reload_tab` mean what it says
   — an enrolled native extension whose MV3 service worker is asleep, which
   focusing or reloading the tab wakes.

## CLI & MCP surface

```sh
deadbolt [--vault <vault>] browser-fill \
  --origin <https://host[:port]> \
  [--item <title-or-id> | --match <query>] \
  --purpose <why> \
  [--wait] [--json]

deadbolt browser-fill-status <request-id> [--wait] [--json]
```

`deadbolt mcp` exposes the same value-free operations as
`deadbolt_browser_fill` and `deadbolt_browser_fill_status`.

- `--origin` must be a bare page origin (`https://host[:port]`, or `http://` on
  `localhost`, `127.0.0.1`, `*.localhost`, and `*.test`) with no path, query,
  fragment, or userinfo.
- `--item` optionally narrows by exact login title, item ID, or `>= 4`-character
  hex ID prefix among logins matching the site; `--match` optionally narrows
  among the site's logins by case-insensitive query words. When omitted (or when
  two or more logins still match), Deadbolt presents an interactive login picker
  right on the floating approval card while keeping the caller completely blind
  to candidate titles, usernames, vault names, and which login was chosen. To
  avoid false approval prompts, pre-card checks return value-free site and tab
  readiness reasons (`no_login`, `no_tab`, `tab_hidden`, `already_signed_in`,
  `sign_in_off`), never titles, usernames, or values.
- Without `--wait`, `browser-fill` returns as soon as the form is filled or
  submitted (`filled`, `submitted`, `needs_2fa`, `captcha`, `signed_in`, or
  `refused`). With `--wait`, it follows post-submit navigation and app-push
  approvals up to a final state.
- Exit codes: `0` when filled, submitted, signed in, or awaiting 2FA/CAPTCHA;
  `3` when Deadbolt is locked (`reason: "locked"`); `4` when denied on the
  confirmation card or Touch ID (`reason: "denied"`); `1` on any other refusal.

## Two-phase flow & approval boundary

1. **Unlock prompt (when locked) & login resolution:** if Deadbolt is locked
   while the computer's screen is unlocked, `DEADBOLT_NO_UI` is unset, and
   Deadbolt's desktop app (`deadbolt-ui`) is running or can be started, Deadbolt
   opens a floating `Unlock to sign in to <host>` card (revealing zero vault
   titles, usernames, or vault names) and waits up to 60 seconds for Touch ID,
   quick unlock, or passphrase entry before continuing automatically. When
   headless, `DEADBOLT_NO_UI=1`, or the OS screen is locked, it fails fast with
   `locked`. Once unlocked, the daemon resolves password logins for `origin`
   (scoped to `--vault` if given, optionally narrowed by `--item` or `--match`):
   zero matches refuse immediately with `no_login`; one match uses the
   single-row `Login` layout, and two or more matches (up to 64) populate the
   card's selectable login picker (title + muted username/vault subtitle, sent
   only to app-authenticated watchers).
2. **Awake browser check & preflight:** if no enrolled `deadbolt browser-host`
   is connected to `browser-watch`, the daemon waits up to 4 seconds and
   refuses with `extension_asleep_reload_tab` (focusing or reloading the tab
   wakes an enrolled native extension's MV3 service worker; if no profile
   has ever connected, see "Prerequisite: the native extension variant"
   above — reloading cannot fix a standalone-only install). Otherwise it broadcasts `BrowserLogin::Preflight`
   to every connected enrolled profile. Each extension probes non-incognito
   tabs whose top frame matches `origin` and reports up to 16 value-free
   `LoginCandidate` entries (`ready`, `hidden`, `signed_in`, `no_sign_in`).
   The daemon proceeds when **exactly one** visible tab across all browsers is
   `ready`, or — when none is currently visible — **exactly one** background
   tab is `hidden` on that sign-in surface (not a payment/confirmation screen).
3. **Single-use person approval:** the daemon raises a confirmation card in
   Deadbolt (`Allow: "Sign in"`, quoting `--purpose`, with an **Open tab**
   action sending `BrowserLogin::Focus` so you can bring the tab into view
   before deciding; when 2+ logins matched, you pick which login with `↑`/`↓`
   or click) and, when Touch ID is enabled for the store, requires Touch ID
   verification.
   - **Never auto-approved:** `auto_approve_vaults` in `config.toml` never
     applies to `browser-fill`, because signing in hands an authenticated
     browser session to the caller.
   - **Never leased:** even if `AllowSession` is sent on the wire, no 15-minute
     lease is stored or reused; every sign-in prompts anew.
   - **Denial cooldown:** denying the card refuses with `denied` and cools
     `browser-fill` for that origin down for 60 seconds so a caller cannot spam
     cards.
4. **Pinned execution (`go`) & lock cancellation:** `BrowserLogin::Go` goes
   only to the browser connection that reported the winning tab, carrying
   `(tab, documentId)` and the `<vault_id>:<item_id>` ref. Before filling, the
   extension verifies that the top frame is still on `origin` with the same
   `documentId`, automatically focuses the window and tab if it was in the
   background (waiting for `!document.hidden` and fresh form/visibility
   probes),
   "Offer to sign in" is enabled, `signInAllowed` holds for the login's saved
   URLs (including verified same-site and trusted-auth login frames such as
   `idmsa.apple.com` in App Store Connect and iCloud, pinned to the exact frame
   and origin with full ancestor visibility checks on each step), and the form
   is not a non-sign-in confirmation (initial fill pins the top `documentId` and
   `origin`; subsequent multi-step navigations stay site-scoped on the
   registrable domain). Locking Deadbolt
   cancels every open sign-in immediately (`BrowserLogin::Cancel`) and settles
   waiters to `refused` (`locked`).

## Second factors & non-sign-in guards

- **Authenticator TOTP:** when a login holds an `otp` seed and the site advances
  to an authenticator-app MFA step (`!delivered`), Deadbolt's `AuthFlow` fills
  and submits the current TOTP inside the browser without exposing it.
- **Delivered SMS / email / voice codes (`delivered_code`):** Deadbolt never
  writes a vault TOTP into an input asking for a texted, emailed, or called
  code (`heldCode` in `content/detect.ts`, `deliveredCode` in
  `content/chooser.ts`, and automatic fill guards in `content/inline/fill.ts`).
  The sign-in stops and settles immediately as `state: "needs_2fa"`,
  `reason: "delivered_code"` so the person or caller knows human entry is
  required without triggering auto-submitting wrong-code lockouts.
- **App-push approvals (`app_push`):** when the page waits for approval in
  another app (for example a bank or brokerage phone push), the extension
  reports `state: "needs_2fa"`, `reason: "app_push"` (non-final) and keeps
  watching for `SESSION_TTL_MS` (3 minutes). Once the push is approved and the
  tab lands on the signed-in app, the status transitions to `signed_in`.
- **Passkeys & CAPTCHAs:** WebAuthn / passkey prompts report `needs_2fa`
  (`passkey`); bot challenges report `captcha`.
- **Non-sign-in actions (`not_sign_in`):** payment, wire-transfer, deletion,
  and destructive re-authentication forms (`notSignIn` in
  `content/signin-submit.ts`) are classified as `no_sign_in` during preflight
  and refused as `not_sign_in` if reached mid-flow.

## Status reference

Every reply (`FillStatus`) contains only `{ request, state, reason? }`:

| `state` | `reason` | Final? | Meaning |
| --- | --- | --- | --- |
| `pending` | — | no | Finding the tab, awaiting approval, or filling. |
| `filled` | — | yes | Credentials filled without auto-submit. |
| `submitted` | — | no | Form submitted; waiting for post-submit outcome. |
| `signed_in` | — | yes | Outcome judge confirmed the tab is signed in. |
| `needs_2fa` | `app_push` | no | Waiting (up to 3 min) for approval in a phone/companion app; expires to `refused` (`expired`) if unapproved. |
| `needs_2fa` | `delivered_code` | yes | Site sent an SMS, email, or voice code; Deadbolt will not fill it. |
| `needs_2fa` | `passkey` | yes | Site requires a passkey or security key gesture. |
| `needs_2fa` | — | yes | Site asks for an authenticator code the login does not hold. |
| `captcha` | — | yes | Site presented a CAPTCHA or human verification check. |
| `refused` | `locked` | yes | Deadbolt is locked (headless / `DEADBOLT_NO_UI=1` / OS screen locked, unlock prompt dismissed or timed out, or locked mid-sign-in). |
| `refused` | `denied` | yes | Person denied the card / Touch ID (or 60 s denial cooldown active). |
| `refused` | `expired` | yes | Preflight, fill, or follow window timed out. |
| `refused` | `no_login` | yes | No password login matches the site (or `--vault` / `--item` / `--match`). |
| `refused` | `ambiguous_login` | yes | More than 64 logins match the site; narrow with `--item` or `--match` (2–64 matches present an on-card picker). |
| `refused` | `extension_asleep_reload_tab` | yes | No enrolled browser extension is awake; focus or reload the tab. If `deadbolt browser profiles` lists no connected profile, the native extension variant or enrollment is missing instead (see "Prerequisite" above). |
| `refused` | `no_tab` | yes | No open tab on `origin` shows a sign-in surface. |
| `refused` | `tab_hidden` | yes | Matching sign-in tab is inactive, minimized, or hidden. |
| `refused` | `ambiguous_tab` | yes | More than one visible tab on `origin` is ready to sign in. |
| `refused` | `already_signed_in` | yes | Tab on `origin` already shows an authenticated session. |
| `refused` | `origin_mismatch` | yes | Tab navigated away or changed document before/during sign-in. |
| `refused` | `not_sign_in` | yes | Form is a payment, transfer, or non-sign-in confirmation. |
| `refused` | `sign_in_off` | yes | Extension setting "Offer to sign in" is turned off. |
| `refused` | `failed` | yes | Fill or login check failed. |
