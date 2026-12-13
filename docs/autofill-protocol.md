# Browser autofill — native messaging protocol

Wire reference for the native messaging channel between the Chromium MV3
extension (`extension/`) and `deadbolt browser-host` (`crates/cli/src/browser/`).
See [`docs/autofill.md`](autofill.md) for architecture, autofill behavior, and
threat model.

## Schema & versions

- **Source of truth:** `deadbolt_proto::browser` (`crates/proto/src/browser.rs`).
  `bun run gen:proto` generates `extension/src/gen/proto.ts`; CI fails on drift.
- **Browser protocol version:** `BROWSER_PROTOCOL_VERSION = 6`
  (`crates/proto/src/lib.rs`), returned as `"protocol": 6` in `hello`.
- **Daemon control protocol version:** `DAEMON_PROTOCOL_VERSION = 46`
  (`crates/proto/src/lib.rs`), spoken between `deadbolt browser-host` and
  `deadbolt daemon` over `daemon.sock`.

## Framing, ordering, and limits

- **Host name:** `anomaly.deadbolt.browser` (`chrome.runtime.connectNative`),
  restricted by `allowed_origins` and checked again in `browser::host::run`
  against `chrome-extension://jhocodkhpifjndffenppfmdkmiolngal/`.
- **Frames:** native-endian `u32` byte length followed by UTF-8 JSON on
  `stdin`/`stdout`. Unknown JSON fields are ignored; optional reply fields are
  omitted when empty.
- **Size limits:** `MAX_REQUEST = 64 KiB` (larger frames are drained and
  answered with `error` `bad_request` and `"id": null` without closing the
  stream); `MAX_REPLY = 1 MiB`.
- **Request IDs:** every request carries `id` (number or string `<= 200` bytes),
  echoed on its reply. Missing or invalid `id` returns `bad_request` with
  `"id": null`.
- **Ordering & queue:** serial queue cap `QUEUED = 64` (overflow returns
  `rate_limited`). Requests are answered in order except `passkey-create` and
  `passkey-get` (up to 4 concurrent ceremonies awaiting Touch ID / user
  presence) and `passkey-cancel` (answered immediately). `changed` events are
  pushed without `id` whenever daemon state changes. The host exits on `stdin`
  or `stdout` EOF, cancelling any pending ceremony.

### Per-connection token-bucket rate limits

| Bucket | Messages | Burst | Refill |
| --- | --- | --- | --- |
| `checks` | `check`, `generate-check`, `save-recipe` | 20 | 1 / 1 s |
| `fills` | `fill`, `generate`, `save`, `fill-form`, `copy-card`, `save-form` | 60 | 1 / 250 ms |
| `passkey_lists` | `passkey-list` | 20 | 1 / 250 ms |
| `ceremonies` | `passkey-create`, `passkey-get` (max 4 in flight) | 10 | 1 / 1 s |
| `learns` | `learn`, `learn-read` | 100 | 1 / 100 ms |
| `unlocks` | `unlock-prompt`, `open-app` | 3 | 1 / 2 s |

Exceeding a bucket or queue cap returns `error` with `code: "rate_limited"`.

---

## Messages

### One-way diagnostics

`{"type":"diag","data":{"event":"fill_refused","surface":"agent","reason":"no_form","roles":[]}}`
is a notice, with no request ID, reply or vault access. The native build
posts it only on an existing port. Both ends admit a burst of 32 and refill
one per 250 ms. The host drops notices over 1 KiB, malformed notices and
overflow from a separate 32-slot queue.

To diagnose a missed fill or save, run `deadbolt debug telemetry on` and
reload the native extension so a new host reads the setting. With loopback
telemetry enabled, the host writes private JSON lines to `extension.log`
beside `daemon.log` (8 MiB, one rotation). Look for `browser.ext.*` spans
under `deadbolt` in the local collector (`motel why deadbolt`). Refusals,
failures, exceptions and dropped saves have error status. Run
`deadbolt debug telemetry off` and reload to stop. The loopback endpoint
environment override takes precedence as for the daemon.

Only the local file and the worker's in-memory history can include an HTTP(S)
origin and a coarse route: at most four segments, with unrecognized segments
replaced by `:id`. Traces use fixed labels, counts and bundle line numbers.
No exception message, stack, form value, query or fragment is recorded.
In either Chromium build, `deadboltDiagnostics()` in the service worker's
DevTools console returns the newest 100 admitted events. The standalone
build has no native port, so its history ends with the worker.

### `hello`

Starts the daemon if needed (never unlocks it) and reports host status and
capabilities. Only `hello`, `unlock-prompt`, and `open-app` auto-start the
daemon.

```json
{ "id": "1", "type": "hello", "profile": "<64 lowercase hex digits>" }
{ "id": "1", "type": "hello", "protocol": 6, "version": "0.0.0-dev-1",
  "status": "ready", "touchIdReady": false,
  "capabilities": ["list", "fill", "check", "save", "generate", "passkeys",
    "learn", "learn-files", "forms", "save-form", "unlock-prompt",
    "open-app", "site-recipe", "card-copy", "agent-login"] }
```

- `status`: `"ready"` | `"locked"` | `"not-set-up"` | `"unavailable"` (with
  optional `detail`).
- `touchIdReady`: `true` (omitted when `false`) when locked and Touch ID can
  unlock immediately via `unlock-prompt`.
- `profile` (request): this browser profile's install secret
  (`docs/autofill.md`, "Enrolled profiles"). The first one on a connection
  sticks; a different one later is `bad_request`. The host carries it on every
  daemon request after that.
- `enroll`: `true` (omitted when `false`), with `status: "locked"`: the vault
  is unlocked but this profile isn't connected yet, and `unlock-prompt`
  connects it. A host the daemon verifies that sends no `profile` hears
  `unavailable` with a detail asking to update the extension.
- `extensionVersion`: optional manifest version from a directory registered with
  `deadbolt browser install --extension-dir`, allowing unpacked installs to
  reload after `deadbolt update` once idle.

### `list` — logins for an origin

Maps to `Command::SiteLogins`. Does not count toward `unlock_timeout`.

```json
{ "id": "2", "type": "list", "origin": "https://github.com" }
{ "id": "2", "type": "list", "site": "github.com", "accounts": [
  { "ref": "<64-hex vault>:<32-hex item>", "vault": "personal",
    "title": "GitHub", "username": "octocat",
    "hasPassword": true, "hasTotp": true, "urls": ["https://github.com"],
    "signIn": { "provider": "google", "account": "octocat@gmail.com" },
    "recipe": "{\"v\":1,...}" } ] }
```

- Never carries secret values.
- `signIn` is present for SSO logins (`sign-in-with`); `account` resolves the
  linked login's username or title when unlocked.
- `recipe` is present only on logins of the page's own site that stored an
  `autofill-recipe` matching `origin`.
- Ranked by URL closeness (exact origin, host, subdomain/sibling, registrable
  domain), then `favorite`, recency on this device, title, and username.

### `fill` — secret values of one login

Maps to `Command::SiteFill`. Counts toward `unlock_timeout`.

```json
{ "id": "3", "type": "fill", "origin": "https://github.com",
  "ref": "<vault>:<item>", "want": ["username", "password", "totp"] }
{ "id": "3", "type": "fill", "username": "octocat", "password": "…", "totp": "123456" }
```

- `want`: 1–3 of `"username"`, `"password"`, `"totp"`. Reply includes only
  fields present on the item; `totp` is the daemon-computed current code.
- Returns `domain_mismatch` if the login does not match `origin`'s site, or
  `not_found` for an unknown `ref`.

### `generate`, `generate-check`, `generate-keep`, `generate-drop`

Maps to `SiteGenerate*`. `generate` counts as activity; `generate-check` works
while locked.

```json
{ "id": "4", "type": "generate", "origin": "https://github.com",
  "rules": "minlength: 12; required: digit;", "minLength": 8,
  "maxLength": 64, "allowed": "abc…789" }
{ "id": "4", "type": "generate", "password": "…", "generated": "<id>" }
```

- `rules` and `allowed` are each `<= 1024` bytes; `generated` IDs are 1–64
  bytes. Apple `password-rules.json` site quirks override `rules` while
  respecting field length limits; default is 20 chars across all classes.
- Rules permitting `< 60` bits return `weak`; unsatisfiable rules return
  `failed`.
- Candidates live in daemon memory for 2 minutes (max 4) until `generate-keep`
  promotes them for `origin` (15-minute TTL, max 16, wiped on lock) or
  `generate-drop` discards them.

### `check` — compare submitted credentials

Maps to `Command::SiteCheck` (constant-time BLAKE3 comparison). Does not count
toward `unlock_timeout`.

```json
{ "id": "5", "type": "check", "origin": "https://github.com",
  "username": "octocat", "password": "…" }
{ "id": "5", "type": "check", "status": "update", "matches": ["<ref>"] }
```

- Accepts `password` (1–4096 chars) or `generated` ID (not both); `username` is
  `<= 500` chars.
- `status`: `"same"` (matching login already holds this password), `"update"`
  (username matches on this site with a different password), or `"new"`.

### `save` — create or update a login, or link a provider

Maps to `Command::SiteSave` or (when `entry.signIn` is set) `Command::SiteLink`.

```json
{ "id": "6", "type": "save", "origin": "https://github.com",
  "entry": { "title": "GitHub", "url": "https://github.com/login",
             "username": "octocat", "password": "…" } }
{ "id": "6", "type": "save", "ref": "<ref>", "created": true }
```

- `entry.title`: 1–128 chars; `entry.url`: fillable URL `<= 2048` bytes on
  `origin`'s site (`domain_mismatch` otherwise).
- Without `ref`: creates a login in the default vault (`password` or
  `generated`), or with `entry.signIn: { provider, account? }` creates a
  passwordless `sign-in-with` login (in `account`'s vault with
  `sign-in-account` when `account` is given and saved at a known provider
  sign-in host, or in the default vault when provider-only).
- With `ref`: updates only that login's password (`created: false`).

### `forms`, `fill-form`, `save-form` — identities and payment cards

Maps to `Command::FormItems`, `Command::FormFill`, and `ItemNew` / `ItemSet`
(validated through `deadbolt_core::forms::saved_fields`).

```json
{ "id": "7", "type": "forms", "origin": "https://shop.com",
  "kinds": ["identity", "card"] }
{ "id": "7", "type": "forms", "canVerify": true,
  "identities": [{ "ref": "<ref>", "vault": "personal", "title": "Home",
    "summary": "Alex Mercer · 123 Main St", "fields": ["given-name", "email"] }],
  "cards": [{ "ref": "<ref>", "vault": "personal", "title": "Visa •••• 4242",
    "brand": "Visa", "last4": "4242", "expiry": "2028-08",
    "fields": ["cardholder", "number", "expiry", "cvv"] }] }
```

- `fill-form` `{ origin, ref, fields }` -> `{ values, verified }`: returns only
  requested `IDENTITY_FORM_FIELDS` or `CARD_FORM_FIELDS`. Requesting a card's
  `number` or `cvv` triggers Touch ID when enabled (`verified: true`);
  cancelling or failing Touch ID returns `failed` with no values released.
- `copy-card` `{ origin, ref, field }` (`number` | `expiry` | `cvv`) ->
  `copied-card` `{ verified, clearSecs }` (capability `card-copy`): requests
  that one card field from the daemon (raising Touch ID on `number`/`cvv` when
  enabled), writes it directly to the system's concealed pasteboard (`expiry`
  formatted as `MM/YY`) without returning the value to the browser, and clears
  it after `clipboard_clear_secs` (or host exit) if unchanged.
- `save-form` `{ origin, kind, ref?, fields }` -> `{ ref, created }`: never
  accepts `cvv`; updates (`ref` set) never change a card's `number`.

### `passkey-list`, `passkey-create`, `passkey-get`, `passkey-cancel`

Maps to `Command::Passkey*`. Private keys stay inside the daemon.

```json
{ "id": "8", "type": "passkey-list", "origin": "https://github.com", "rpId": "github.com" }
{ "id": "8", "type": "passkeys", "rpId": "github.com", "canVerify": true,
  "passkeys": [{ "ref": "<ref>", "vault": "personal",
    "credentialId": "<b64url>", "username": "octocat", "created": "2026-10-27" }] }
```

- `passkey-list`: validates `rpId` (`<= 253` bytes) against `origin`
  (`domain_mismatch` otherwise). Sets `canVerify` when Touch ID is ready, or
  `canVerifyPassphrase: true` when Touch ID is unavailable so the popup can
  collect the vault passphrase for `userVerification: "required"`.
- `passkey-create`: `{ origin, rpId?, challenge, user: { id, name, displayName }, exclude?, userVerification?, passphrase? }`
  -> `passkey-created` `{ ref, credentialId, clientDataJSON, attestationObject, authenticatorData, publicKey, verified }`.
  Base64url limits: `challenge <= 1024` B, `user.id <= 64` B, `user.name <= 256`
  chars, `exclude` up to 64 IDs (`<= 1023` B each), `passphrase <= 1024` B.
  Returns `exists` if an excluded credential is already saved.
- `passkey-get`: `{ origin, rpId?, ref, challenge, userVerification?, passphrase? }`
  -> `passkey-assertion` `{ credentialId, clientDataJSON, authenticatorData, signature, userHandle, verified }`.
  Wrong passphrase returns `wrong_passphrase` under daemon guess backoff.
- `passkey-cancel`: `{ request }` -> `passkey-cancelled` `{ found }`; aborts the
  in-flight ceremony (answering it with `cancelled`) and dismisses Touch ID.

### `learn`, `learn-read`, `learn-delete`

Writes, paginates, or deletes value-free detector recordings in
`<state>/deadbolt/learn/<session>.jsonl` (`0700` dir, `0600` file). Works while
locked and without a running daemon.

- `session`: lowercase 36-char UUID; max 4 MiB per session, pruning logs older
  than 7 days and keeping at most the 10 newest sessions.
- `learn`: `{ session, line }` -> `{ "type": "learned" }`.
- `learn-read`: `{ session, offset? }` -> `{ "type": "learn-text", text, next }`
  (up to 256 KiB of whole lines per call; `next: null` at EOF).
- `learn-delete`: `{ session }` -> `{ "type": "learn-deleted", found }`.

### `unlock-prompt` and `open-app`

- `unlock-prompt` -> `{ "type": "unlock-prompt", "app": false | true }`: sent
  when the user picks "Unlock Deadbolt" in the locked inline menu. Starts the
  daemon if needed; uses Touch ID when ready (`app: false`, `cancelled` if the
  user cancels the macOS sheet), and otherwise opens `deadbolt app` so the user
  types their passphrase in Deadbolt's own window (`app: true`). Unlocked,
  or right after a Touch ID unlock, it also connects this connection's
  profile if it isn't yet: Touch ID or the app's approval card, `cancelled`
  if the person cancels or denies.
- `open-app` -> `{ "type": "open-app" }`: brings Deadbolt's window forward via
  `deadbolt app`.

### `save-recipe`

Maps to `Command::SiteRecipe`. Stores or clears (`recipe` omitted) a taught
form's compact JSON (`<= 512` bytes, version 1, exact `origin`, 1–4 slots, no
values) on `login`'s `autofill-recipe` field.

### `changed` (pushed) and `error`

- `changed`: `{ "type": "changed", "change": "locked" | "unlocked" | "items" | "stopped" | "started", "touchIdReady"?: true }`.
  `stopped` is not `locked`: the extension shows "Deadbolt isn't running"
  and offers no unlock until `started`, on which it asks `hello` again.
  `started` is also sent once for each daemon found that this host can't
  talk to (another protocol or build; `hello` then answers `unavailable`
  and says which), and when the registered extension's version changes,
  with or without a daemon running.
- A host whose own binary was replaced (`deadbolt update`) exits with status
  0 with the browser's pipe still open: the extension reconnects, and the
  browser starts the new binary. It looks at its binary (the path it was
  started by, links followed) before each look for a daemon and after one
  goes, never while it watches one. Once no request or passkey ceremony is
  under way it stops reading; a request is under way from when it is read
  until its answer has been written, so none is dropped.
- `login` (pushed, no `id`): `{ "type": "login", "login": { "step": "preflight" | "go" | "cancel", … } }`
  forwarded from `browser-watch` once `hello` has named an enrolled profile,
  paired with `login-report` requests (`{ "id": …, "type": "login-report", "request": "<32 hex>", "report": … }` -> `{ "id": …, "type": "login-report" }`);
  see [`docs/browser-fill.md`](browser-fill.md).
- `error`: `{ "id": …, "type": "error", "code": …, "message": "…" }` where
  `code` is one of `locked`, `not_found`, `domain_mismatch`, `bad_request`,
  `rate_limited`, `weak`, `wrong_passphrase`, `cancelled`, `exists`,
  `forbidden`, `not_enrolled` (this profile isn't connected; the extension
  asks `hello` again), or `failed`. `message` never contains secrets. A request that
  finds no daemon at the socket answers `locked` with the message
  `Deadbolt isn't running`: the extension takes that for `stopped` (it sends
  no `hello`, which would start the daemon again), and the host says
  `started` for the next daemon it finds.
