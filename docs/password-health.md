# Password health

Deadbolt audits saved credentials inside `deadbolt daemon`
(`crates/core/src/health.rs`, `crates/cli/src/daemon/health.rs`) and sends
`Deadbolt.app` and the CLI only finding flags, counts, and item references —
never secret values or password hashes. Five checks run 100% offline using
`zxcvbn` and ~292 KiB of bundled directory tables: **weak passwords**, **reused
passwords**, **compromised websites**, **missing two-factor authentication**,
and **passkeys available**. A sixth check, **breached passwords**, is strictly
opt-in and queries Have I Been Pwned's k-anonymity range API directly from the
daemon.

## Weak-password scoring (`zxcvbn`) and schema scoping

`crates/core/src/health/strength.rs` runs `zxcvbn` (`3.1`, behind the `health`
feature on `deadbolt-core` so `deadbolt-viewer` stays minimal), passing
item-specific `user_inputs` context tokens (`username`, email local-part,
tokenized item label, and `registrable_domain(url)` stem) so site-salted
passwords like `github-alex-2026!` are caught. The wrapper returns only `Copy`
scalars (`score`, `guesses_log10`, `WeakReason`) and drops `zxcvbn::Entropy`
immediately so matched password slices never linger in daemon memory.

| `zxcvbn` score | Estimated guesses | Health result |
| --- | --- | --- |
| `0`, `1` | `< 10^6` | **Weak** ("Very weak", sorts first) |
| `2` | `10^6 .. 10^8` | **Weak** ("Weak") |
| `3`, `4` | `>= 10^8` | Healthy |

Every password Deadbolt generates (`>= 60` combinatorial bits, `>= 10^18`
guesses; ~155 bits at the 24-character default) scores `4`.

### Avoiding false nags on PINs and constrained sites

1. **Schema scoping:** Only `login.password`, `database.password`,
   `server.password`, `wifi.password`, `crypto.password`, and non-empty
   `ssh.passphrase` are scored for strength or breaches. Card/bank/membership
   PINs, card numbers/CVVs, API tokens, license keys, recovery phrases, secure
   notes, OTP secrets, private keys, ID numbers, passkey/SSO-only logins, and
   extra user-added `secret` fields are never scored as passwords.
2. **Site-rule ceilings:** When a login's site in vendored
   `password-rules.json` (`crates/core/src/site_password.rs`) caps length or
   character classes below `Score::Three` and the saved password already uses
   the site's allowed ceiling, `Weak` is suppressed.
3. **Per-item ignore:** `Ignore` silences a warning on an item until its
   winning `password` write changes.

## Reuse detection via ephemeral keyed hashes

When an unlocked session opens, the daemon generates a random 32-byte
`Zeroizing<[u8; 32]>` `reuse_key` in RAM (wiped on lock) and computes
`blake3::keyed_hash(&reuse_key, password.as_bytes())` across all unlocked
vaults on the device (excluding `wifi.password` and `ssh.passphrase`). Only
cluster counts and item references cross the socket, never digests.

- **Exact reuse only:** Deadbolt checks exact password equality rather than
  fuzzy similarity to keep false positives at zero.
- **Same-account deduplication:** Two `login` items with the same password and
  ASCII-lowercased non-empty `username` whose URLs share a
  `registrable_domain` — or belong to the same group in Apple's
  `shared-credentials.json` (`amazon.com` + `amazon.co.uk`) — count as one
  logical account. Distinct usernames, blank usernames, and URL-less
  `database`/`server` items flag **Reused**.

## Breach checks & privacy boundary

Deadbolt separates leaked passwords from site incidents:

- **Breached password (opt-in online):** the password's SHA-1 appears in Have I
  Been Pwned's Pwned Passwords corpus via `GET
  https://api.pwnedpasswords.com/range/{5-hex}` with `Add-Padding: true` over
  TLS (`reqwest` + `rustls`, redirects disabled).
- **Compromised website (offline by default):** the login's site appears in
  bundled HIBP `/api/v3/breaches` password incidents and its `@password-changed`
  date predates `BreachDate`.

### Opt-in, threat model, and encrypted cache

- **Off by default:** `breach_checks` in `config.toml` defaults to `false`. A
  fresh install makes zero background HTTP requests.
- **What leaves the machine when enabled:** HIBP/Cloudflare see client IP,
  `User-Agent: deadbolt`, and deduplicated 20-bit SHA-1 prefixes (`00000`–
  `FFFFF`), never URLs, usernames, titles, or full hashes. `Add-Padding: true`
  pads every reply to 800–1,000 rows so passive observers learn nothing from
  response sizes. Strong passwords (`>= 60` bits) share each prefix bucket with
  `>= 2^40` candidates; related weak passwords share buckets only up to what
  their prefixes reveal, so background refreshes deduplicate and shuffle prefix
  order with random jitter.
- **Device-local cache:** Results live in `device/local-<m>.sealed` (`meta` key
  `"cli/hibp-cache"`, never synced) indexed by
  `blake3::keyed_hash(hibp_cache_key, &sha1_bytes) -> { count, checked_day }`.
  `count > 0` caches permanently until the password changes; `count == 0`
  caches for **14 days** plus 0–24 h deterministic jitter. Manual checks run at
  concurrency 8; single-item password writes check 1 prefix in the background;
  unlocked background refreshes run at most once per 24 h at concurrency 2 and
  abort immediately on lock.

### `@password-changed` vs `BreachDate`

Because signed `DBF2` frames carry no wall-clock timestamps, the daemon stamps
an item's reserved `@password-changed` register (`YYYY-MM-DD`, day precision)
on password creates/edits and preserves timestamps from `.1pux` and Bitwarden
imports:

| `@password-changed` | Site `BreachDate` | Result |
| --- | --- | --- |
| `< BreachDate` | `2020-05-01` | **Compromised site** (changed before breach) |
| `>= BreachDate` | `2020-05-01` | Healthy |
| Missing | `2020-05-01` | **Unverified site breach** (date unrecorded; rotate or ignore) |

## Bundled directories (`crates/core/data/health/`)

Refreshed by `scripts/sync-health-data.ts` (verifying upstream PGP signatures):

| File | Upstream source | License | Scope |
| --- | --- | --- | --- |
| `2fa.json` | `api.2fa.directory/v3/tfa.json` | MIT | `totp`-capable domains + setup URLs |
| `passkeys.json` | `passkeys-api.2fa.directory/v1/supported.json` | CC-BY-4.0 | `passwordless` / `mfa` passkey domains |
| `breaches.json` | `haveibeenpwned.com/api/v3/breaches` | CC-BY-4.0 | Verified password-breach domains + dates |
| `change-urls.json` | `apple/password-manager-resources` | MIT | Direct password-change URLs |
| `shared.json` | `apple/password-manager-resources` | MIT | Shared-credential domain groups |

- **2FA matching:** Flags `MissingTwoFactor` only for `totp`-capable sites
  (never SMS/email-only 2FA) when the login has no `otp`, no `sign-in-with`
  provider, and no matching `passkey` item across unlocked vaults.
- **Subdomain rollup:** Compaction indexes `domain`, `additional-domains`, and
  `registrable_domain`; lookup walks from exact host up to `registrable_domain`.

## Daemon memo, Security UI, CLI, and synced ignores

- **Protocol (`crates/proto/src/daemon/health.rs`, `DAEMON_PROTOCOL_VERSION = 39`):**
  `Health`, `HealthIgnore`, `BreachChecksSet`, `Generate { url }`, and
  `Change::Health` on `watch`. Health commands do not extend `unlock_timeout`.
  Unlock runs a cold scan on `spawn_blocking`, then recomputes incrementally per
  edited item fingerprint (`< 1 ms`).
- **Desktop UI (`⇧⌘H`):** Sidebar counts and row dots appear only for active
  **risks** (`Breached`, `SiteBreach`, `Reused`, `Weak`), keeping `MissingTwoFactor`
  and `PasskeyAvailable` calm inside the Security view's upgrade tabs. `Fix`
  (`crates/app/src/edit/fix.rs`) opens the item's edit form with a
  site-rule-compatible generated password revealed and copied, alongside **Open
  `<site>`** (`change-urls.json`) and **Copy current password** (`⇧⌘C`).
- **CLI:**
  ```sh
  deadbolt health
  deadbolt health --all
  deadbolt health --only breached,reused --json
  deadbolt health --online
  deadbolt health ignore <query> <kind>
  deadbolt health unignore <query> <kind>
  ```
- **Synced dismissals (`@ignore/<kind>`):** Stored on `Item` outside `fields`
  (`crates/core/src/vault/view.rs`). Password findings bind the ignore to the
  winning `password` frame hash (`Item::password_entry`), expiring
  automatically the moment a new password write wins; item-wide findings
  (`missing-2fa`, `passkey`) use `Hash([0; 32])` and clear once an `otp` or
  `passkey` exists.
