# Legacy Deadbolt fixtures

Real data directories written by the old Rust Deadbolt (tag `rust-final`,
commit `c67d347f`), plus `expected.json`, which is what that app reads back from
them. They're for testing the read-only `db_legacy` reader.

## How they were made

`gen/fixtures.rs` is an ignored test inside the old CLI's deterministic
simulator (`crates/cli/src/daemon/sim/`). It writes the stores with the shipped
code paths, not a copy of them:

- each device is created with `Loaded::setup_with`, so `device/local-<m>.sealed`
  is the production store with an Argon2id passphrase slot
- items are written through `deadbolt_engine::items::{create_with, set_with, remove}`,
  which is the code the daemon's item commands run
- devices pair with the production PAKE, offer, welcome and adopt code, and sync
  with the production `run_sync_session` and handlers. Everything runs over
  in-memory duplex links, with no sockets and no daemon.
- compaction uses `Engine::checkpoint`, and removing a device uses `Vault::remove`
  through `Engine::update`

The generator never touches the real store. Each device lives in a temp dir
under `deadbolt-legacy/.build/fixtures-env/scratch`, and `HOME`, `XDG_*` and
`DEADBOLT_HOME` also point into `.build/fixtures-env`. After the scenario, every
device is locked and its dir is copied here without `LOCK` files.

To build `expected.json`, the generator copies each fixture dir to scratch,
unlocks the copy with `Loaded::open(dir, passphrase)` (the daemon's unlock and
rebuild), and dumps the result. So the fixture bytes are exactly what the old
app wrote, and the expected values come from the old app's own unlock, fold,
`Vault::items()`/`deleted()` and `items::list` (for labels). They don't come
from the scenario script.

`gen/vault_fixture.rs` (`crates/core/src/vault/fixture.rs`) adds read-only
accessors to `Vault`. The dump uses them to get concurrent register writes, held
epoch keys and the resolver's tips, which have no public API.

## Regenerate

```sh
pkg/db_legacy/fixtures/gen/regen.sh [path to a rust-final checkout]
```

The default checkout is `../deadbolt-rust-final`, next to this repo. The script
checks that the checkout is at `rust-final` and applies `gen/rust-final.patch`
if it isn't applied yet. That patch adds `mod fixtures;` to
`crates/cli/src/daemon/sim.rs` and `mod fixture;` to `crates/core/src/vault.rs`,
and creates the two files in `gen/`. The script then runs:

```sh
cargo test -p deadbolt-cli --bin deadbolt daemon::sim::fixtures:: -- --ignored --nocapture
```

That command runs with `DEADBOLT_FIXTURE_OUT=<this dir>`,
`DEADBOLT_FIXTURE_SCRATCH=.build/fixtures-env/scratch` and the hermetic
`HOME`/`XDG_*`. `target/` stays inside the rust-final checkout.

Reruns are deterministic in content but not byte for byte:

- Device seeds, the core RNG (seed 4242) and the clock (2023-11-14,
  `1_700_000_000`) are fixed. So device, vault, item and epoch ids, and every
  value, come out the same on every run.
- At-rest keys, salts and nonces come from the OS. So the sealed files differ on
  every run, and so does alpha's checkpoint frame id (`base_checkpoint`), because
  it commits to the sealed pack.

## Devices

| dir | passphrase | Argon2id (m KiB / t / p) | role |
|---|---|---|---|
| `alpha/` | `fixture-alpha-pass` | 1024 / 2 / 1 | created `personal` and `work`, compacted, removed gamma |
| `beta/` | `fixture-beta-pass` | 65536 / 3 / 1 (the shipped default) | joined `personal` |
| `gamma/` | `fixture-gamma-pass` | 1024 / 2 / 1 | joined `personal`, then removed |

The KDF parameters are stored in the passphrase slot, so a reader has to take
them from the file.

## Scenario

1. alpha creates vault `personal` with these items:
   - login `GitHub`: username, password, url, multi-line notes, TOTP `otp`,
     tag `dev`, favorite
   - login `AWS Console`: an extra text field `account-id`, an extra file field
     `recovery-codes`, and tag `Work/AWS`
   - card `Visa`
   - note `Server notes`, tagged `Work`
   - ssh `Deploy key`: a real ed25519 OpenSSH key. `public-key`, `fingerprint` and
     `comment` are derived from it.
   - identity `Me`
   - passkey `example.com passkey`: a real P-256 PKCS#8 key in base64url
   - api `Stripe`
   - wifi `Home WiFi`
   - document `Passport scan`: a 256-byte file, favorite, tag `Personal/Docs`
   - login `Old forum`
2. beta pairs, then gamma pairs, and all three sync.
3. beta changes the GitHub password, tags Stripe `personal` and stars the WiFi
   item. gamma edits the note and tags Visa `Finance`. Everyone syncs.
4. Concurrent edit: alpha and beta each set the AWS `password` before they sync.
   Both writes stay standing, and the field's `concurrent` list in
   `expected.json` shows both. `aws-from-beta` wins.
5. alpha deletes `Old forum`, unstars GitHub and removes its `dev` tag. gamma
   stars Visa. Everyone syncs.
6. alpha compacts, which writes `gen-1.pack` and a Checkpoint frame. Everyone
   syncs.
7. After the pack: beta changes the identity's email. alpha creates
   `Post-pack login` and tags Stripe `Work/AWS`. Everyone syncs.
8. alpha removes gamma, a clean-tip rotation. Only alpha and beta sync after
   this, so gamma never hears about the removal.
9. alpha sets the GitHub password to `gh-pass-3` and unstars the WiFi item. beta
   creates `After rotation` and removes the `personal` tag from Stripe. alpha and
   beta sync.
10. gamma, offline and unaware, edits the note under the only epoch it holds.
    This write exists only in gamma's dir.
11. alpha creates a second vault, `work`, with login `Jira` (favorite, tag `Work`)
    and note `Oncall runbook`.

## What's on disk, and things to know

- `alpha/v/<personal>/` holds `gen-1.pack` and `wal-1.log`. The WAL from before
  compaction was deleted. Neither beta nor gamma installed a pack: they only hold
  alpha's Checkpoint frame in `wal-0.log`. So alpha tests reading a pack plus the
  WAL after it, and beta and gamma test reading WAL only.
- There is no `blob/` directory. In this version, file contents are stored inside
  the item entries as `name\n<base64>`. Native logs didn't use blob objects yet.
  There are also no `outbox/`, `biometric.slot` or `activity-*.log` files, because
  nothing in the scenario creates them.
- Vault names are `personal` and `work`, lowercase. The old app only accepts
  `[a-z][a-z0-9_-]{0,63}`, so `Personal` was refused.
- gamma's own view still counts gamma as a member (`self_is_member: true`) and
  lists 3 members. It holds one epoch key, the genesis epoch `9faa25e9…`. alpha
  and beta hold 2 keys, and their clean tip is the rotation epoch `ea6a8a32…`.
  gamma doesn't have that key.
- No plaintext secret or item name appears in any fixture file. This was checked
  with grep.

## expected.json

`devices.<dir>` has these keys:

- `passphrase`, `kdf`
- `device_id`: hex D_sign
- `device_name`
- `files`: every file in the fixture dir and its size
- `unavailable_vaults`
- `vaults[]`, each with:
  - `id`: hex VaultId
  - `name`
  - `self_is_member`, `self_removed_in_own_view`
  - `members`, `removed_devices`: hex DeviceIds
  - `fixture_removed_device_is_member`: whether this view counts gamma as a member
  - `base_checkpoint`: the installed pack's checkpoint frame id, or null
  - `epochs_known`: every epoch in the graph
  - `epochs_held`: epochs this device has keys for
  - `authorized_tips`
  - `clean_tips`: the resolver's E4 write epoch(s)
  - `items[]`

Each entry in `items[]` has:

- `id`: hex ItemId
- `type`, `name`, `label`, `detail`
- `favorite`, `tags`: display case
- `deleted`, `deleted_at`, `password_changed`
- `fields`: maps each field name to `{type, value}`

A `file` field's `value` is `{name, size, blake3, sha256}` for the decoded
contents. A field whose register holds more than one standing write also has
`concurrent: [{type, value, author, seq}, …]` in canonical order, where the last
entry is the winner. Items are sorted by id.