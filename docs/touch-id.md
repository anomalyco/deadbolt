# Quick unlock on macOS

Deadbolt's local store (`crates/cli/src/disk.rs` over `deadbolt-pack`) opens with the vault
passphrase. On a Mac it can also open without one, from the background daemon (`crates/cli`,
`Deadbolt.app/Contents/Helpers/deadbolt`), in one of two quick-unlock modes:

- **Touch ID** (`unlock_method = "touch-id"`, `UnlockMethod::TouchId`): a live fingerprint match
  from the currently enrolled set (`.biometryCurrentSet`).
- **With this Mac** (`unlock_method = "device-session"`, `UnlockMethod::DeviceSession`): no prompt,
  as long as this Mac hasn't restarted (`kern.bootsessionuuid`) and its console session is unlocked.

Both keep the device root in `device/biometric.slot`, wrapped under a key that only this Mac's
Secure Enclave can release.

## Summary

- **A Secure Enclave key in the store, not the Keychain.** The daemon keeps a Secure Enclave P-256
  key's hardware-sealed blob
  (`CryptoKit.SecureEnclave.P256.KeyAgreement.PrivateKey.dataRepresentation`) in
  `device/biometric.slot`, beside the AEAD-wrapped 256-bit device root. The key is created with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `.privateKeyUsage` (plus `.biometryCurrentSet`
  for Touch ID). Its private scalar never leaves the Secure Enclave, and the blob is encrypted under
  the Secure Enclave's hardware UID key, so a copy on any other Mac is useless.
- **No Keychain, entitlements or provisioning profile.** The Data Protection Keychain
  (`kSecUseDataProtectionKeychain`) needs `keychain-access-groups`, a restricted entitlement that
  `amfid` only honours for an `.app` bundle's main executable with an embedded provisioning profile;
  the daemon is a bare helper binary, and local and ad-hoc builds have no profile. A
  `dataRepresentation` blob needs none of that, so quick unlock works the same in `cargo test`,
  ad-hoc `bundle.sh` builds and Developer ID releases.
- **A pinned helper does the Secure Enclave work.** A small Swift helper (`deadbolt-enclave`, ~50 KB
  stripped, `CFBundleIdentifier = "anomaly.deadbolt.enclave"`) is compiled once, signed, and pinned
  by the SHA-256 of those signed bytes (`DEADBOLT_ENCLAVE_SHA256`) inside `deadbolt` and
  `deadbolt-ui`. It ships at `Deadbolt.app/Contents/Helpers/deadbolt-enclave` and beside `deadbolt`
  in the macOS CLI tarballs. Without it, a `deadbolt` reports quick unlock unavailable unless it
  talks to a running `Deadbolt.app` daemon.
- **No `unsafe` and no new crates in Rust.** The daemon checks the helper's SHA-256 before spawning
  it and reads the 32-byte key from its stdout straight into a `Zeroizing<[u8; 32]>`.

## How the Secure Enclave gates the key

The helper wraps a random 256-bit `biometric_key` with ECDH against the Secure Enclave key, HKDF and
AES-GCM. To unwrap it, `sharedSecretFromKeyAgreement` hands the sealed blob to the Secure Enclave,
which performs ECDH only if the key's access control is met: for Touch ID, `coreauthd` must supply a
live match for the fingerprint set sealed into the blob. Before unsealing, the helper also refuses a
Touch ID slot whose recorded biometry `stateHash` no longer matches, and a With this Mac slot when
the console is screen-locked or the boot session UUID has changed (a restart).

### Threat model

1. **Touch ID's gate is a finger, not Deadbolt's code identity.** With no `secd` in the path, no
   code-signature check runs before `coreauthd` shows the Touch ID sheet. Any process running as the
   same user that can read `<data>/device/biometric.slot` (`0600`) can raise a genuine macOS Touch
   ID prompt with it. It still can't unwrap the device root unless the user touches the sensor, and
   same-user code running while Deadbolt is unlocked can already use the `0600` control socket.
2. **An old copy of the slot works on the same Mac until the fingers change.** The Secure Enclave
   keeps no per-key revocation state. Deleting `device/biometric.slot` (passphrase change, quick
   unlock turned off, `passphrase_after` running out) stops Deadbolt offering quick unlock, and a
   passphrase change re-wraps the device root under a new Argon2id salt, but the device root itself
   stays the same. Someone with local access to this Mac who kept an earlier copy of the slot and
   the store could unlock it with a live Touch ID tap from the user, until the enrolled fingerprint
   set changes.
3. **With this Mac trusts the Mac's own login.** Its key has no biometric requirement and unseals
   without a prompt. Anyone who can unlock this Mac's console session (its login password, a
   borrowed unlocked session) can reopen Deadbolt until `passphrase_after` runs out or the Mac
   restarts. For that reason it forces `lock_on_sleep = true` and `lock_on_screen_lock = true`, and the per-use Touch ID checks (a
   card's number in the browser, SSH key export, passkey deletion and verification) only run when
   `unlock_method = "touch-id"`.

## Why `.biometryCurrentSet` only (no `.devicePasscode`)

- **`.biometryCurrentSet`, not `.biometryAny`:** enrolling a new fingerprint in System Settings
  needs only the macOS login password. With `.biometryCurrentSet`, adding or removing a fingerprint
  changes the Secure Enclave's biometric database digest and invalidates the key in hardware.
- **No `.or | .devicePasscode`:** letting the macOS login password satisfy the access control would
  reduce Touch ID to that password. Deadbolt's fallback is always the **vault passphrase**:
  `LAContext.localizedFallbackTitle = ""` leaves only **Cancel** on the Touch ID sheet.

## Design

### 1. What is stored where

#### In `device/biometric.slot` (`crates/cli/src/disk.rs`)

An optional `0600` file in `<data>/device/`, created and deleted whole, holding the opaque platform
token and the XChaCha20-Poly1305-wrapped 256-bit device root:

| Field | Value |
| --- | --- |
| `token` | Opaque platform token bytes (on macOS, the `deadbolt-enclave` sealed envelope) |
| `sealed` | `AEAD(biometric_key, device_root)` (72 bytes: 24-byte nonce + 32-byte device root + 16-byte tag) |

- **`biometric_key`:** a fresh random 256-bit key (`Zeroizing<[u8; 32]>`, from
  `crate::disk::generate_biometric_key()`).
- **AAD for `sealed`:** `"deadbolt/v2 biometric slot" ‖ token` (`AAD_BIOMETRIC`). Tampering with the
  token, swapping in one from another store, or flipping any ciphertext byte fails with
  `Error::InvalidBiometric`.
- **Device root:** unlocking the slot recovers the device root, which opens
  `device/local-<m>.sealed` (the device seed and per-vault rollback anchors) and each vault's
  `v/<vault>/local-<m>.sealed`.

#### Inside `token` (the `deadbolt-enclave` envelope)

```text
magic           "DBSE" (4 bytes)
version         1 (u8)
flags           bit 0 = biometryCurrentSet (Touch ID), bit 1 = deviceSession (With this Mac) (u8)
created_at      Unix seconds when enrolled (u64 LE, 8 bytes)
state_hash_len  length of state_hash (u8)
state_hash      Touch ID: LAContext.domainState.biometry.stateHash (32 bytes; fallback evaluatedPolicyDomainState)
                With this Mac: kern.bootsessionuuid (16 bytes)
se_len          length of SecureEnclave.P256.KeyAgreement.PrivateKey.dataRepresentation (u16 LE)
se_blob         SEP-sealed P-256 private key (~569 bytes)
eph_pub         ephemeral P-256 public key, X9.63 uncompressed (65 bytes)
aes_gcm_box     AES-256-GCM(hkdf_key, nonce (12) ‖ ciphertext (32) ‖ tag (16)) (60 bytes)
```

- Exactly one of the two flag bits is set; a slot enrolled for one mode is refused for the other
  (`crates/cli/src/daemon/biometric.rs`).
- `hkdf_key` is derived from `ECDH(ephemeral, se_key)` via `HKDF-SHA256` with `salt = eph_pub` and
  `info = "deadbolt-enclave/v1" ‖ se_key.publicKey.x963Representation`.
- `aes_gcm_box` seals the 32-byte `biometric_key` and authenticates the length-prefixed tuple
  `("deadbolt-enclave/v1/aad", len(state_hash) ‖ state_hash, len(se_blob) ‖ se_blob, len(eph_pub) ‖
  eph_pub, len(header) ‖ header)` as AES-GCM AAD.

#### In `config.toml` (`crates/cli/src/config.rs`)

```toml
# Quick unlock on macOS: "passphrase" (default), "touch-id", or
# "device-session" (With this Mac).
unlock_method = "touch-id"

# How often quick unlock expires and asks for the passphrase again.
# Touch ID: "7d", "14d" (default), "30d" or "never".
# With this Mac: "4h", "8h" (default), "24h" or "reboot"; at most 24h.
passphrase_after = "14d"
```

A `touch_id = true` from older builds reads as `unlock_method = "touch-id"` and is replaced on the
next write. Changing `unlock_method` resets `passphrase_after` to the new mode's default, and
choosing With this Mac sets `lock_on_sleep = true` and `lock_on_screen_lock = true`, neither of which can be turned off while it's on.

### 2. Helper authentication and packaging

- `crates/enclave/build.rs` compiles `crates/enclave/swift/enclave.swift` into `deadbolt-enclave`
  with `CFBundleIdentifier = "anomaly.deadbolt.enclave"` (`crates/enclave/swift/Info.plist`), strips
  it, signs it (with `--options runtime --timestamp --sign "$DEADBOLT_APPLE_SIGNING_IDENTITY"` when
  `DEADBOLT_APPLE_SIGNING_IDENTITY` is set, or ad-hoc `-` otherwise) **before** hashing, copies it
  into Cargo's profile directory (`target/<triple?>/<profile>/deadbolt-enclave`), and exports its
  whole-file SHA-256 digest as `deadbolt_enclave::SHA256`, which both `deadbolt` and `deadbolt-ui`
  compile in. One build script per target and profile, so the two always pin the same bytes.
- If `swiftc` is unavailable on a macOS build host, `build.rs` emits a `cargo:warning` and sets
  `DEADBOLT_ENCLAVE_SHA256=""` so the build succeeds with Touch ID disabled.
- **Release builds sign the helper first, then build against it** (`.github/workflows/release.yml`,
  [releasing.md](releasing.md)). The pin covers the helper's code signature, so the Developer ID
  signature must exist before `deadbolt` is compiled, and the signing job must never compile
  repository code. The release splits it into four jobs: `build-enclave` (no secrets) compiles both
  architectures with `crates/enclave/scripts/build-enclave.sh`; `sign-enclave` (the `release`
  environment, only `.github/release/` checked out) signs each thin helper with the Developer ID
  (`--options runtime --timestamp --identifier anomaly.deadbolt.enclave`) and changes nothing else;
  `build-macos` (no secrets) builds `deadbolt` and `deadbolt-ui` with
  `DEADBOLT_ENCLAVE_PREBUILT=<dir>`, so `crates/enclave/build.rs` takes
  `<dir>/<arch>/deadbolt-enclave` as is (it must be a thin Mach-O of the target architecture; any
  failure is a build error, never a Touch-ID-less build) and pins those signed bytes; `sign-macos`
  signs `deadbolt` and the app around the helper and checks the helper's bytes are unchanged.
  `verify-macos` then checks that each architecture slice's SHA-256 is the digest compiled into
  `deadbolt`.
- This keeps the exact-bytes pin for every build, local and released. A code-signing-requirement pin
  (Developer ID team + identifier, checked through `SecStaticCode`) was rejected: it would accept
  any helper the team ever signs with that identifier, including older releases' helpers and
  anything signed with a stolen or misused Developer ID certificate, and checking it from Rust needs
  `unsafe` FFI or a new dependency. The exact-bytes pin is unaffected by the certificate: a
  compromised Developer ID certificate cannot produce a helper that already-shipped `deadbolt`
  binaries accept.
- `crates/app/scripts/bundle.sh` reuses the `deadbolt-enclave` binary staged by `build.rs` (copying
  it into `Deadbolt.app/Contents/Helpers/deadbolt-enclave`, or `lipo -create`ing the two signed
  architecture slices for `--universal`) and **never re-signs `deadbolt-enclave`**, because
  re-signing after `deadbolt` was compiled would change its `__LINKEDIT` code-signature bytes and
  invalidate `DEADBOLT_ENCLAVE_SHA256`.
- `crates/enclave` compiles and pins the helper once for both `deadbolt` and `deadbolt-ui`, and
  exposes the shared Mach-O slice verifier (`deadbolt_enclave::matches_sha256_or_fat_slice`). The
  desktop app verifies the `deadbolt-enclave` beside its daemon before sending a passphrase (daemon
  identity itself is checked through `deadbolt-os`).
- At runtime (`cfg(not(test))`), the daemon only looks for `deadbolt-enclave` next to its own
  executable (`Deadbolt.app/Contents/Helpers/deadbolt-enclave`, or beside a tarball or Homebrew
  `deadbolt`) and verifies that its SHA-256 (or, for a valid `{arm64, x86_64}` universal binary, the
  current architecture's slice SHA-256) matches `DEADBOLT_ENCLAVE_SHA256` before spawning it.
  Verification or status probe failures are cached as unavailable for 2 s and logged with `warn!` at
  most once until a subsequent probe succeeds.

### 3. When the slot is written and wiped

| Event | What happens to `device/biometric.slot` |
| --- | --- |
| **Quick unlock turned on while unlocked** (Settings' `Command::SettingsSet`, or `deadbolt touchid on` via `Command::TouchIdSet`) | Enrolls a fresh Secure Enclave key for the chosen mode and writes the slot (no prompt is needed to create a key and encrypt to its public key), then writes `unlock_method` to `config.toml`. Refused while locked. |
| **Passphrase unlock with quick unlock on** | Rotates the Secure Enclave key and `biometric_key`, refreshing `created_at` and `state_hash`. |
| **Normal lock** (`deadbolt lock`, ⌘L, idle timeout, sleep, screen lock, daemon restart) | **Kept.** `Session` and `Unlocked` are dropped and zeroized in RAM; the next unlock can use quick unlock. |
| **`passphrase_after` elapsed** (`now < created_at` or `now - created_at > passphrase_after`) | **Not offered** (`quick_unlock_ready = false`, `quick_unlock_reset = true`); an attempt fails as expired and wipes the slot. Checked against wall-clock time, so a clock moved back before `created_at` also expires it. The next passphrase unlock enrolls again. |
| **Mac restarted** (With this Mac; boot session UUID mismatch) | **Not offered** (`quick_unlock_reset = true`) and wiped if tried, so the UI says *"Quick unlock expired or this Mac restarted; enter your passphrase."* |
| **Fingerprint added or removed** (Touch ID; `stateHash` mismatch) | `deadbolt-enclave` compares the current `LAContext.domainState.biometry.stateHash` (fallback `evaluatedPolicyDomainState`) with the recorded one and exits `12` (`invalidated`). The daemon **wipes** the slot and sets `touch_id_reset` and `quick_unlock_reset`, so the UI says *"Touch ID was reset; enter your passphrase."* Upgrading from macOS 14 to 15 switches the fallback to `domainState.biometry.stateHash`, which resets the slot once. |
| **Passphrase changed** (`Unlocked::change_passphrase_with_params` with `old != new`) | **Deleted** when the passphrase slot in `device/local-<m>.sealed` is rewritten. |
| **Quick unlock turned off** (Settings choosing **Passphrase**, or `deadbolt touchid off`) | **Deleted** at once and `unlock_method = "passphrase"` written. Settings needs the vault unlocked; `deadbolt touchid off` works while locked and turns off With this Mac too. |
| **This device removed from all its vaults** | **Deleted** when the daemon's vault list is non-empty and this device is no longer a member of any vault in `session.vaults`. |
| **Prompt cancelled, lid closed, lockout, failed match, screen locked or unknown error** | **Kept** (`exit 10` / `exit 11` / `exit 14`). Never wipes enrollment. |

### 4. Protocol, daemon, CLI, app and browser

- **Protocol (`crates/proto/src/daemon/`, re-exported as `deadbolt_client::protocol`):**
  - `Command::UnlockBiometric { timeout_secs: Option<u64> }` runs whichever quick unlock is
    configured.
  - `Command::SettingsSet { unlock_method, passphrase_after_secs, .. }` is what Settings sends;
    `Command::TouchIdSet { enabled: bool }` backs `deadbolt touchid on|off`.
  - `Status` (`crates/proto/src/daemon/status.rs`) carries:
    - `touch_id_available`: Touch ID hardware and an enrolled finger. Cached for 60 s when available and 2 s when not (or on a probe error), warmed at daemon startup and refreshed in the background with `spawn_blocking`, so `status()` never waits on a subprocess, and a Mac waking from clamshell mode or reconnecting a Touch ID keyboard recovers without a daemon restart.
    - `enclave_available`: a Secure Enclave and a boot session UUID, needed for With this Mac.
    - `unlock_method` and `passphrase_after_secs` (`None` means never for Touch ID, until restart for With this Mac).
    - `touch_id_enabled`, `touch_id_ready`, `touch_id_reset`: the Touch ID-only view.
    - `quick_unlock_ready`: the configured mode is available and the slot (tracked in daemon memory, so `status()` never opens the store) matches it, is within `passphrase_after`, and for With this Mac matches the current boot session.
    - `quick_unlock_reset`: quick unlock is on and was enrolled on this store, but the slot has since expired or been wiped, so the UI asks for the passphrase rather than showing the first-time *"Enter your passphrase once to finish setting up quick unlock."*
- **Concurrency, timeout, and cancellation (`crates/cli/src/daemon`):**
  - Interactive `unseal` runs outside `Daemon::transition` while locked with a 60 s deadline
    (`PROMPT_TIMEOUT`).
  - Concurrent `UnlockBiometric` requests coalesce onto the single in-flight prompt, and the
    in-flight entry is cleared before broadcasting the outcome to waiters.
  - A passphrase `Unlock` (once the passphrase has opened the store; a wrong one leaves the prompt
    up), `Lock`, `TouchIdSet`, `SettingsSet`, `Stop`, or `Daemon` drop cancels any in-flight Touch
    ID prompt immediately, killing and reaping `deadbolt-enclave` to dismiss the macOS sheet.
  - While unlocked, `Unlock` and `UnlockBiometric` set a shorter idle timeout at once; a longer one,
    or never, only with the right passphrase or after a Touch ID prompt succeeds. A request joining
    another's prompt may only shorten the timeout that request set.
  - After a user-cancelled prompt, a 2 s cooldown prevents rapid window-focus or summon events from
    immediately re-prompting; programmatic cancellations do not arm the cooldown.
- **Sleep and screen lock:** `deadbolt-enclave watch` reports sleep, screen lock and unlock, session
  resign and HID idle time to the daemon (`crates/cli/src/daemon/system.rs`). Sleep and screen lock
  lock the vault according to `lock_on_sleep` and `lock_on_screen_lock`; screen unlock is passed to the app as
  `Change::ScreenUnlocked`.
- **CLI (`crates/cli`):**
  - `deadbolt touchid on` / `deadbolt touchid off` / `deadbolt touchid status`.
  - `deadbolt unlock` (and the automatic unlock before other commands) tries
    `Command::UnlockBiometric` first when `status.quick_unlock_ready` is true and none of
    `--passphrase-stdin`, `DEADBOLT_PASSPHRASE` or `SSH_CONNECTION` is set. On cancel or failure it
    falls back to the passphrase prompt, printing the reason (or the reset message) on a terminal.
- **App (`crates/app`):**
  - **Settings:** a **Quick unlock** choice (Off, Touch ID, With this Mac, offering only
    what this Mac supports) and, while one is on, an **Ask for passphrase** choice for
    `passphrase_after`.
  - **Lock screen:** a **Use Touch ID** or **Unlock with this Mac** button beside **Unlock** when
    `quick_unlock_ready`, with the passphrase field focused as the fallback, and the reset or
    finish-setup line when one applies.
  - **Auto-prompt:** the app runs `Job::UnlockBiometric` once when it launches focused into a locked
    store, when the locked main window regains focus, when the screen unlocks while the locked
    window is frontmost (`Change::ScreenUnlocked`), and when the Quick Panel is summoned while
    locked. If the store locks while the main window stays focused (⌘L, an idle timeout while
    frontmost), it waits for a click, `⏎` on an empty passphrase field, or the window being
    refocused.
  - **Quick Panel:** while locked, offers quick unlock alongside the passphrase field. After a
    successful Touch ID it takes key focus back and re-arms dismiss-on-blur; if it lost focus during
    the sheet and is still unfocused when a cancel or failure lands, it dismisses itself.
- **Browser:** the extension's locked menu sends `unlock-prompt` to the native host
  (`crates/cli/src/browser/host/unlock.rs`), which runs quick unlock when it's ready and otherwise
  brings Deadbolt's window forward for the passphrase. The passphrase is never typed in the browser.
