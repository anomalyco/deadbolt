# Android app

Deadbolt for Android (`android/`): a Kotlin and Jetpack Compose app,
`com.anomaly.deadbolt`. Android 8.0 or later (minSdk 26, targetSdk 35),
`arm64-v8a` only, shipped as a single signed APK. It follows the iOS app
(docs/ios.md): the same tabs, item rules, approvals sheet and zero-KDF
AutoFill, in Material 3 on Deadbolt's obsidian palette.

## Two Rust libraries

The APK links two Rust libraries through UniFFI's Kotlin bindings over JNA:

- **`libdeadbolt_mobile.so`** (`crates/mobile`, `uniffi.deadbolt_mobile`):
  the full member core the app runs. Argon2id and biometric slots, item
  CRUD, the importer, `otpauth:` parsing, iroh direct sync, pairing,
  approvals, and repacking each vault's `gen-<n>.pack` for AutoFill.
- **`libdeadbolt_viewer.so`** (`crates/viewer`, `uniffi.deadbolt_viewer`):
  the zero-KDF, read-only pack reader AutoFill uses. It opens a pack with a
  pack-scoped `ViewerKeyBundle` (never `K_e` or `D_sign`), so filling a form
  costs one BiometricPrompt and no Argon2id. It links no `argon2`, `tokio`,
  `iroh` or network.

Inside the app:

- **One state holder.** `VaultController` owns the `MobileSession` and one
  `StateFlow<VaultUiState>`; its work is split into `Vault*Ops` helpers
  (items, OTP links, import, pairing, sync, biometrics, approvals). Every FFI
  call runs off the main thread.
- **`BiometricKeyStore`** wraps the session's biometric slot key with an
  AES-256-GCM Android Keystore key (`deadbolt_biometric_wrap`), which needs
  a fresh `BIOMETRIC_STRONG` `BiometricPrompt` for every use and is
  invalidated by a new enrollment.
- **`AutofillKeyStore`** seals each vault's 173-byte `ViewerKeyBundle` under
  a fresh AES-256-GCM key, wrapped by a non-exportable RSA-2048 Keystore key
  (OAEP-SHA256, per-use `BIOMETRIC_STRONG`). Sealing needs only the public
  key, so repacking never prompts; only AutoFill's unwrap does.
- **`IrohReachabilityService`** is a `dataSync` foreground service that keeps
  the process, and so the session's iroh endpoint, alive while waiting for
  approvals.

## Storage

- `filesDir/deadbolt` is the Rust data directory (`VaultController.dataDir`):
  the device's Argon2id passphrase slot, its biometric slot, and each vault's
  logs, packs and `outbox/`. App-private, never on external storage.
- `SharedPreferences` `"deadbolt.ui"` holds non-secret UI choices (Stay
  reachable); `"deadbolt.biometric"` holds only the Keystore-wrapped
  biometric key's IV and ciphertext; `"deadbolt.autofill"` holds each
  vault's secret-free manifest (name, directory, expiry) beside its
  RSA-wrapped AES key, IV and sealed bundle. A new biometric enrollment
  invalidates both Keystore keys: unlock falls back to the passphrase, and
  AutoFill waits for the app's next unlock to reseal.
- `SecureClipboard` marks copied secrets `EXTRA_IS_SENSITIVE` (Android 13+
  hides the preview and keeps them off clipboard sync) and clears them after
  30 s, unless another copy replaced them; locking clears at once.

## Items

- **Items** lists the selected vault's live items. Filters: **Favorites**,
  a `#tag` (with counts) and a kind, all in the schema's order; search
  narrows within them.
- **Item detail** shows fields in schema order. Tapping a field copies it;
  secrets stay masked until revealed and hide again as soon as the app is
  paused or stopped (`onAppBackgrounded` bumps `secretsHideTick`), so the
  app switcher never shows one. A TOTP code counts down on a ring; passkeys
  are read-only.
- **Recently Deleted** lists deleted items with **Restore**.
- **Generator** (item editor): a random password (length, symbols) or a
  pronounceable passphrase.
- **`otpauth:` links**: an `otpauth://` or `apple-otpauth://` link opened on
  the phone, a scanned QR code or a pasted link opens **Add code**, which
  suggests logins for its issuer, adds the code to one, or creates a login
  with it. A link that arrives while locked waits for the unlock.
- **Live refresh**: the controller polls `networkStatus` every 2 s; when
  `receivedSeq` moves (another device synced into this one) it reloads
  vaults, items and devices and reseals AutoFill at once.

## Importing

Settings › **Import passwords…** takes 1Password (`.1pux` or CSV),
Bitwarden (JSON, passkeys included, or CSV), Apple Passwords, Chrome and
Firefox exports. The file is read off the main thread, capped at 50 MB (a
`.1pux` is unzipped to its `export.data` under the same cap), and parsed in
Rust (`mobileParseImport`). The preview is secret-free: the source, counts
by kind, the target vault, how many are already in it (**Skip
duplicates**), and what won't be imported and why. The run reports what it
imported, skipped and failed, with the first error. Closing the sheet
mid-run lets it finish.

## Getting a vault onto the phone

Pairing goes one way (`deadbolt/pair/4`, docs/design.md): the device already
in the vault shows a code, the new device enters it, and that is the whole
approval.

- **First run.** As the desktop's: Welcome shows **Create a vault** and
  **Join from another device**. Each step after it has **Back**, which
  returns to Welcome and forgets what was typed (the join's passphrase has
  **Cancel**, back to its code). The device takes its name
  from `Build.MODEL`; nothing asks for it.
- **Join from another device** asks for the code first: the four words in a
  monospaced field, or **Scan** (Google's code scanner, no camera permission)
  for a phone's QR code or a desktop's `dbjoin1:` invite. A whole code
  pasted or scanned moves on by itself; **Get a code from** (App, Mobile,
  CLI) says where to find one. **Join** runs the pairing at once on a fresh
  device key (`MobilePendingJoin`, `startJoinOnboarding`; the daemon's
  "Welcome & passphrase last"): the vault arrives and waits in memory, and
  only then **Create a passphrase** and **Open vault** (`finishJoin`) set
  the device up on that key and store it. Back while it runs, or **Cancel**
  on the passphrase, discards it and saves nothing (Cancel says "Join
  cancelled. Nothing was saved." under the code). A failed join stays on
  the code, kept, with the reason as one line under it, and a retry reuses
  the key, so the inviter never adds it twice. A device set up by an earlier
  attempt joins straight from the code.
- **Join a vault…** (vault switcher) takes the same code once unlocked. A
  `dbjoin1:` link opened on the phone opens it with the invite filled in;
  nothing joins until **Join** is tapped. Words join over iroh (`joinIroh`);
  an invite goes through `inspectQrInvite` and `acceptQrInvite` (every
  offered vault not here yet).
- **Add device** (Devices tab): `startIrohAdd` shows the selected vault's
  four words and their QR code; `waitForDevice` waits for the new device,
  says who joined with a quiet **Remove**, then closes. Closing ends the
  code.
- **Devices** lists the vault's devices, online or how long since seen;
  any other one can be removed. This device leaves with Settings › **Leave
  vault…**, or **Delete vault…** when it's the only member.
- **Create a vault** sets up the device with **Create a passphrase** and
  creates `personal`. Its 24-word recovery kit is shown once, with no copy
  button.
- **Disaster recovery** isn't on Android: run `deadbolt recover` with the 24
  words on a computer, then join the phone from it.

## Sync

Sync is direct, with the vaults' other devices over iroh (`syncPeers`):
after unlock, after every write (`backgroundPush`), and from Settings ›
**Sync now**. There is no remote storage on Android yet. Settings › Sync
shows the last run's outcome ("Synced", "Synced with 1 of 2 devices", "No
devices reachable"), when it ran, how many devices are connected, the
direct and approval errors, and each device it tried: **Synced** or **Not
reachable**, with that device's error under it.

## Approvals from other devices

Requests arrive only while the app is unlocked and its process is alive:
there are no push notifications. The 2 s poll also reads
`pendingApprovals`; with Stay reachable the foreground notification shows
the count.

- **The banner** sits above the bottom bar (Items, Devices, Settings): who's
  asking in the newest request, its vault and an `m:ss` countdown; "+N"
  steps through the others. Tapping it opens the sheet.
- **The sheet** heads with only what the vault verified: "<device> is
  asking for a secret", the vault, the destination, and a bar draining to
  expiry, when it closes itself. What it shares follows; a `--match`
  request lists up to five candidates and needs one picked. What the caller
  wrote (purpose, command, caller, delivery, query) is quoted in monospace
  under **Caller-supplied · not verified**. With several pending, pills at
  the top switch between them.
- **Allow once** and **Allow 15 min** run a fresh `BIOMETRIC_STRONG`
  `BiometricPrompt` immediately before `decideApproval`; Rust refuses
  `allow` without it. Dismissing the prompt leaves the request pending.
  **Deny** signs and sends at once, with no prompt; without biometrics it's
  the only choice ("No biometrics: Deny only.").

## AutoFill

`DeadboltAutofillService` (Settings › **Use Deadbolt for AutoFill** opens
Android's picker) never fills a secret itself and never saves what an app
submits. On a login form it offers one "Unlock Deadbolt" entry whose
authentication intent starts `AutofillAuthActivity` with the web domain or
package and the username, password and one-time-code field ids.

`AutofillAuthActivity` (`FLAG_SECURE`, excluded from Recents) runs one
BiometricPrompt over `AutofillKeyStore`'s RSA cipher, unwraps each unexpired
bundle, opens it with `ViewerHandle.open` and zeroes the bundle. If the
Keystore allows only one unwrap per prompt, the other vaults stay behind
**Unlock N more vaults**. It lists the site's logins (`lookupSite`), or
every login (`list`) for an app or with **Show all logins**. Only the tapped
login's secrets are read (`fillSecret`, `totpCode`); `touchUsed` queues its
last-used time to `outbox/`, and the activity answers with a one-dataset
`FillResponse` and closes every handle.

The app reseals every member vault's bundle (`repackForAutofill`) after
unlock and whenever another device syncs in, draining `outbox/` first.
Locking never clears them, so AutoFill works while the app is locked;
Settings shows "Ready for N vaults", or why not.

## Locking, the clipboard and the foreground service

- `FLAG_SECURE` keeps passwords, Add device codes, approvals and the
  recovery kit out of screenshots and the Recents thumbnail, in the app and
  in AutoFill's activity.
- **Lock now** (Settings) and a `Locked` error from Rust lock: polling stops,
  the clipboard clears, the reachability service stops, and `lock()` and
  `close()` zeroize the session's keys off the main thread.
- **Stay reachable** (Settings) starts `IrohReachabilityService` with a
  low-importance notification (Android 13+ asks for notifications first);
  without it Android may suspend the process in the background. Android 15
  caps `dataSync` services at six hours a day: `onTimeout` turns Stay
  reachable off and stops the service.

## Building

Needs the Android SDK and NDK (`source ~/android-toolchain/env.sh`), JDK 17,
and Rust with the `aarch64-linux-android` target.

```sh
cd android
./build-apk.sh                # both Rust libraries, bindings, signed release APK
SKIP_RUST=1 ./build-apk.sh    # reuse the built libdeadbolt_mobile.so and libdeadbolt_viewer.so
DEBUG=1 ./build-apk.sh        # debug APK and unit tests (app/src/test), unsigned
```

The release APK lands in `app/build/outputs/apk/release/` and `dist/` (with
its `.sha256` and a download page); `android/README.md` covers the rest.

## Shipping checklist

- Signing: `deadbolt-release.jks` and `keystore.properties` stay on the
  build machine, gitignored.
- `isMinifyEnabled = false`: JNA and UniFFI's reflection and native callbacks
  must never be stripped.
- 16 KB pages: both libraries are linked with
  `-Wl,-z,max-page-size=16384`; check the APK with
  `zipalign -c -P 16 -v 4` and the libraries with `llvm-readelf -lW`.
  `arm64-v8a` only.
- No analytics, trackers or crash reporters; the only network is iroh to
  the user's own devices.