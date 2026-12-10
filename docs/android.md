# Android app

Deadbolt for Android (`android/`): a Kotlin and Jetpack Compose app,
`com.anomaly.deadbolt`. Android 8.0 or later (minSdk 26, targetSdk 35),
`arm64-v8a` only, shipped as a single signed APK.

## One binary, one Rust library

The APK links one Rust library, `libdeadbolt_mobile.so` (`crates/mobile`),
through UniFFI's Kotlin bindings over JNA. There is no AutoFill service and
no second library.

- **One state holder.** `VaultController` owns the `MobileSession` and one
  `StateFlow<VaultUiState>`; every FFI call runs off the main thread.
- **`BiometricKeyStore`** wraps the session's biometric slot key with an
  AES-256-GCM Android Keystore key (`deadbolt_biometric_wrap`), which needs
  a fresh `BIOMETRIC_STRONG` `BiometricPrompt` for every use and is
  invalidated by a new enrollment.
- **`IrohReachabilityService`** is a `dataSync` foreground service that keeps
  the process, and so the session's iroh endpoint, alive while waiting for
  approvals.

## Storage

- `filesDir/deadbolt` is the Rust data directory (`VaultController.dataDir`):
  the device's Argon2id passphrase slot, its biometric slot, and each vault's
  packs. App-private, never on external storage.
- `SharedPreferences` `"deadbolt.ui"` holds non-secret UI choices (Stay
  reachable); `"deadbolt.biometric"` holds only the Keystore-wrapped
  biometric key's IV and ciphertext. A new enrollment invalidates the
  Keystore key and unlock falls back to the passphrase.
- `SecureClipboard` marks copied secrets `EXTRA_IS_SENSITIVE` (Android 13+
  hides the preview and keeps them off clipboard sync) and clears them after
  30 s, unless another copy replaced them; locking clears at once.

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
  on the passphrase, discards it and saves nothing. A failed join stays on
  the code, kept, with the reason as one line under it, and a retry reuses
  the key, so the inviter never adds it twice. A device set up by an earlier
  attempt joins straight from the code.
- **Join a vault…** (vault switcher) takes the same code once unlocked.
  Words join over iroh (`joinIroh`); an invite goes through
  `inspectQrInvite` and `acceptQrInvite` (every offered vault not here yet).
- **Add device** (Devices tab): `startIrohAdd` shows the selected vault's
  four words and their QR code; `waitForDevice` waits for the new device,
  says who joined with a quiet **Remove**, then closes. Closing ends the
  code.
- **Devices** lists the vault's devices, online or how long since seen
  (`DeviceSeen`); any other one can be removed. This device leaves with
  Settings › **Leave vault…** (`leaveVault`), or **Delete vault…** when it's
  the only member.
- **The vault switcher** picks the vault every tab shows, kept as the
  default for the next unlock, and ends with **New vault…** and **Join a
  vault…**.
- **Sync** is direct, with the vaults' other devices (`syncPeers`): after
  unlock, after every write, and about every 16 s while unlocked, when a
  vault has another member. There is no remote storage on Android yet.
- **Create a vault** sets up the device with **Create a passphrase** (typed
  twice; a strength meter reads Too short, Weak, Fair or Strong) and creates
  `personal`. Its 24-word recovery kit is shown once, behind "I’ve saved these
  words", with no copy button.
- **Disaster recovery** isn't on Android: run `deadbolt recover` with the 24
  words on a computer, then join the phone from it.

## Approvals from other devices

Requests arrive only while the app is unlocked and its process is alive:
there are no push notifications. `VaultController` polls `networkStatus` and
`pendingApprovals` every 2 s; the Approvals tab badges the count, and with
Stay reachable the foreground notification shows it.

- **Allow once** and **Allow 15m** run a fresh `BIOMETRIC_STRONG`
  `BiometricPrompt` immediately before `decideApproval(…, uvVerified =
  true)`; Rust refuses `allow` without `uvVerified`. Dismissing the prompt
  leaves the request pending. **Deny** signs and sends at once; without
  enrolled biometrics it's the only choice.
- What the vault verified (origin device, vault, target credential, expiry)
  sits apart from what the caller wrote: caller, purpose, destination and
  command are in caller-supplied boxes headed "Untrusted caller text". A
  `--match` request needs one candidate chosen.

## Locking, the clipboard and the foreground service

- `FLAG_SECURE` keeps passwords, Add device codes and the recovery kit out of
  screenshots and the Recents thumbnail.
- **Lock now** (Settings) and a `Locked` error from Rust lock: polling stops,
  the clipboard clears, the reachability service stops, and `lock()` and
  `close()` zeroize the session's keys off the main thread.
- **Stay reachable** (Settings) starts `IrohReachabilityService` with a
  low-importance notification; without it Android may suspend the process
  in the background. Android 15 time-limits `dataSync` services.

## Building

Needs the Android SDK and NDK (`source ~/android-toolchain/env.sh`), JDK 17,
and Rust with the `aarch64-linux-android` target.

```sh
cd android
./build-apk.sh                # Rust core, bindings, signed release APK
SKIP_RUST=1 ./build-apk.sh    # reuse the built libdeadbolt_mobile.so
DEBUG=1 ./build-apk.sh        # debug APK and unit tests (app/src/test), unsigned
```

The release APK lands in `app/build/outputs/apk/release/` and `dist/` (with
its `.sha256` and a download page); `android/README.md` covers the rest.

## Shipping checklist

- Signing: `deadbolt-release.jks` and `keystore.properties` stay on the
  build machine, gitignored.
- `isMinifyEnabled = false`: JNA and UniFFI's reflection and native callbacks
  must never be stripped.
- 16 KB pages: `libdeadbolt_mobile.so` is linked with
  `-Wl,-z,max-page-size=16384`; check the APK with
  `zipalign -c -P 16 -v 4` and the libraries with `llvm-readelf -lW`.
  `arm64-v8a` only.
- No analytics, trackers or crash reporters; the only network is iroh to
  the user's own devices.
