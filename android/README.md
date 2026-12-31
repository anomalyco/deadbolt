# Deadbolt for Android

Kotlin + Jetpack Compose client on the Blood core. One screen per phase:
onboarding (create the first vault), unlock (passphrase or biometrics), then
Items and Settings under the vault switcher. Deadbolt is also an Android
AutoFill service.

## How it talks to the core

The core is `pkg/db_ffi` (Blood), built as `libdeadbolt_core.so` and called
through JNA. The app uses the same device API as iOS, `dbf_mobile_call`
(`pkg/db_mobile`): one JSON request in, a parked JSON response out.

- `core/Core.kt` — the JNA binding: `Core.mobile(op, fields)` for the device API,
  `Core.call(op, fields)` for stateless engine ops (TOTP, templates, import).
- `core/MobileSession.kt` — this device: one passphrase opens the keyring in
  `files/deadbolt/device/` (Argon2id), which holds each vault's random password and
  secret key; the vaults are real Deadbolt vault folders under `device/vaults/<id>/`.
- `core/ItemMapping.kt` — device-API JSON to app models. App kinds and field names
  are the core's template ids (`login`, `credit_card`, `totp_seed`, ...).
- `state/VaultSyncOps.kt` — sync and pairing over blood-p2p (relay `p2p.anoma.ly`):
  a sync round dials the vault's other devices after unlock and on "Sync now"; while
  the app is open and unlocked it listens (one-minute windows) so they can sync with
  it; "Add a device" hosts a four-word code; "Join a vault" (and "Join with a code" on
  first run) types another device's code.
- `crypto/BiometricKeyStore.kt` — biometric unlock: the passphrase sealed
  under a biometric-bound Keystore key (fresh BiometricPrompt per use).
- `autofill/` + `ui/AutofillAuthActivity.kt` — the AutoFill service offers
  "Unlock Deadbolt"; the activity unseals the passphrase with biometrics,
  opens the vaults in the core, matches logins by site or app package and
  fills the chosen one.
- `state/VaultController.kt` — single StateFlow state holder; every core call
  runs on Dispatchers.IO.

## Build

```sh
source ~/android-toolchain/env.sh
./android/build-apk.sh              # Blood core .so, unit tests, signed release APK
SKIP_CORE=1 ./android/build-apk.sh  # reuse the built libdeadbolt_core.so
DEBUG=1 ./android/build-apk.sh      # debug APK + unit tests, no signing
```

`build-apk.sh` installs the pinned Blood toolchain, builds `db_ffi` for
`android-arm64` into `app/src/main/jniLibs/arm64-v8a/` and for the host into
`app/build/host-core/`. The JVM unit tests load that host build through JNA,
so `CoreRoundTripTest` runs the real core: set up the device, create a vault,
add an item, unlock from disk, read it back.

`LivePairSyncTest` pairs two devices in one JVM over the real relay with a
four-word code and syncs items both ways. It is opt-in:

```sh
cd android && DEADBOLT_LIVE_RELAY=prod gradle :app:testDebugUnitTest --tests '*LivePairSyncTest*'
```

Outputs:

- `app/build/outputs/apk/release/app-release.apk` — signed release.
- `dist/deadbolt-android.apk` + `.sha256` + `index.html`.

## Notes

- `arm64-v8a` only: Blood v0.0.28 has no `x86_64` Android target (`--target`
  accepts `android-arm64` only), so x86_64 emulators can't load the core. Use an
  arm64 device or emulator.
- Blood links the Android cdylib with 16 KB-aligned `LOAD` segments for
  Android 15+ devices; check with `llvm-readelf -lW` and the APK with
  `zipalign -c -P 16 -v 4`.
- Release is `isMinifyEnabled = false`: JNA's reflection must not be stripped.
- The phone only answers sync rounds while the app is open; with it closed,
  other devices see it as offline until the next unlock.
- The local signing keystore (`deadbolt-release.jks`) and `keystore.properties`
  are machine-local and gitignored.
