# Deadbolt for Android

Kotlin + Jetpack Compose client on the Blood core. One screen per phase:
onboarding (create the first vault), unlock (passphrase or biometrics), then
Items and Settings under the vault switcher. Deadbolt is also an Android
AutoFill service.

## How it talks to the core

The vault engine is `pkg/db_ffi` (Blood), built as `libdeadbolt_core.so` and
called through JNA with one JSON-in / JSON-out function, `dbf_call`. The engine
is stateless: the app owns storage, randomness and the clock.

- `core/Core.kt` — the JNA binding and `Core.call(op, fields)`.
- `core/MobileSession.kt` — this device's vaults: one file per vault under
  `files/deadbolt/vaults/<id>.json` (name, sealed secret key, the engine's
  encrypted state blob). Unlock runs Argon2id once per vault in the core and
  keeps only the unlock keys; every write re-seals under a fresh nonce and
  replaces the file atomically.
- `core/ItemMapping.kt` — app kinds and fields to engine items. Kinds and field
  names are the core's template ids (`login`, `credit_card`, `totp_seed`, ...).
- `crypto/DeviceSecretBox.kt` — each vault's secret key, sealed under a
  non-exportable Android Keystore key.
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
so `CoreRoundTripTest` runs the real engine: create a vault, add an item,
unlock from disk, read it back.

Outputs:

- `app/build/outputs/apk/release/app-release.apk` — signed release.
- `dist/deadbolt-android.apk` + `.sha256` + `index.html`.

## Notes

- `arm64-v8a` only: Blood v0.0.28 has no `x86_64` Android target, so x86_64
  emulators can't load the core. Use an arm64 device or emulator.
- Blood links the Android cdylib with 16 KB-aligned `LOAD` segments for
  Android 15+ devices; check with `llvm-readelf -lW` and the APK with
  `zipalign -c -P 16 -v 4`.
- Release is `isMinifyEnabled = false`: JNA's reflection must not be stripped.
- No sync or pairing yet: vaults live on this device only until the Blood
  P2P transport lands in the core.
- The local signing keystore (`deadbolt-release.jks`) and `keystore.properties`
  are machine-local and gitignored.
