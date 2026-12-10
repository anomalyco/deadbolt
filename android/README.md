# Deadbolt for Android

Minimal dark Android client for the Deadbolt v2 mobile core. Kotlin + Jetpack
Compose, one screen per phase: onboarding, unlock, then a three-tab shell
(Vault, Approvals, Network).

## Layout

- `app/src/main/java/uniffi/deadbolt_mobile/` — generated UniFFI Kotlin bindings (do not edit; regenerate).
- `app/src/main/jniLibs/arm64-v8a/libdeadbolt_mobile.so` — release mobile core.
- `app/src/main/java/com/anomaly/deadbolt/crypto/BiometricKeyStore.kt` — Android Keystore AES-256-GCM wrapping of the biometric slot key.
- `.../service/IrohReachabilityService.kt` — dataSync foreground service keeping iroh reachable.
- `.../state/VaultController.kt` — single StateFlow state holder; all FFI calls on Dispatchers.IO.
- `.../ui/` — Compose screens: onboarding, unlock, shell, vault, approvals, network.
- `build-apk.sh` — reproducible signed release build + `dist/` download page.

## Build

```sh
source ~/android-toolchain/env.sh
cd android
./build-apk.sh                # builds the Rust core too
SKIP_RUST=1 ./build-apk.sh    # reuse target/aarch64-linux-android/release/libdeadbolt_mobile.so
```

Outputs:

- `app/build/outputs/apk/release/app-release.apk` — signed release.
- `dist/deadbolt-android.apk` + `.sha256` + `index.html`.

The release cdylib is built with `strip = true`, so the bindings are generated
from the unstripped `.rlib`. UniFFI 0.32.2 emits a Rust error variant field
named `message` that collides with `Throwable.message` in Kotlin 2.0;
`build-apk.sh` deterministically renames it to `detail` and rewires the
generated converter. Remove that step once the toolchain is upgraded.

## Serve on the LAN

```sh
nohup python3 -m http.server 8787 --bind 0.0.0.0 \
  --directory "$HOME/work/deadbolt/android/dist" >/tmp/deadbolt-apk-http.log 2>&1 </dev/null &
```

Open `http://<mac-lan-ip>:8787/` on the phone and tap Download APK.

## Notes

- Release is `isMinifyEnabled = false`: JNA + UniFFI reflection and native
  callbacks must never be stripped.
- `arm64-v8a` only. The Rust `.so` is currently 4 KB-page aligned; rebuild
  with `-Wl,-z,max-page-size=16384` for 16 KB-page devices / Play submission.
- `dataSync` foreground services are time-limited on Android 15 (targetSdk 35).
- The local signing keystore (`deadbolt-release.jks`) and `keystore.properties`
  are machine-local and gitignored.
