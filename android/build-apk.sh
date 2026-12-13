#!/usr/bin/env bash
# Reproducible Deadbolt Android release build.
#
#   ./build-apk.sh            # build .so, bindings, signed release APK, dist/
#   SKIP_RUST=1 ./build-apk.sh  # reuse an already-built libdeadbolt_mobile.so
#   DEBUG=1 ./build-apk.sh      # debug APK and unit tests only: no keystore, no dist/
#
# Requires the userspace toolchain: source ~/android-toolchain/env.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_DIR="$ROOT/android"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if [[ -f "$HOME/android-toolchain/env.sh" ]]; then
  # shellcheck disable=SC1090
  source "$HOME/android-toolchain/env.sh"
fi

: "${ANDROID_HOME:?source ~/android-toolchain/env.sh}"
: "${ANDROID_NDK_HOME:?source ~/android-toolchain/env.sh}"

TARGET=aarch64-linux-android
case "$(uname -s)" in
  Darwin) HOST_TAG=darwin-x86_64 ;;
  *) HOST_TAG=linux-x86_64 ;;
esac
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android26-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android26-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android26-clang"

# Android 15+ devices may use 16 KB ELF pages; a 4 KB-aligned LOAD segment is
# rejected there. JNA's libjnidispatch.so already ships 16 KB (0x4000) aligned.
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:+$CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS }-C link-arg=-Wl,-z,max-page-size=16384"

# 1. Native cores (mobile + zero-KDF AutoFill viewer) for arm64 Android. Each
#    library gets its own cargo invocation, as ios/scripts/build.sh does, so
#    Cargo never unifies deadbolt-viewer's `ffi` feature into
#    libdeadbolt_mobile.so: no uniffi_deadbolt_viewer_* symbol may reach the app.
if [[ -z "${SKIP_RUST:-}" ]]; then
  echo "==> building deadbolt-mobile for $TARGET"
  cargo build --release --locked -p deadbolt-mobile --target "$TARGET"
  echo "==> building deadbolt-viewer for $TARGET"
  cargo build --release --locked -p deadbolt-viewer --target "$TARGET"
fi

MOBILE_SO="target/$TARGET/release/libdeadbolt_mobile.so"
MOBILE_RLIB="target/$TARGET/release/libdeadbolt_mobile.rlib"
VIEWER_SO="target/$TARGET/release/libdeadbolt_viewer.so"
VIEWER_RLIB="target/$TARGET/release/libdeadbolt_viewer.rlib"
[[ -f "$MOBILE_SO" && -f "$MOBILE_RLIB" ]] || { echo "missing $MOBILE_SO or $MOBILE_RLIB" >&2; exit 1; }
[[ -f "$VIEWER_SO" && -f "$VIEWER_RLIB" ]] || { echo "missing $VIEWER_SO or $VIEWER_RLIB" >&2; exit 1; }

# 2. UniFFI Kotlin bindings. The release cdylib is stripped (profile strip = true),
#    so read the metadata from the unstripped rlib instead.
echo "==> generating Kotlin bindings"
CARGO_TARGET_DIR=target/uniffi-bindgen cargo build \
  --manifest-path crates/ffi/bindgen/Cargo.toml --locked -q
BINDGEN=target/uniffi-bindgen/debug/uniffi-bindgen
rm -rf "$ANDROID_DIR/app/src/main/java/uniffi"
"$BINDGEN" generate --library "$MOBILE_RLIB" --language kotlin \
  --out-dir "$ANDROID_DIR/app/src/main/java" --no-format
"$BINDGEN" generate --library "$VIEWER_RLIB" --language kotlin \
  --out-dir "$ANDROID_DIR/app/src/main/java" --no-format

# UniFFI 0.32.2 Kotlin codegen emits an error variant field named `message`
# plus an override of Throwable.message, which Kotlin 2.0 rejects as a
# conflicting declaration. Rename the variant field to `detail` and point the
# override + converter at it. (Rust wire format is unchanged: positional.)
python3 - \
  "$ANDROID_DIR/app/src/main/java/uniffi/deadbolt_mobile/deadbolt_mobile.kt":MobileException \
  "$ANDROID_DIR/app/src/main/java/uniffi/deadbolt_viewer/deadbolt_viewer.kt":ViewerException <<'PY'
import sys

for spec in sys.argv[1:]:
    path, exc = spec.rsplit(':', 1)
    text = open(path).read()
    before = text
    text = text.replace(
        '        val `message`: kotlin.String\n'
        f'        ) : {exc}() {{\n'
        '        override val message\n'
        '            get() = "message=${ `message` }"',
        '        val `detail`: kotlin.String\n'
        f'        ) : {exc}() {{\n'
        '        override val message\n'
        '            get() = `detail`',
    )
    text = text.replace(
        'FfiConverterString.allocationSize(value.`message`)',
        'FfiConverterString.allocationSize(value.`detail`)',
    )
    text = text.replace(
        'FfiConverterString.write(value.`message`, buf)',
        'FfiConverterString.write(value.`detail`, buf)',
    )
    if text == before:
        sys.exit(f'uniffi Kotlin patch: {exc} message field not found in {path}')
    open(path, 'w').write(text)
PY

# 3. Stage the arm64 native libraries.
mkdir -p "$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a"
cp "$MOBILE_SO" "$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a/libdeadbolt_mobile.so"
cp "$VIEWER_SO" "$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a/libdeadbolt_viewer.so"

if [[ -n "${DEBUG:-}" ]]; then
  echo "==> assembling debug APK and running unit tests"
  (cd "$ANDROID_DIR" && gradle :app:assembleDebug :app:testDebugUnitTest --console=plain)
  echo "APK: $ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
  exit 0
fi

# 4. Local release keystore (generated once per machine, never committed).
if [[ ! -f "$ANDROID_DIR/deadbolt-release.jks" ]]; then
  echo "==> generating local release keystore"
  keytool -genkeypair -v \
    -keystore "$ANDROID_DIR/deadbolt-release.jks" \
    -alias deadbolt -keyalg RSA -keysize 4096 -validity 10000 \
    -storepass 'Dbtl-R3lease-2026' -keypass 'Dbtl-R3lease-2026' \
    -dname "CN=Deadbolt, OU=Mobile, O=Anomaly, L=San Francisco, ST=CA, C=US" >/dev/null
  cat > "$ANDROID_DIR/keystore.properties" <<'PROPS'
storeFile=deadbolt-release.jks
storePassword=Dbtl-R3lease-2026
keyAlias=deadbolt
keyPassword=Dbtl-R3lease-2026
PROPS
fi

# 5. Build the signed release APK (R8 off so JNA/UniFFI are never stripped).
echo "==> assembling release APK"
(cd "$ANDROID_DIR" && gradle :app:assembleRelease --console=plain)

APK="$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk"
[[ -f "$APK" ]] || { echo "missing $APK" >&2; exit 1; }

# 6. Publish to android/dist with checksum + one-tap download page.
DIST="$ANDROID_DIR/dist"
mkdir -p "$DIST"
cp "$APK" "$DIST/deadbolt-android.apk"
SHA="$( (command -v sha256sum >/dev/null && sha256sum "$DIST/deadbolt-android.apk" || shasum -a 256 "$DIST/deadbolt-android.apk") | awk '{print $1}')"
SIZE="$(wc -c < "$DIST/deadbolt-android.apk" | tr -d ' ')"
echo "$SHA  deadbolt-android.apk" > "$DIST/deadbolt-android.apk.sha256"

cat > "$DIST/index.html" <<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Deadbolt for Android</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #0B0D10; color: #E6EDF3;
    font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    padding: 24px;
  }
  .card {
    width: 100%; max-width: 420px; background: #151921; border: 1px solid #ffffff14;
    border-radius: 20px; padding: 28px;
  }
  .keyhole {
    width: 56px; height: 56px; border-radius: 50%; display: grid; place-items: center;
    background: #5eead41a; border: 1px solid #5eead44d; color: #5EEAD4; font-size: 26px;
    margin-bottom: 18px;
  }
  h1 { font-size: 24px; letter-spacing: -0.4px; margin: 0 0 6px; }
  p { color: #98A3B3; font-size: 14px; margin: 0 0 20px; }
  a.button {
    display: flex; align-items: center; justify-content: center; height: 52px;
    background: #10B981; color: #04120E; border-radius: 14px; text-decoration: none;
    font-weight: 600; font-size: 16px;
  }
  a.button:active { transform: translateY(1px); }
  dl { margin: 22px 0 0; display: grid; grid-template-columns: auto 1fr; gap: 8px 14px; font-size: 12px; }
  dt { color: #98A3B3; }
  dd { margin: 0; color: #E6EDF3; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
  .hint { margin-top: 20px; font-size: 12px; color: #98A3B3; }
  code { background: #ffffff0d; padding: 2px 5px; border-radius: 5px; font-size: 11px; }
</style>
</head>
<body>
  <main class="card">
    <div class="keyhole">&#128274;</div>
    <h1>Deadbolt for Android</h1>
    <p>Signed release APK. arm64-v8a. Tap to download, then open the file to install (allow installs from this browser if asked).</p>
    <a class="button" href="deadbolt-android.apk" download>Download APK</a>
    <dl>
      <dt>Size</dt><dd>$SIZE bytes</dd>
      <dt>SHA-256</dt><dd>$SHA</dd>
    </dl>
    <p class="hint">Verify after download: <code>sha256sum deadbolt-android.apk</code>. Requires Android 8.0+ (API 26) on a 64-bit ARM device.</p>
  </main>
</body>
</html>
HTML

echo
echo "APK:    $DIST/deadbolt-android.apk"
echo "SHA256: $SHA"
echo "SIZE:   $SIZE bytes"
