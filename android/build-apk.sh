#!/usr/bin/env bash
# Reproducible Deadbolt Android release build.
#
#   ./build-apk.sh              # Blood core .so, unit tests, signed release APK, dist/
#   SKIP_CORE=1 ./build-apk.sh  # reuse the already-built libdeadbolt_core.so
#   DEBUG=1 ./build-apk.sh      # debug APK and unit tests only: no keystore, no dist/
#
# Requires the userspace toolchain: source ~/android-toolchain/env.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_DIR="$ROOT/android"
cd "$ROOT"

if [[ -f "$HOME/android-toolchain/env.sh" ]]; then
  # shellcheck disable=SC1090
  source "$HOME/android-toolchain/env.sh"
fi

: "${ANDROID_HOME:?source ~/android-toolchain/env.sh}"
: "${ANDROID_NDK_HOME:?source ~/android-toolchain/env.sh}"

BLOOD_BIN="$(bash scripts/install-toolchain.sh)"
export PATH="$BLOOD_BIN:$PATH"

# 1. The Blood core (pkg/db_ffi) as an arm64 Android cdylib for the APK, and as
#    a host cdylib so the JVM unit tests drive the same engine through JNA.
#    Blood links Android with 16 KB-aligned LOAD segments (Android 15+ pages).
JNI_DIR="$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a"
HOST_DIR="$ANDROID_DIR/app/build/host-core"
case "$(uname -s)" in
  Darwin) HOST_LIB=libdeadbolt_core.dylib ;;
  *) HOST_LIB=libdeadbolt_core.so ;;
esac
if [[ -z "${SKIP_CORE:-}" ]]; then
  mkdir -p "$JNI_DIR" "$HOST_DIR"
  echo "==> building db_ffi for android-arm64"
  blood --no-color build db_ffi.main --target android-arm64 --emit cdylib --release \
    -o "$JNI_DIR/libdeadbolt_core.so"
  echo "==> building db_ffi for the host (JVM tests)"
  blood --no-color build db_ffi.main --emit cdylib --release -o "$HOST_DIR/$HOST_LIB"
fi
[[ -f "$JNI_DIR/libdeadbolt_core.so" ]] || { echo "missing $JNI_DIR/libdeadbolt_core.so" >&2; exit 1; }

if [[ -n "${DEBUG:-}" ]]; then
  echo "==> assembling debug APK and running unit tests"
  (cd "$ANDROID_DIR" && gradle :app:assembleDebug :app:testDebugUnitTest --console=plain)
  echo "APK: $ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
  exit 0
fi

# 2. Local release keystore (generated once per machine, never committed).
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

# 3. Unit tests (the core round trip included), then the signed release APK
#    (R8 off so JNA is never stripped).
echo "==> unit tests and release APK"
(cd "$ANDROID_DIR" && gradle :app:testReleaseUnitTest :app:assembleRelease --console=plain)

APK="$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk"
[[ -f "$APK" ]] || { echo "missing $APK" >&2; exit 1; }

# 4. Publish to android/dist with checksum + one-tap download page.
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
