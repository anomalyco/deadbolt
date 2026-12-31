# Releasing Deadbolt

One run of the **Release** workflow (`.github/workflows/release.yml`) builds,
signs, verifies and publishes every desktop artifact from one commit to the
Anomaly release service (`https://anoma.ly/release`, app `deadbolt`; its
registry entry is `registry/deadbolt.json` in `anomalyco/release`).

| Channel | How | Version | Publishes |
| --- | --- | --- | --- |
| `check` | `gh workflow run release.yml --ref dev -f channel=check` | `0.0.0-check-<run>` (no channel stamped) | nothing: builds, signs, notarizes and verifies only |
| `dev` | `gh workflow run release.yml --ref dev -f channel=dev` | `0.0.0-dev-<run>[.<attempt>]` | release service `dev`, npm `@deadbolt/cli@dev` |
| `stable` | `git tag vX.Y.Z && git push origin vX.Y.Z` | `X.Y.Z` | release service `stable`, npm `latest`, GitHub release, Homebrew |

`blood run tools.main -- stamp-version <version> [channel]` writes the
version and channel into `apps/deadbolt/main.blood` (`VERSION`,
`BUILD_CHANNEL`, `BUILD_VARIANT`) before each build, and `stamp-manifest`
writes the version into the built `extension/dist/manifest.json`; neither is
committed. `deadbolt version` prints `deadbolt <v> (<channel>)`.

## Jobs

```text
plan             channel, version, notes                                      [no secrets]
build-linux-*    deadbolt (glibc 2.34+) + deadbolt-ui (2.38+)                   [no secrets]
build-windows    deadbolt.exe + deadbolt-ui.exe (zip and bare)               [no secrets]
build-macos      thin arm64/x64 CLI + enclave helper; universal Deadbolt.app
                 (Contents/Helpers/deadbolt, deadbolt-enclave), ad hoc        [no secrets]
build-extension  Chrome Web Store zip of extension/dist (blood-web popup, version stamped) [no secrets]
build-android    db_ffi (android-arm64 + host), unit tests, unsigned APK + AAB [no secrets]
build-ios        DeadboltCore.xcframework, unsigned device .xcarchive          [no secrets]
sign-macos       Developer ID sign, notarize, staple; zip + DMG               [release env]
verify-macos     Gatekeeper, staples, code identities, launch                [no secrets]
build-npm        @deadbolt/cli + 4 platform packages, install-checked;
                 Homebrew formula + cask rendered and syntax-checked          [no secrets]
publish          cli, desktop, extension to anoma.ly/release (OIDC)          [release env]
publish-npm      npm trusted publishing (OIDC, provenance)                   [release env]
github           stable: GitHub release with every file + SHA256SUMS         [contents: write]
homebrew         stable: formula + cask to anomalyco/homebrew-tap            [release env]
```

- Build jobs run repository code with no environment, secret or id-token.
- `release`-environment jobs check out only `.github/release/` and run only
  those scripts and SHA-pinned actions on artifacts they treat as data.
  Signing material comes from AWS Secrets Manager through OIDC (role
  `github/deadbolt-release`: `shared/APPLE_SIGNING_CERTIFICATE`,
  `shared/APPLE_NOTARY_KEY`, `shared/HOMEBREW_TAP_DEPLOY_KEY`) plus the
  environment variables `APPLE_NOTARY_KEY_ID` / `APPLE_NOTARY_ISSUER_ID`; the
  release service and npm take the job's OIDC token. No repository secrets.
- Every artifact carries a `SHA256SUMS` whose digest its job reports; every
  consumer checks it (`verify-artifacts.sh`), and `assemble.sh` accepts only
  this version's file names.
- `.github/release/*.sh` are the only shell scripts besides
  `scripts/install-toolchain.sh`: the release boundary must run without the
  repository's toolchain.

## Mobile

- iOS ships through Xcode Cloud (`ios/ci_scripts/ci_post_clone.sh`): the
  internal workflow on dev goes to TestFlight; an `ios-release-<X.Y.Z>` tag
  stamps a public version. Its signing lives in App Store Connect, not here.
  `.github/workflows/ios.yml` builds and tests the Simulator targets;
  `build-ios` here archives the app and its extensions for devices, unsigned
  (artifact `build-ios`), so every check run proves the device build.
- Android: `build-android` makes an unsigned `deadbolt-<v>-android-arm64-unsigned.apk`
  and `.aab` (artifact `build-android`). Publishing needs a Play upload key
  and a Play Console service account in AWS Secrets Manager (role
  `github/deadbolt-release`) and a signing/publish job; neither exists yet.

## Release service targets

| Artifact | Target | File |
| --- | --- | --- |
| `cli` | `linux-{x64,arm64}`, `macos-{arm64,x64}`, `windows-x64` | `deadbolt-<v>-<os>-<arch>.tar.gz` / `.zip` |
| | `<target>-bin` | bare `deadbolt[.exe]` (the updater's file) |
| `desktop` | `macos-{arm64,x64}` / `-dmg` | `Deadbolt-<v>-macos-universal.zip` / `.dmg` |
| | `linux-{x64,arm64}`, `windows-x64` | the CLI tarball / zip (it carries `deadbolt-ui`) |
| | `linux-{x64,arm64}-bin`, `windows-x64-bin` | bare `deadbolt-ui[.exe]` (the updater's file) |
| `extension` | `chromium` | `deadbolt-extension-<v>.zip` |

`site/public/install` and `install.ps1` read the `cli` manifest.

## Updater

`deadbolt update [--check] [--channel dev|stable] [--url BASE] [--target PATH]`
(`apps/deadbolt/update_ops.blood`) follows the release protocol's client
rules: versions are compared only for equality, a different channel is an
explicit switch, `required` installs at once, and otherwise a per-install
rollout bucket (kept beside the vault registry) must be under
`rollout_percent`. Every download must match the manifest's size and SHA-256.

- A plain install replaces `deadbolt` atomically from `cli/<target>-bin`, then
  a `deadbolt-ui` beside it from `desktop/<target>-bin` when the desktop
  release has the same version.
- `Deadbolt.app/Contents/Helpers/deadbolt` (or the app itself) replaces the
  whole bundle from `desktop/macos-<arch>`, which must pass
  `codesign --verify --deep --strict` against Deadbolt's Developer ID and be
  notarized; the old bundle is put back on any failure.
- On macOS a channel build only accepts a `deadbolt` signed by Deadbolt's
  Developer ID (`anomaly.blood-deadbolt.cli`, team `5NZ4Q7NXJ4`).
- Homebrew, npm, Nix and `/usr` installs get their package manager's command
  instead. Source builds have no channel and need `--channel`.
There is no static musl build: the native crypto backend (`crypto.awslc`)
ships no musl archive, so Alpine and glibc older than 2.34 are unsupported.
