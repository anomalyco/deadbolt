# iPhone app

Deadbolt for iOS (`ios/`): a SwiftUI app, `Deadbolt.app`
(`anomaly.deadbolt.ios`), and its AutoFill Credential Provider,
`DeadboltAutoFill.appex` (`anomaly.deadbolt.ios.autofill`). iOS 17 or later;
Swift 6 with complete concurrency checking.

## Two binaries, two Rust libraries

| Binary | Links | Holds | Does |
|---|---|---|---|
| `Deadbolt.app` | `libdeadbolt_mobile.a` (`crates/mobile`) | `K_e`, `D_sign`, `D_kem` while unlocked | Unlocks, edits items, syncs with S3/R2/WebDAV, pairs by QR, answers cross-device approvals, drains AutoFill's outbox, repacks `gen-<n>.pack`, writes each vault's `ViewerKeyBundle` |
| `DeadboltAutoFill.appex` | `libdeadbolt_viewer.a` (`crates/viewer`) | One pack's read keys, for one request | Fills passwords and one-time codes, signs and registers passkeys, queues saves to `outbox/` |

- **Never one binary.** `ios/scripts/build.sh` builds each library in its own
  `cargo` call so Cargo can't unify `deadbolt-viewer`'s `ffi` feature into the
  app's archive. The app's target links only `DeadboltMobile.xcframework`; the
  extension's links only `DeadboltViewer.xcframework`. Each XCFramework keeps
  its headers in `Headers/<module>FFI/`, so the two module maps never collide.
- **The extension is small on purpose.** No Argon2id, no Tokio, no network:
  it opens a pack lock-free with a 173-byte bundle, which keeps it far inside
  the extension memory limit.
- **Passkey private keys never reach Swift.** `ViewerHandle.signPasskey` and
  `createPasskey` generate, use and seal keys inside Rust `Zeroizing` memory;
  Swift sees only credential ids, authenticator data, signatures and
  attestation objects.

## Shared storage

App Group `group.anomaly.deadbolt.ios`, Keychain group
`$(AppIdentifierPrefix)anomaly.deadbolt.ios.shared`.

- `<container>/deadbolt/` is the Rust data directory: `device/` (the
  Argon2id passphrase slot, the Face ID slot) and `v/<vaultId>/` (packs and
  `outbox/`).
- `<container>/deadbolt/vaults.json` is a secret-free manifest (names, pack
  paths, generations, expiry) written with complete file protection. It tells
  the extension which bundles to ask the Keychain for.
- Keychain items are `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with
  `.biometryCurrentSet`: the Face ID unlock key and one `ViewerKeyBundle` per
  vault. Enrolling a new face invalidates all of them; the app then asks for
  the passphrase and writes fresh bundles on the next sync.

## Getting a vault onto the phone

- **Pair with a Mac (the normal path).** `deadbolt pair --qr` on the Mac
  shows a `dbjoin1:` QR code and an 8-character code. The app scans it (or
  takes it pasted, for the Simulator), and `inspectQrInvite` checks the invite
  and writes nothing. The app shows the vault, the inviting device and the
  code; only after the user confirms they match does `acceptQrInvite` add the
  phone. For a Simulator on the same Mac: `deadbolt pair --qr --local 127.0.0.1:0`.
- **Create a vault.** The 24-word recovery kit is shown once, with copy and an
  "I've stored these" confirmation.
- **Disaster recovery.** Only when every device is lost: the vault id, its 24
  words and its remote storage rebuild the vault and revoke the old devices.

## Approvals from other devices

While the app is unlocked and on screen it polls for pending requests every
3 seconds; the Approvals tab badges the count.

- The sheet's headline uses only what the vault verified: the asking device's
  name (from membership), the vault, and the canonical destination host.
- What the caller wrote (`purpose`, `command`, `caller`, how the secret is
  delivered, and fuzzy queries) sits in quoted, monospaced boxes labeled
  "Caller-supplied · not verified". The app strips control and bidi
  characters again on top of Rust's own stripping.
- An exact request lists every item and field it would share. A `--match`
  request shows up to five ranked candidates and needs one picked.
- **Allow** (once, or for 15 minutes) runs a fresh `LAContext` Face ID check,
  without passcode fallback, immediately before `decideApproval(…,
  uvVerified: true)`. Rust refuses `allow` without `uvVerified`. While Face ID
  runs, Deny and dismissing are disabled. **Deny** signs and sends at once.

## Locking, the clipboard and the app switcher

- Whenever the scene isn't active, an opaque curtain covers the window, so the
  app-switcher snapshot shows no titles, secrets, codes or requests.
- Entering the background locks: `MobileSession.lock()` zeroizes keys inside a
  `UIApplication` background task so the wipe finishes before suspension.
- Copied secrets are local-only (no Universal Clipboard) and expire after
  30 seconds. The app never clears the pasteboard on backgrounding, since
  that's when you switch apps to paste.
- Unlock fields use `.password`; only the new device passphrase uses
  `.newPassword`.

## AutoFill

Turn it on in Settings › General › AutoFill & Passwords. The extension
declares `ProvidesPasswords`, `ProvidesPasskeys` and `ProvidesOneTimeCodes`
(iOS 18 and later for codes).

- Every request shows the extension's UI and asks for Face ID;
  `provideCredentialWithoutUserInteraction` always answers
  `.userInteractionRequired`.
- After every sync and every edit the app republishes secret-free identities
  to `ASCredentialIdentityStore`: user names and sites, passkey relying
  parties and credential ids, code labels.
- Bundles expire 30 days after the app last repacked. Opening the app renews
  them; an expired bundle makes the extension ask you to open the app.
- Passkeys created in the extension and logins it saves wait in `outbox/`
  until the app's next sync merges them into signed frames.

## Building

Needs macOS with Xcode 16 or later, Rust with the `aarch64-apple-ios-sim`
(and `aarch64-apple-ios`) targets, and XcodeGen (`brew install xcodegen`).

```sh
ios/scripts/build.sh                 # Rust libraries, bindings, Xcode project (Simulator)
ios/scripts/build.sh --build         # … and build both apps for the Simulator
ios/scripts/build.sh --test          # … and run DeadboltTests on a booted iPhone simulator
ios/scripts/build.sh --all --build   # Simulator and device slices
ios/scripts/build.sh --skip-rust     # regenerate the project only
```

Everything generated goes under `ios/Generated/`, `ios/build/` and
`ios/Deadbolt.xcodeproj/`, all ignored by Git. Simulator builds need no team.
For a device or TestFlight build, set `DEADBOLT_IOS_TEAM` (Anomaly's team is
`5NZ4Q7NXJ4`) before running the script.

`DeadboltTests` runs inside the app (which links `deadbolt_mobile`) and links
`deadbolt_viewer` itself, so its round trips cover both libraries the way the
two shipping binaries use them.

## Shipping checklist

- App IDs `anomaly.deadbolt.ios` and `anomaly.deadbolt.ios.autofill`, both with
  the App Group, Keychain Sharing and AutoFill Credential Provider
  capabilities.
- **Export compliance.** Deadbolt implements its own encryption (Argon2id,
  XChaCha20-Poly1305/ChaCha20-Poly1305, Ed25519, X25519, ES256), so it is not
  exempt: the Info.plist deliberately omits `ITSAppUsesNonExemptEncryption`.
  Answer App Store Connect's encryption questions honestly (standard
  algorithms, used for protecting user data) and file the annual
  self-classification report the US EAR asks for.
- `PrivacyInfo.xcprivacy` in both targets: no tracking, no collected data;
  file timestamps (`C617.1`, the App Group container) and system boot time
  (`35F9.1`, elapsed time inside the app).
- Usage strings: Face ID, camera (pairing QR only), local network (pairing
  over LAN).