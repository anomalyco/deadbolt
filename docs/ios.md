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
  the passphrase and writes fresh bundles on the next sync. Saving adds the
  new item first and replaces an existing one only on `errSecDuplicateItem`,
  so a failed save never leaves an account empty.
- A vault this phone was removed from, or that is parked, makes repacking
  fail with `Forbidden`; the app then drops its manifest entry and Keychain
  bundle. Bundles of vaults that left the manifest are deleted too.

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
  uvVerified: true)`. Rust refuses `allow` without `uvVerified`. **Deny** signs
  and sends at once. While either is in flight, every action and dismissing
  the sheet are disabled; errors show inside the sheet.
- Rust also refuses to allow a request whose targets changed after it was
  shown (`Conflict`). The sheet then polls again, shows the refreshed
  request, and asks for a fresh decision.

## Locking, the clipboard and the app switcher

- The privacy curtain is its own `UIWindow` at `.alert + 1`, one per scene,
  above every sheet and alert. It goes up synchronously on
  `UIScene.willDeactivateNotification` and `didEnterBackgroundNotification`
  and comes down on `didActivateNotification`, so the app-switcher snapshot
  shows no titles, secrets, codes or requests. Revealed fields hide again and
  the unlock screen clears its passphrase; Face ID only starts in the
  foreground.
- Entering the background locks: `MobileSession.lock()` zeroizes keys inside a
  `UIApplication` background task so the wipe finishes before suspension.
- Copied secrets are local-only (no Universal Clipboard) and expire after
  30 seconds. Secret text can't be selected, so the edit menu can't copy
  around that. The app never clears the pasteboard on backgrounding, since
  that's when you switch apps to paste.
- Unlock fields use `.password`; only the new device passphrase uses
  `.newPassword`; vault-item editors set no content type, so iOS never offers
  to save an item's password as Deadbolt's own.
- `getItem` never returns a passkey's `private-key`; the app also never
  renders one. Multiline secrets (secure notes, SSH keys, recovery phrases)
  stay masked until revealed, in the item view and the editor.

## AutoFill

Turn it on in Settings › General › AutoFill & Passwords. The extension
declares `ProvidesPasswords`, `ProvidesPasskeys` and `ProvidesOneTimeCodes`
(iOS 18 and later for codes).

- Every request shows the extension's UI and asks for Face ID;
  `provideCredentialWithoutUserInteraction` always answers
  `.userInteractionRequired`.
- After every sync and every edit the app republishes identities to
  `ASCredentialIdentityStore` from `listAutofillIdentities()`, which hands
  Swift only user names, sites, relying parties, credential ids and code
  labels. It skips the replace when any vault failed or the app locked
  mid-sync, so a transient error never wipes QuickType suggestions.
- Searching, a site iOS names that Rust won't look up (an `http://` host
  off localhost) yields nothing instead of failing the list, and a passkey
  sign-in sheet searches passkeys too.
- Registration honors `excludeCredentials` across every vault: a match ends
  the request with `.matchedExcludedCredential` (iOS 18; `.failed` on 17).
  An empty algorithm list means ES256.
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