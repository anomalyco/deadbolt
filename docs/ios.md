# iOS app

`ios/` is Deadbolt for iPhone: a SwiftUI app (`ios/Deadbolt`) and an iOS
AutoFill credential provider (`ios/AutoFill`) for passwords and passkeys. Both
read vaults with `deadbolt-viewer` (`crates/viewer`) through UniFFI and hold
no key that can decrypt anything beyond one pack, sign a frame, or join a
vault. The phone is a read-only viewer, not a vault member.

```text
desktop (unlocked daemon)                         iPhone
deadbolt mobile export --to dbphone1…  ──.dbmobile──▶  app: open with the phone key
  checkpoint → gen-<n>.pack                          pack   → App Group vaults/<vault>/gen-<n>.pack
  ViewerKeyBundle (K_pack, K_ix, D_kem pub, +30 d)   bundle → Keychain, .biometryCurrentSet
  X25519Wrap-sealed to the phone key                 Face ID → ViewerHandle → list, fill, sign
```

## Getting a vault onto the phone

1. On first launch the app makes its **phone key**, an X25519 key whose
   secret stays in the Keychain (`WhenUnlockedThisDeviceOnly`). It shows the
   public half as `dbphone1…` (base32 with a 3-byte BLAKE3 checksum, so a typo
   fails) and an eight-digit fingerprint.
2. On the computer, `deadbolt mobile export --to <phone key> [--vault V] [-o file]`
   asks the unlocked daemon for `mobile-export`. The daemon checkpoints
   the vault so its newest pack holds everything, derives that pack's
   `ViewerKeyBundle` (`K_pack`, `K_ix`, this device's `D_kem` public key, and an
   expiry 30 days out), and seals the bundle to the phone key
   (`crates/viewer/src/transfer.rs`). It writes `<vault name>.dbmobile` and
   prints the phone key's fingerprint so the person can check it against the
   phone.
3. The file goes over AirDrop, Files or a cable. Opening it in Deadbolt (or
   leaving it in Files → On My iPhone → Deadbolt) installs the pack into the
   App Group container, keeps the bundle in the Keychain behind Face ID or
   Touch ID, and deletes the file from Deadbolt's own folder.

```text
export = "DBMX" || 1 || suite 1 || X25519Wrap(phone pk, k) 80 || nonce 24
         || AEAD(k, bundle 173, aad) || pack
aad    = "deadbolt/v2 mobile export\0" || phone pk || BLAKE3(pack) || export[..6]
```

**Trust model.** Only the phone the export was sealed to can open it, so the
file can travel any way. The pack itself is already sealed under `K_pack`, as a
blind remote stores it. The phone can't tell which desktop sealed an export:
someone who knows the phone key could send it a vault of their own, but never
read one of yours. The fingerprint check covers the other direction, a desktop
sealing to the wrong key. Re-exporting replaces the phone's copy and renews its
30 days; after that the viewer refuses the bundle, and the app asks for a new
export.

**Why not sync.** Pairing (`crates/net`) would make the phone a full member
with `D_sign` and `K_e`, and needs iroh and tokio on iOS. Blind remote pull
(`crates/remote`) can fetch a `p/<pack_hash>` pack, but its keys still have to
come from an unlocked member. A one-shot sealed export is the smallest piece
that works now and reuses the viewer as designed. Remote pull of newer packs,
with keys renewed the same way, is the natural next step.

## Unlock

Each vault's bundle is a Keychain item with
`SecAccessControl(.biometryCurrentSet)`: re-enrolling Face ID invalidates it.
Unlocking evaluates biometrics once and reads every bundle with that
`LAContext`. Leaving the app locks it. Secrets cross from Rust one value at a
time through `ViewerSecret`'s getters, only while an item is open.

## The app

Lists every login and passkey across vaults (`ViewerHandle::list`), filtered
by kind, with search over titles, usernames, sites and relying parties. A
login shows its username, password (hidden until revealed) and TOTP code with
its countdown (`totp_code`, `totp_period`). A passkey shows its relying party,
user and credential id. Copies stay on this device (`localOnly`), and secrets
expire from the pasteboard after 90 seconds. Other item types stay on the
desktop: the viewer indexes only autofill items.

## AutoFill

`DeadboltAutoFill.appex` (`com.apple.authentication-services-credential-provider-ui`,
`ProvidesPasswords`, `ProvidesPasskeys`). On each unlock the app publishes
secret-free identities to `ASCredentialIdentityStore`: one password identity
per saved URL and one passkey identity per passkey, recorded as
`<vault id>:<item id>`. Every fill needs Face ID in the extension
(`provideCredentialWithoutUserInteraction` answers
`userInteractionRequired`). Passkey assertions follow the desktop's rules
(docs/autofill.md, "Passkeys"): ES256, sign counter 0, `UP|UV|BE|BS`, signed in
`ios/Shared/Passkey.swift` with CryptoKit from the item's PKCS#8 key. The
extension can't register passkeys or save logins yet.

## Building

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
brew install xcodegen
ios/scripts/build.sh           # XCFramework, Swift bindings, Deadbolt.xcodeproj
ios/scripts/build.sh --app     # and Deadbolt.app for the Simulator (ios/build/)
ios/scripts/build.sh --test    # and the app's unit tests
```

`build.sh` builds `deadbolt-viewer` for `aarch64-apple-ios` and
`aarch64-apple-ios-sim`, packages it as `ios/Generated/DeadboltViewer.xcframework`,
generates `deadbolt_viewer.swift` with the same UniFFI generator as the macOS
AutoFill extension (`crates/ffi/bindgen`), and generates the Xcode project from
`ios/project.yml`. Everything under `ios/Generated`, `ios/build` and the
project is generated and ignored. In the Simulator, enrol Face ID (Features →
Face ID → Enrolled) before unlocking.

Every identifier derives from the `DEADBOLT_BUNDLE_ID` build setting
(default `anomaly.deadbolt.ios`): the extension is `<id>.autofill`, the App
Group `group.<id>` and the Keychain group `$(AppIdentifierPrefix)<id>.shared`.

To install on your own iPhone, use an id of your own, so a personal team
doesn't claim the project's:

```sh
DEADBOLT_IOS_TEAM=<team id> DEADBOLT_IOS_BUNDLE_ID=com.example.deadbolt \
  ios/scripts/build.sh --device
```

This signs as the Apple ID in Xcode, or with an App Store Connect API key
(`DEADBOLT_IOS_ASC_KEY`, `DEADBOLT_IOS_ASC_KEY_ID`, `DEADBOLT_IOS_ASC_ISSUER`).
It registers both App IDs with the AutoFill capability, then installs with
`devicectl`. Neither way can attach the App Group: once, at
developer.apple.com → Identifiers, configure App Groups on both App IDs with
`group.<id>` and Save.
