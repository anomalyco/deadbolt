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

- **Pair with a Mac (the normal path).** One scan joins any number of
  vaults. On the Mac, open Deadbolt › Settings › Devices › **Pair iPhone**
  and pick vaults, or run `deadbolt pair --qr --all` (or `--vault a,b`,
  repeatable). It shows a `dbjoin1:` QR code and an 8-character safety
  code. The app scans it (or takes it pasted, for the Simulator), and
  `inspectQrInvite` checks the invite and writes nothing. The app shows the
  code as `XXXX-XXXX`, the inviting device, the transport (Local Wi-Fi or
  Remote) and a checklist of the offered vaults: every vault not yet on the
  phone starts checked (Select all / None when there's more than one), and
  vaults already here are dimmed and can't be picked. Only after the user
  confirms the codes match does `acceptQrInvite` join the checked vaults;
  the Mac then asks to add the iPhone. An invite that expires mid-check
  offers **Scan another code** instead of Join. For a Simulator on the same
  Mac: `deadbolt pair --qr --local 127.0.0.1:0`.
- **From the Camera app.** `Deadbolt.app` registers the `dbjoin1` URL
  scheme, so pointing the iPhone's Camera at the Mac's QR code opens
  Deadbolt. The invite waits in memory only (never `UserDefaults` or disk)
  until the app is unlocked, or set up on first run, then opens the same
  check; a link never joins on its own. Cancelling, locking (including an
  auto-lock) or a malformed link forgets it.
- **Local network pairing.** A LAN invite fetches
  `http://<private IPv4>:<port>/` from the Mac, allowed by
  `NSAllowsLocalNetworking` (remote stores stay HTTPS; the exchange is
  sealed under the QR code's 256-bit key either way). The first fetch
  triggers iOS's Local Network prompt and often fails while it's up. The
  pairing screen shows the OS cause inline (`No route to host`, a timeout),
  the same-Wi-Fi and Local Network hint, **Open Settings**, and **Retry**,
  which reuses the invite still in memory. Allowing the Local Network prompt
  inside the app only makes it inactive, so Retry works in place without a
  second scan. **Open Settings** sends the app to the background: back
  within the auto-lock timeout (one minute by default) on an unlocked
  iPhone, the pairing screen and its invite are still there and Retry works.
  If the timeout passed, the iPhone locked, or Auto-lock is Immediately, the
  app locked and forgot the invite: unlock and scan again.
- **While a join runs** (up to 90 seconds while the Mac asks to add the
  iPhone), Back, swipe-to-dismiss and new `dbjoin1:` links are ignored. A
  refusal (declined, expired, already joined) drops the invite and offers a
  new scan. A link that arrives while another sheet is open closes that sheet
  first (an approval being decided finishes first), then shows the check.
- **Create a vault.** The 24-word recovery kit is shown once, with an "I've
  stored these" confirmation. It has no copy button and can't be selected:
  the recovery root goes on paper, never on the clipboard.
- **Disaster recovery.** Only when every device is lost: the vault id, its 24
  words and its remote storage rebuild the vault and revoke the old devices.

## Approvals from other devices

Requests arrive only while the app is open and unlocked: there are no push
notifications yet. On screen it polls every 15 seconds, and every 3 seconds
while a request is pending (the desktop's cadence); the Approvals tab badges
the count. The wording matches the desktop: "{device} is asking for a
secret", **Destination**, **Allow once**, **Allow 15 min**, **Deny**.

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
  uvVerified: true)`. Rust refuses `allow` without `uvVerified`. When Face ID
  is locked out after failed attempts, Allow can't proceed until the user
  unlocks the iPhone with its passcode, which resets biometry; the app never
  offers a passcode instead of Face ID. **Deny** signs and sends at once. While either is in flight, every action and dismissing
  the sheet are disabled; errors show inside the sheet.
- Rust also refuses to allow a request whose targets changed after it was
  shown (`Conflict`). The sheet then polls again, shows the refreshed
  request, and asks for a fresh decision.
- One countdown runs every expiry (requests, pairing invites). A request or
  invite opened already expired closes, or can't be joined, at once.

## Locking, the clipboard and the app switcher

- The privacy curtain is its own `UIWindow` at `.alert + 1`, one per scene,
  above every sheet and alert. It goes up synchronously on
  `UIScene.willDeactivateNotification` and `didEnterBackgroundNotification`
  and comes down on `didActivateNotification`, so the app-switcher snapshot
  shows no titles, secrets, codes or requests. Revealed fields hide again and
  the unlock screen clears its passphrase; Face ID only starts in the
  foreground.
- **Auto-lock** (Settings › Security: Immediately, 1 minute (default),
  5 minutes, 15 minutes) is how long the app may sit in the background on
  an unlocked iPhone. Leaving starts a monotonic clock
  (`CLOCK_MONOTONIC_RAW`, which keeps counting while the iPhone sleeps and
  ignores changes to the date and time); polling stops at once. On
  `UIApplication.willEnterForegroundNotification`, before the curtain comes
  down, the app locks if the timeout has passed, and fails closed when
  either reading is missing (`clock_gettime_nsec_np` returned 0) or not
  positive, or the clock went backwards. Every automatic lock drops the
  unlocked screen and its sheets without animation, and the next return
  holds the curtain 0.45 s longer (on `ContinuousClock`) so nothing slides
  away in view; a newer cover or uncover cancels a pending one. Nothing runs in the
  background to lock on time: the app is suspended within seconds anyway,
  and the check on return is what decides. The choice is non-secret and
  lives in `UserDefaults` (`deadbolt.autoLockSeconds`); an unknown value
  reads as one minute.
- Whatever the timeout, the app locks at once when the iPhone itself locks
  (`protectedDataWillBecomeUnavailableNotification`, so it needs a
  passcode), when it's terminated, on **Lock now**, and on every trip to the
  background when Auto-lock is Immediately. iOS posts the protected-data
  notification about 10 seconds after the screen locks, so leaving the app
  holds a background task (iOS ends it after about 30 seconds) to stay
  awake for it. An iPhone locked later than that, after the app was
  suspended, is caught by the timeout on return instead, and the Settings
  footer says so rather than promising an instant lock.
- An unlock whose Argon2id (or Face ID key) work finishes after a lock, in
  the background, or while protected data is unavailable is zeroized at
  once instead of shown: each lock bumps an epoch the unlock captured
  before it started.
- **Face ID unlock** is offered where it's needed rather than buried in
  Settings: setting up the iPhone shows **Unlock with Face ID**, checked;
  **Add your first vault** has a one-tap **Turn on Face ID**; and a
  passphrase unlock shows **Turn on Face ID**, checked until the user turns
  Face ID off in Settings or unchecks it (`deadbolt.faceIdOptedOut` in
  `UserDefaults`), so it never comes back checked behind their back. The
  checkbox applies on submit, after a fresh Face ID check; cancelling that
  prompt still finishes setup or unlock on the passphrase (and leaves the
  offer unchecked next time). Only the user's own cancel opts out: iOS
  cancelling the prompt (a call, the app leaving) doesn't, and neither does
  setup on an iPhone without biometrics. The offer re-checks itself when
  Face ID is forgotten or becomes available again. Touch ID iPhones read
  Touch ID throughout.
- Locking: `MobileSession.lock()` zeroizes keys inside a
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
  `.userInteractionRequired`. This differs from the Mac, where the daemon
  fills silently while unlocked: on iOS the extension holds no unlocked
  session, so each fill is its own Face ID check.
- After every sync and every edit the app republishes identities to
  `ASCredentialIdentityStore` from `listAutofillIdentities()`, which hands
  Swift only user names, domains, relying parties, credential ids and code
  labels. Logins register under Rust's `domains` (`login_domains`: each
  URL's site plus the sites sharing its credentials, so `twitter.com` also
  covers `x.com`); Swift does no URL parsing. A login gets a password
  identity only when `hasPassword`, so TOTP-only and "Sign in with …" logins
  offer just their codes.
- An edit repacks only the vault it touched; a sync covers every vault.
  The replace is skipped when the identity set's SHA-256 matches what iOS
  last accepted this launch, when any vault failed, or when the app locked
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
  until the app's next sync merges them into signed frames. A new passkey is
  `unconfirmed` until its first sign-in: `signPasskey` queues a
  `TouchUsed`, and merging it clears `unconfirmed` and `rp-unknown`.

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
`5NZ4Q7NXJ4`, already public in `.github/workflows/release.yml`) before
running the script.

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
  (`35F9.1`, elapsed time inside the app); the app also declares
  `UserDefaults` (`CA92.1`, its own auto-lock and Face ID offer settings).
- Usage strings: Face ID, camera (pairing QR only), local network (pairing
  over LAN).