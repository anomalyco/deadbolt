# iPhone and iPad app

Deadbolt for iOS (`ios/`): a SwiftUI app, `Deadbolt.app`
(`anomaly.deadbolt.ios`), with three extensions inside it: the AutoFill
Credential Provider `DeadboltAutoFill.appex` (`anomaly.deadbolt.ios.autofill`),
the Safari Web Extension `DeadboltSafari.appex` (`anomaly.deadbolt.ios.safari`)
and the controls `DeadboltControls.appex` (`anomaly.deadbolt.ios.controls`).
iOS 26.1 or later, iPhone and iPad; Swift 6 with complete concurrency
checking. Saving and generating passwords for the system need iOS 26.2.

## Four binaries, two Rust libraries

| Binary | Links | Holds | Does |
|---|---|---|---|
| `Deadbolt.app` | `libdeadbolt_mobile.a` (`crates/mobile`) | `K_e`, `D_sign`, `D_kem` while unlocked | Unlocks, edits items, syncs with S3/R2/WebDAV and directly with the vault's other devices, pairs by code or QR, leaves vaults, answers cross-device approvals, drains the extensions' outbox, repacks `gen-<n>.pack`, writes each vault's `ViewerKeyBundle` |
| `DeadboltAutoFill.appex` | `libdeadbolt_viewer.a` (`crates/viewer`) | One pack's read keys, for one request | Fills passwords, one-time codes and inserted text, signs and registers passkeys, queues saves to `outbox/`, generates passwords |
| `DeadboltSafari.appex` | `libdeadbolt_viewer.a` | One pack's read keys, for one native message | Lists and fills logins for the Safari extension |
| `DeadboltControls.appex` | No Rust | Nothing | Control Center, Lock Screen and Action button controls |

- **Never one binary.** `ios/scripts/build.sh` builds each library in its own
  `cargo` call so Cargo can't unify `deadbolt-viewer`'s `ffi` feature into the
  app's archive. The app's target links only `DeadboltMobile.xcframework`;
  both web-facing extensions link only `DeadboltViewer.xcframework`. Each
  XCFramework keeps its headers in `Headers/<module>FFI/`, so the two module
  maps never collide.
- **The extensions are small on purpose.** No Argon2id, no Tokio, no network:
  each opens a pack lock-free with a 173-byte bundle, which keeps it far
  inside the extension memory limit, and drops every handle when its request
  ends. Nothing is cached between requests.
- **Passkey private keys never reach Swift.** `ViewerHandle.signPasskey` and
  `createPasskey` generate, use and seal keys inside Rust `Zeroizing` memory;
  Swift sees only credential ids, authenticator data, signatures and
  attestation objects.

## Design

The app is drawn by the system, the way the desktop app sticks to its
platform (`ios/Deadbolt/Design/Controls.swift` has the rules): stock
`NavigationStack`, `List`/`Form`, `Menu`, `confirmationDialog`, sheets and
`.searchable`; semantic colors only, red only for destructive actions and
errors; Dynamic Type, with SF Mono only for codes, passwords and recovery
words. Liquid Glass comes from the system on the tab bar, toolbars, sheets
and menus. Custom glass is only for controls that float over content: one
`primaryAction()` per full-screen step, a secondary glass button, and the
toast. No custom backgrounds, cards or glass on rows.

The unlocked app is a tab bar: Items, Devices, Settings, and Search as the
system's separate search tab, which turns into the search field when chosen.

## Storage

App Group `group.anomaly.deadbolt.ios`; Keychain groups
`$(AppIdentifierPrefix)anomaly.deadbolt.ios` (the app only) and
`$(AppIdentifierPrefix)anomaly.deadbolt.ios.shared` (the app and both
web-facing extensions).

- The app's private `Application Support/deadbolt` holds `device/` (the
  Argon2id passphrase slot, the Face ID slot) and each vault's full logs. No
  extension can read it.
- `<container>/deadbolt/` in the App Group holds only `vaults.json`,
  `v/<vaultId>/gen-<n>.pack` and `v/<vaultId>/outbox/`. `vaults.json` is a
  secret-free manifest (names, pack paths, generations, expiry) that tells
  the extensions which bundles to ask the Keychain for.
- Both directories and everything in them get complete file protection and
  are excluded from backup. An app from before the split moves its single
  directory over at launch (`mobileMigrateToSplit`); if that fails, setup and
  unlock retry it first and never open a half-moved store.
- Keychain items are `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with
  `.biometryCurrentSet`: the Face ID unlock key (private group) and one
  `ViewerKeyBundle` per vault (shared group). Enrolling a new face
  invalidates them all; the app then asks for the passphrase and writes fresh
  bundles on the next sync. The Face ID key is updated in place under the
  evaluated Face ID context, so a failed save keeps the old one; a bundle is
  replaced by delete and add (updating would prompt), and a vault whose
  bundle failed to save is skipped by the extensions until the next repack.
  A Face ID key left in the shared group by an older build moves to the
  private group, verified before the shared copy is deleted.
- A vault this device was removed from, that is parked, or that detected a
  rollback of this device's own frames makes repacking fail; the app then
  drops its manifest entry and Keychain bundle. Bundles of vaults that left
  the manifest are deleted too.

## Getting a vault onto the device

Pairing goes one way (`deadbolt/pair/4`, docs/design.md): the device already
in the vault shows a code, the new device enters it, and that is the whole
approval. This device can be either side.

- **First run.** As the desktop's, nothing is asked before the choice:
  Welcome shows **Create a vault** and **Join from another device**, with a
  quiet **Recover a vault** under them for when every device is lost.
  **Create** asks only for the passphrase (two fields, each with an eye,
  and the desktop's three-bar meter and words; Rust refuses one under 8
  characters or too easy to guess), makes `personal` and shows its
  recovery kit before the vault opens (`createFirstVault`). No step asks
  for a name: the device takes `UIDevice.current.name`, as the desktop
  takes the computer's. **Join** asks
  for the code first (below) and runs the pairing there on a fresh device
  key (`MobilePendingJoin`, the daemon's "Welcome & passphrase last"): the
  vault arrives and waits in memory, then **Create a passphrase** (the same
  form, **Open vault**) sets this iPhone up on that key and stores it
  (`finishSplit`). **Cancel** there, Back from the code, or any lock
  discards what arrived and saves nothing ("Join cancelled. Nothing was
  saved." under the code, as the desktop says it); the inviter shows this
  iPhone as never seen until it's removed. A failed join stays on the
  code, its words kept, with one line saying why in the desktop's words, and **Try again** reuses the same
  key, so the inviter never adds it twice. A joining iPhone is named
  `UIDevice.current.name`. Join's "Get a code from" is the desktop's App,
  Mobile and CLI tabs. **Recover** sets the device up with the same form, then opens Recover a vault. With the device set up and no vault
  (the last one left), **Add your first vault** offers Create, Join and
  Recover.
- **Join a vault** (first run's code step, or the vault switcher's **Join a vault…**):
  type the four words another device's Add device shows (however they're
  typed: `Violin Garden` reads `violin-garden`), or **Scan QR code**. A
  phone's or tablet's QR code holds the four words, joined over iroh
  (`joinIroh`: SPAKE2, `deadbolt/pair/4`); a Mac's holds a `dbjoin1:`
  invite (pasted into the code field, it counts the same), which
  `inspectQrInvite` checks and `acceptQrInvite` joins at once: every offered
  vault not already here. There is no safety code, vault checklist or
  approval after. The join can take up to about 90 seconds; meanwhile
  dismissing is blocked and new `dbjoin1:` links are ignored. A refusal
  (malformed, expired, already joined) forgets a scanned invite; a network
  failure keeps it in memory for **Try again**. For a Simulator on the same
  Mac: `deadbolt devices add --local 127.0.0.1:0`.
- **From the Camera app.** `Deadbolt.app` registers the `dbjoin1` URL
  scheme, so pointing the Camera at a Mac's QR code opens Deadbolt. The
  invite waits in memory only (never `UserDefaults` or disk) until the app
  is unlocked, then opens Join a vault holding it (on first run, Welcome
  says "Code received" and Join from another device takes it)
  (never shown: it carries the invite's key); a link never joins without a
  tap on Join. Cancelling, locking (including an auto-lock) or a malformed
  link forgets it. A link that arrives while another sheet is open closes
  that sheet first; a sheet with work in flight or unsaved changes (an
  approval being decided, an item being edited, a new vault's recovery kit)
  and a verification-code or import sheet stay, and Join a vault waits until
  they close.
- **Local network pairing.** A LAN invite fetches
  `http://<private IPv4>:<port>/` from the Mac, allowed by
  `NSAllowsLocalNetworking` (remote stores stay HTTPS; the exchange is
  sealed under the QR code's 256-bit key either way). The first fetch
  triggers iOS's Local Network prompt and often fails while it's up. Join a
  vault shows the OS cause inline, the same-Wi-Fi and Local Network hint,
  **Open Settings**, and **Try again**, which reuses the invite still in
  memory. Back from Settings within the auto-lock timeout, the invite is
  still there; after it, the app locked and forgot the invite: unlock and
  scan again.
- **New vault** (first run's **Create vault**, or the switcher's **New
  vault…**). The 24-word recovery kit is shown once; **I've saved these
  words** is the one confirmation, with no checkbox before it (as the
  desktop's). It has no copy button and can't be selected: the recovery
  root goes on paper, never on the clipboard. The kit is held in memory
  while unlocked, so a screen that gets rebuilt shows it again; every lock
  drops it. The vault is flagged by id (`deadbolt.unsavedRecoveryKits` in
  `UserDefaults`, never a word of the kit) when the kit is shown, and the
  flag clears only on **I've saved these words**. A flagged vault's group in
  Settings shows **Recovery kit not saved**: the words can't be shown again,
  so add another device, or start over while the vault is empty.
- **Recover a vault.** Only when every device is lost: the vault id, its 24
  words and its remote storage rebuild the vault and remove the vault's old
  devices.

## Vaults, devices and direct sync

While unlocked and in the foreground the app runs an iroh node
(`startNetwork`), so the vault's other devices can sync with it and send it
approval requests. iOS suspends sockets in the background, so the node stops
there and starts again on return; a start that was in flight when a stop ran
never reports, or leaves, a node running.

- **The vault switcher** (the leading toolbar button on Items, Devices and
  Settings) selects the vault every tab shows, and it stays the default for
  the next unlock (`setDefaultVault`). Its menu ends with **New vault…** and
  **Join a vault…**.
- **Sync** (pull to refresh, Sync now, after every unlock and every return
  from the background) first syncs directly with each of the vaults' other
  devices (`syncPeers`: 15 seconds per device, 20 for the pass), including
  vaults joined with a code, then each vault with remote storage, then
  drains the outbox and repacks. When a device sent anything, every vault is
  listed again and repacked. Offline devices are only reported.
- **Devices** shows the selected vault's devices: this one ("This iPhone",
  "This iPad"), online (seen in the last two minutes, or reached by the last
  direct sync), or when last seen. Any other device can be removed after
  "Remove <name>?", which also offers **It was stolen**
  (`removeDevice(stolen: true)`): that also undoes the devices it added or
  removed. The removal syncs at once. Nobody removes this device here: that's
  **Leave vault…** in Settings.
- **Add device** (only for a vault this device is a member of) shows a
  single-use four-word code and its QR code in a ring that drains over its
  five minutes (`startIrohAdd`), then a fresh code. The device that types or
  scans it is in (`waitForDevice`); the sheet says "<name> joined" with a
  quiet **Remove** and closes after 3 seconds. Closing the sheet earlier ends
  the code. Coming back from the background (which stopped the node the code
  listened on) starts a fresh code. The code and QR code hide while the
  screen is captured.
- **Settings** starts with the selected vault's group: its name (edited in
  place), **Storage** (its S3, R2 or WebDAV remote, and its vault id), and
  **Leave vault…**: `leaveVault` signs this device's own removal, hands it
  to another member over iroh or the vault's remote (10 seconds), then
  deletes the vault here. With nobody reachable it fails `Network`, and the
  app offers **Delete here anyway** (`force`): the others can remove this
  device later. A vault only this device is in shows **Delete vault…**
  instead, confirmed by typing its name (`delete`): its items are gone,
  unless synced to a remote. After either, the app selects another vault and
  AutoFill drops the vault's pack and bundle. Then come this device's
  sections: Security (password health), Locking, AutoFill, Sync,
  Notifications, Import and This iPhone.
- Remote storage is set in Settings › Storage. Secrets are typed fresh each
  time and cleared when the app goes to the background; saving closes the
  sheet and the vault's first remote sync runs after it.
The vault switcher (Items, Devices and Settings) selects the vault every tab
shows and stays the default for the next unlock; its menu ends with **New
vault…** and **Join a vault…**. Settings starts with that vault's group (name,
storage, Leave or Delete), then this iPhone's.

## Approvals from other devices

Requests reach the device two ways, merged and deduplicated by request id:
directly over iroh from the asking device while the node runs, and from each
vault's remote mailbox (`pollPendingApprovals`). A mailbox that can't be
reached doesn't hide direct requests. While the app is active and unlocked
it polls every 15 seconds, and every 3 seconds while a request is pending
(the desktop's cadence). The wording matches the desktop: "{device} is
asking for a secret", **Destination**, **Allow once**, **Allow 15 min**,
**Deny**.

- **Banner and sheet.** A pending request rides above the tab bar (the tab
  bar's bottom accessory) with the newest request's device and time left; a
  new request opens its sheet by itself when no other sheet or alert is up.
  **Not now** leaves it in the banner. With more than one, "+N" is a menu of
  every pending request, each opening its own sheet. A request picked while
  another sheet or the alert is up opens once they've closed.
- The sheet's headline uses only what the vault verified: the asking
  device's name (from membership), the vault, and the canonical destination
  host, which wraps only at dots. What the caller wrote (`purpose`,
  `command`, `caller`, how the secret is delivered, and fuzzy queries) sits
  in quoted, monospaced rows under "Caller-supplied · not verified". The app
  strips control and bidi characters again on top of Rust's own stripping.
- An exact request lists every item and field it would share. A `--match`
  request shows up to five ranked candidates and needs one picked.
- **Allow** (once, or for 15 minutes) runs a fresh `LAContext` Face ID check,
  without passcode fallback, immediately before `decideApproval(…,
  uvVerified: true)`. Rust refuses `allow` without `uvVerified`. When Face ID
  is locked out, Allow can't proceed until the user unlocks the device with
  its passcode. **Deny** signs and sends at once. While either is in flight,
  every action and dismissing the sheet are disabled; errors show inside the
  sheet.
- Rust refuses to allow a request whose targets changed after it was shown
  (`Conflict`). The sheet then fetches the request again, shows what it asks
  for now, and asks for a fresh decision.
- The sheet closes when the request expires (at once if it opened expired),
  unless a decision is in flight, and when it leaves the pending list
  (answered elsewhere or withdrawn).

### Approval notifications (prototype)

Off by default. Settings › Notifications › **Notify me about approval
requests** asks for a relay's address (a bare `https://` origin, or `http://`
to a loopback address for a local relay), then notification permission and
an APNs token. The app makes a random 32-byte routing id and a random
registration secret, registers the route at the relay (`push-relay/`), then
publishes the routing id and relay origin in every vault
(`setPushRegistration`) and syncs; vaults added later get it on the next
vault-list change. Anything that fails undoes what came before it.

- The registration is a field the device writes only for itself, in each
  vault's encrypted log, with no item kind: listings never show it. Turning
  notifications off removes the route at the relay first (or **Turn Off
  Anyway** when the relay can't be reached), then clears the field in every
  vault (`clearPushRegistration`) and syncs.
- The desktop daemon wakes a device only when its own `config.toml` sets
  `push_relay_url` and it equals the relay origin in that device's
  registration. The wake runs alongside the signed request's delivery and
  never holds it up; the iPhone app sends no requests itself.
- **What the relay learns:** a routing id, the APNs token and environment, a
  SHA-256 hash of the registration secret, the network addresses of the
  registering device and of each waking device, and when wakes happen, with
  each request's expiry. It never sees a vault, a device id, a request or a
  secret. The registration secret is a device-only Keychain item in the
  private group, without Face ID, readable after first unlock so a changed
  APNs token can be re-registered at launch.
- **What the push says:** always "A device is asking for a secret"
  (category `DEADBOLT_APPROVAL`, with a **Review** action). It approves
  nothing. A tap or Review opens the app, which waits for unlock, polls, and
  opens the newest request. In the foreground the banner shows only while
  locked.
- The relay keeps a route for 90 days from registration, allows one wake
  every 10 seconds and 200 a day per route, and keeps a removed route's
  ownership for 30 days. Debug builds take `-pushTestToken <hex>` in place of
  an APNs token, so registration can be exercised in the Simulator.

## Locking, the clipboard, screen capture and the app switcher

- The privacy curtain is its own `UIWindow` at `.alert + 1`, one per scene,
  above every sheet and alert. It goes up synchronously on
  `UIScene.willDeactivateNotification` and `didEnterBackgroundNotification`
  and comes down on `didActivateNotification`, so the app-switcher snapshot
  shows no titles, secrets, codes or requests. Revealed fields hide again and
  the unlock screen clears its passphrase; Face ID only starts in the
  foreground.
- **Screen capture.** While the scene is recorded, mirrored or AirPlayed
  (`isSceneCaptured`), secrets step aside behind "Hidden while recording or
  mirroring": revealed fields fall back to masked and can't be revealed, and
  live one-time codes, the generator's value, a new vault's recovery kit,
  recovery words being typed, Add device's four-word code and the approval
  sheet's contents are hidden. Allow is disabled meanwhile; Deny and Not now
  stay.
- **Auto-lock** (Settings › Locking: Immediately, 1 minute (default),
  5 minutes, 15 minutes, 1 hour, 8 hours, 1 day) is how long the app may sit in the background on an
  unlocked device. Leaving starts a monotonic clock (`CLOCK_MONOTONIC_RAW`,
  which keeps counting while the device sleeps and ignores changes to the
  date and time) and stops polling and the network node. On
  `UIApplication.willEnterForegroundNotification`, before the curtain comes
  down, the app locks if the timeout has passed, and fails closed when
  either reading is missing or not positive, or the clock went backwards.
  Every automatic lock drops the unlocked screen and its sheets without
  animation, and the next return holds the curtain 0.45 s longer. Nothing
  runs in the background to lock on time: the check on return decides. The
  choice lives in `UserDefaults` (`deadbolt.autoLockSeconds`); an unknown
  value reads as one minute.
- Whatever the timeout, the app locks at once when the device itself locks
  (`protectedDataWillBecomeUnavailableNotification`), when it's terminated,
  on **Lock now** or Lock from Shortcuts, a quick action or a control, and on
  every trip to the background when Auto-lock is Immediately. iOS posts the
  protected-data notification about 10 seconds after the screen locks, so
  leaving the app holds a background task (iOS ends it after about 30
  seconds) to stay awake for it. A device locked later than that is caught
  by the timeout on return instead.
- An unlock whose Argon2id (or Face ID key) work finishes after a lock, in
  the background, or while protected data is unavailable is zeroized at
  once instead of shown: each lock, and each trip to the background while
  locked, bumps an epoch the unlock captured before it started.
- **Face ID unlock** is offered where it's needed: first run's passphrase
  step (Create, Join and Recover) shows **Unlock with Face ID**, checked; **Add your first vault** has a one-tap
  **Turn on Face ID**; and a passphrase unlock shows **Turn on Face ID**,
  checked until the user turns Face ID off in Settings or unchecks it
  (`deadbolt.faceIdOptedOut`). The checkbox applies on submit, after a fresh
  Face ID check; cancelling that prompt still finishes setup or unlock on
  the passphrase, and opts out. iOS cancelling the prompt (a call, the app
  leaving) doesn't opt out. Touch ID devices read Touch ID throughout.
- Locking: `MobileSession.lock()` zeroizes keys inside a `UIApplication`
  background task so the wipe finishes before suspension.
- Copied secrets are local-only (no Universal Clipboard) and expire after
  30 seconds. Non-secret fields, plain notes and device ids copy without
  either limit. Secret text can't be selected, so the edit menu can't copy
  around that. The app never clears the pasteboard on backgrounding, since
  that's when you switch apps to paste.
- Unlock fields use `.password`; the new device passphrase uses
  `.oneTimeCode`, because with no content type iOS still covers the two
  secure fields with "Use Strong Password?" and can fill a passphrase the
  user never saw; vault-item editors set no content type, so iOS never
  offers to save an item's password as Deadbolt's own.
- `getItem` never returns a passkey's `private-key`; the app also never
  renders one, and passkeys are read-only. Multiline secrets (secure notes,
  SSH keys, recovery phrases) stay masked until revealed, in the item view
  and the editor.

## AutoFill

Turn it on in Settings › General › AutoFill & Passwords, or from Deadbolt's
Settings › **Turn on AutoFill** (iOS's own prompt, then its settings page if
that comes back off). The extension declares `ProvidesPasswords`,
`ProvidesPasskeys`, `ProvidesOneTimeCodes`, `ProvidesTextToInsert`,
`SupportsSavePasswordCredentials`, `SupportsGeneratePasswordCredentials`
(without UI) and `SupportsCredentialExchange` (version 1.0).

- Every request that reads a vault shows the extension's UI and asks for
  Face ID; `provideCredentialWithoutUserInteraction` and the silent save
  path always answer `.userInteractionRequired`. This differs from the Mac,
  where the daemon fills silently while unlocked: on iOS the extension holds
  no unlocked session, so each request is its own Face ID check. A QuickType
  pick fills as soon as Face ID passes. Each request completes exactly once,
  and its pack handles (and a save's password) are released when it does.
- After every sync and every edit the app republishes identities to
  `ASCredentialIdentityStore` from `listAutofillIdentities()`, which hands
  Swift only user names, domains, relying parties, credential ids and code
  labels. Logins register under Rust's `domains` (`login_domains`: each
  URL's site plus the sites sharing its credentials, so `twitter.com` also
  covers `x.com`); Swift does no URL parsing. A login gets a password
  identity only when `hasPassword`, so TOTP-only and "Sign in with …" logins
  offer just their codes.
- An edit repacks only the vault it touched; a sync covers every vault. The
  replace is skipped when the identity set's SHA-256 matches what iOS last
  accepted this launch, when any vault failed, or when the app locked
  mid-sync, so a transient error never wipes QuickType suggestions.
- Searching, a site iOS names that Rust won't look up (an `http://` host
  off localhost) yields nothing instead of failing the list, and a passkey
  sign-in sheet searches passkeys too.
- **Passkeys.** Registration needs ES256 (an empty algorithm list means
  ES256) and honors `excludeCredentials` across every vault: a match ends
  the request with `.matchedExcludedCredential`. The new passkey goes to the
  default vault unless another is picked.
- **Insert text** (the long-press AutoFill menu): pick an item, then its
  username, password or current code.
- **Save Password** (iOS 26.2). iOS's save request opens behind Face ID. A
  generated password that was filled, or a save the user started, is saved
  at once; a form that disappeared always shows a confirmation. An app's
  request gets no URL and is titled with the app's name. An existing login
  is offered for update only when it is in the chosen vault, has the same
  username (ignoring case), and one of its websites is the same site as the
  request: the same host, or a shared domain Rust's Public Suffix List
  accepts. Sites that only share credentials (`twitter.com` when saving on
  `x.com`) don't count. Updating always asks first, shows the login's title
  and matched host, and says **Update password**; changing the vault or
  username recomputes the match. When the app drains the save, Rust updates
  only the password of a target that still owns the site (the desktop's
  rule; the same password is a no-op) and otherwise saves a new login.
- Repeated save requests for one form session are recognized by an
  HMAC-SHA256 digest (session, site, username, password) under a random key
  in the shared Keychain group, kept in the extension's caches for an hour
  (at most 32): a repeat completes at once, and a changed password in the
  same session updates the login the first save targeted.
- **Generate Passwords** (iOS 26.2) runs without UI or Face ID and reads no
  vault: Rust's generator returns a strong, an alphanumeric and a passphrase
  candidate that follow the site's quirks and the fields' password rules.
- Bundles expire 30 days after the app last repacked. Opening the app renews
  them; an expired bundle makes the extensions ask you to open the app.
- Passkeys created in the extension and logins it saves wait in `outbox/`
  until the app's next sync merges them into signed frames. A new passkey is
  `unconfirmed` until its first sign-in: `signPasskey` queues a `TouchUsed`,
  and merging it clears `unconfirmed` and `rp-unknown`.

Insert text, Save Password and Generate Passwords are build-verified only so
far.

## Verification codes

`Deadbolt.app` registers `otpauth` and `apple-otpauth` (read as `otpauth`),
which lists Deadbolt under Settings › General › AutoFill & Passwords › Set
Up Codes In, so the Camera's 2FA QR codes open it. The link carries the
code's secret, so it waits in memory only until the app is unlocked and has
a vault, after any Join a vault sheet, and is forgotten on lock. HOTP and
malformed links get an alert.

- **Add verification code** shows the issuer and account, suggests the
  matching logins (Rust's search for the issuer, plus logins whose website is
  the issuer's; the one with the link's account first), lets the user pick
  any login or make a new one, and asks before replacing an existing code.
- **Scan QR code** (from a login's **Set up verification code** and the
  editor's one-time-code field) reads the camera, a photo or screenshot
  through the system picker (no library access asked), or a link or image on
  the clipboard through the system paste control (no paste prompt).

In the Simulator, `apple-otpauth` links still open Apple's Passwords.

## Imports

- **Credential Exchange.** Another app's export sheet lists Deadbolt. The
  hand-off token waits in memory until unlocked, then
  `ASCredentialImportManager` reads what was sent, once, and shows a review:
  counts per kind, what's skipped and why, a vault picker, and duplicate
  skipping (logins by site and username, passkeys by relying party and
  credential). Logins (with codes and notes), passkeys, cards, identities,
  SSH keys, Wi-Fi, API keys and documents map onto Deadbolt kinds;
  collections become tags. Passkeys are kept only when they're ECDSA P-256
  with WebAuthn-sized ids. Nothing existing is changed or deleted.
  Build-verified only (it needs a second app on a device).
- **Files.** `ImportView` reads Apple Passwords, 1Password, Chrome, Firefox
  and Bitwarden CSV, Bitwarden JSON (encrypted exports refused) or any CSV
  with named columns, in Swift (the mobile FFI has no importer), with
  security-scoped access and nothing logged or kept, then shows the same
  review. Nothing in the app links to it yet; debug builds reach it through
  demo routes.

## Safari extension

`DeadboltSafari.appex` carries an MV3 web extension built from `extension/`
(`bun run build:safari`; `build.sh` writes it to
`ios/Generated/SafariExtension` and copies it in as resources). Turn it on in
Settings › Apps › Safari › Extensions. iOS Safari has no persistent native
port, so every request is a `sendNativeMessage` to
`SafariWebExtensionHandler`, which runs its own Face ID check, opens only the
packs it needs, and keeps nothing afterwards.

- The popup lists the logins for the active tab's site (`lookup_site`, one
  Face ID check) and fills the one tapped (`fill`, another). Passkeys aren't
  listed; Safari's passkey sign-ins go through AutoFill.
- The page's origin comes only from Safari's tab and frame APIs, never the
  page: HTTPS, or HTTP on `localhost`, `127.0.0.1`, `*.localhost` and
  `*.test`. A subframe is used only when its whole ancestor chain passes the
  login-frame policy.
- The background asks only for the fields the probed form has (username,
  password, code). The handler fills only an item Rust's site lookup returns
  for that origin, checking again itself, and queues a `TouchUsed`.
- Secrets go from the handler to the background and straight to the
  verified frame's content script, after its origin (and `documentId` where
  Safari has one) is checked again. They never reach the popup or extension
  storage.

## Shortcuts, quick actions and controls

None of these reads the vault. Lock locks at once; everything else that
opens the app waits in memory until unlocked (dropped if the app leaves
first) and acts once no sheet is up.

- **App Shortcuts** (Shortcuts, Spotlight, Siri): Generate Password (8–64
  characters, default 24, symbols on or off) and Generate Passphrase (3–10
  words, default 5) return a value and a snippet, need the device unlocked,
  and save nothing; Search Deadbolt, New Item and Lock Deadbolt. Scan
  Verification Code exists as an intent but only opens Items and has no
  Siri phrase.
- **Quick actions** on the Home Screen icon: Search, New Item, Generate
  Password (opens the generator), Lock.
- **Controls** for Control Center, the Lock Screen and the Action button:
  Lock Deadbolt, Search Deadbolt, Generate Password. Lock runs in the app's
  process in the background (with nothing to lock if the app isn't
  running); the others open the app. Build-verified only.
- With a hardware keyboard: New Item ⌘N, Settings ⌘, and a Vault menu with
  Search ⌘F, Sync Now ⌘R and Lock ⌘L, disabled while locked.

## iPad

The same app and AutoFill extension run on iPad, in every orientation (iPhone
stays portrait), as a single window. The tab bar floats at the top and opens
into a sidebar. Items and Search show the list beside the open item;
Settings, Devices and Storage keep a 720 pt readable column; every
sheet is a form sheet. Copy says "This iPad" for this device.

## Demo mode

Debug builds only (`ios/Deadbolt/Debug/Demo.swift`): launch arguments seed a
throwaway device in a temporary directory so screens can be photographed in
the Simulator.

```sh
xcrun simctl launch <sim> anomaly.deadbolt.ios -demo unlocked -demoTab devices
```

- `-demo welcome | locked | empty | unlocked`; `-demoTab items | devices |
  settings | search`; `-demoRoute <name>` opens one screen once (each screen
  documents its own routes, such as `item:GitHub`, `approval-two`,
  `add-device:joined`, `pairing`, `leave-vault`, `otp-link`, `import`,
  `action:lock`; with `-demo welcome`: `welcome-create`,
  `welcome-join[:code]`, `welcome-recover`).
- `-demoCaptured 1` forces the screen-capture state.
- Demo mode has its own `UserDefaults` suite, emptied each launch, and never
  writes Keychain bundles or iOS's AutoFill identities.

## Building and testing

Needs an Apple silicon Mac with Xcode 27 or later (the controls use iOS 27
App Intents types), Rust with the `aarch64-apple-ios-sim` and
`aarch64-apple-ios` targets, Bun (for the Safari extension) and XcodeGen
(`brew install xcodegen`). The Rust XCFrameworks carry arm64 slices only.

```sh
ios/scripts/build.sh                 # Rust libraries, bindings, Safari extension, Xcode project (Simulator)
ios/scripts/build.sh --build         # … and build the app and its extensions for the Simulator
ios/scripts/build.sh --test          # … and run DeadboltTests on a booted iPhone simulator
ios/scripts/build.sh --all --build   # Simulator and device slices
ios/scripts/build.sh --skip-rust     # reuse ios/Generated; rebuild the Safari extension and project only
```

- `--test` uses `$SIM_UDID`, or the first booted simulator whose name
  contains "iPhone" (set `SIM_UDID` for an iPad). `$SIM_DD` moves DerivedData
  (default `ios/build/DerivedData`), and `CARGO_TARGET_DIR` is honored.
- Everything generated goes under `ios/Generated/`, `ios/build/` and
  `ios/Deadbolt.xcodeproj/`, plus the targets' `Info.plist` and entitlements
  files XcodeGen writes from `project.yml`, all ignored by Git.
- Simulator builds need no team. An unsigned build has no App Group or
  Keychain access groups; in the Simulator the app falls back to
  `Application Support/deadbolt-shared`, so it works on its own but its
  extensions can't see its vaults. For a device or TestFlight build, set
  `DEADBOLT_IOS_TEAM` (Anomaly's team is `5NZ4Q7NXJ4`, already public in
  `.github/workflows/release.yml`).
- `DeadboltTests` runs inside the app (which links `deadbolt_mobile`) and
  links `deadbolt_viewer` itself, so its round trips cover both libraries the
  way the shipping binaries use them.
- The relay: `cd push-relay && bun test`, and `bun run dev` for a local relay
  that logs instead of calling Apple (`APNS_MODE=log`).

## TestFlight with Xcode Cloud

1. Create or select the App Store Connect iOS app `anomaly.deadbolt.ios` on team
   `5NZ4Q7NXJ4`. Configure its three extension IDs and the shared App Group
   as listed below. Grant Xcode Cloud access to the Deadbolt repository.
2. Generate the project locally with
   `DEADBOLT_IOS_TEAM=5NZ4Q7NXJ4 ios/scripts/build.sh --device`. Open
   `ios/Deadbolt.xcodeproj` to create the workflow; the project stays
   gitignored. Select that project, the shared **Deadbolt** scheme, Xcode
   **27.2** and its matching macOS.
3. Two workflows, both **Archive** for **iOS**:
   - **Internal**: starts on changes to `dev`, distribution preparation
     **TestFlight (Internal Testing Only)**. Builds keep `project.yml`'s
     version, `9.0.0`, so internal builds always sort above public ones. The
     internal TestFlight group takes every build automatically.
   - **Release**: starts on tags with the prefix `ios-release-`, distribution
     preparation **TestFlight and App Store**. The tag names the version:
     `ios-release-1.0.2` builds 1.0.2.
4. To cut a public build, push `ios-release-<version>` at the intended commit,
   then add the processed build to the external TestFlight group. For each
   fresh checkout, `ios/ci_scripts/ci_post_clone.sh` installs missing tools,
   stamps `CI_BUILD_NUMBER` (and a release tag's version) into the app and
   extensions, and runs `ios/scripts/build.sh --device` to generate the
   libraries, bindings, Safari resources and project before the archive. No
   custom workflow variables, signing secrets or APNs key are needed.

## Shipping checklist

- **App IDs and capabilities.**
  - `anomaly.deadbolt.ios`: App Groups, Keychain Sharing (both groups),
    AutoFill Credential Provider, Data Protection (complete), Push
    Notifications. `aps-environment` is `development` in `project.yml`;
    distribution signing switches it to production.
  - `anomaly.deadbolt.ios.autofill`: App Groups, Keychain Sharing (shared
    group), AutoFill Credential Provider, Data Protection.
  - `anomaly.deadbolt.ios.safari`: App Groups, Keychain Sharing (shared
    group), Data Protection.
  - `anomaly.deadbolt.ios.controls`: none.
- **URL schemes and activities.** `dbjoin1`, `otpauth`, `apple-otpauth`;
  `NSUserActivityTypes` `ASCredentialExchangeActivity`; four Home Screen
  quick actions.
- **Push relay.** Approval notifications are a prototype: before shipping
  them, deploy `push-relay/` with an APNs key and the app's bundle id as
  topic, and set per-IP registration limits (`push-relay/README.md`).
- **Export compliance.** Deadbolt implements its own encryption (Argon2id,
  XChaCha20-Poly1305/ChaCha20-Poly1305, Ed25519, X25519, ES256) with standard,
  published algorithms and is not distributed in France. App Store Connect's
  questions for that case ("standard encryption algorithms", France: no) end
  in "no documentation required" and mark the build as not using non-exempt
  encryption, so the app's Info.plist sets `ITSAppUsesNonExemptEncryption` to
  `false`; without it every build stops at Missing Compliance and the
  external TestFlight step fails. Change the key, and answer the questions
  again, if a proprietary algorithm is added or the app is offered in France.
  The annual self-classification report the US EAR asks for is still due.
- **Privacy manifests.** `PrivacyInfo.xcprivacy` in the app, the AutoFill
  extension and the Safari extension: no tracking, no collected data; file
  timestamps (`C617.1`, the App Group container) and system boot time
  (`35F9.1`, elapsed time inside the app); the app also declares
  `UserDefaults` (`CA92.1`, its own settings). The controls extension has
  none.
- **Usage strings.** Face ID (app, AutoFill and Safari, each saying what it
  guards), camera (pairing and verification-code QR codes), local network
  (pairing over LAN).
