import Foundation
import Observation
import SwiftUI
import UIKit

enum AppPhase: Equatable {
    case starting, welcome, locked, unlocked
}

/// How a Face ID change ended: done, the user cancelled the prompt, iOS
/// interrupted it (a call, the app leaving), or an error to show where the
/// change was asked for.
enum FaceIDChange: Equatable {
    case done, cancelled, interrupted
    case failed(String)
}

struct Toast: Identifiable, Equatable {
    let id = UUID()
    let message: String
    var symbol = "checkmark.circle.fill"
}

/// A sheet that opens without a tap on what's on screen: one at a time,
/// under `AppModel.updatePresentations`'s rule.
enum AutoSheet: Identifiable, Equatable {
    case pairing(PairingLink)
    case otpLink(OtpLink)
    case credentialImport(CredentialImportRequest)
    case approval(MobilePendingApproval)
    case main(MainSheet)

    var id: String {
        switch self {
        case let .pairing(link): "pairing-\(link.id)"
        case let .otpLink(link): "otp-\(link.id)"
        case let .credentialImport(request): "import-\(request.id)"
        case let .approval(approval): "approval-\(approval.reqId)"
        case let .main(sheet): "main-\(sheet.rawValue)"
        }
    }
}

/// A sheet MainTabs opens by itself: what a Shortcut, quick action or
/// control asked for, or the first-run AutoFill offer.
enum MainSheet: String, Identifiable, Equatable {
    case generator, scanCode, autofillOffer

    var id: String { rawValue }
}

struct SyncStatus: Equatable {
    var finishedAt: Date
    var drained: UInt32
    var rejected: UInt32
    var pulled: UInt32
    var pushed: UInt32
    var anomalies: [String]
    var failures: [String]
    var packExpiry: Date?
    /// Other devices this sync asked directly, and how many answered.
    var devicesTried = 0
    var devicesReached = 0
    /// A vault's remote store was part of this sync.
    var usedRemote = false

    /// A manual sync's toast: plain "Synced" only when everything it tried
    /// worked. No other devices and no remote is nothing to report.
    var summary: LocalizedStringResource {
        if !failures.isEmpty || !anomalies.isEmpty { return "Synced with problems" }
        guard !isClean else { return "Synced" }
        if devicesReached == 0, !usedRemote { return "No devices reachable" }
        return "Synced with \(devicesReached) of \(devicesTried) devices"
    }

    var isClean: Bool { failures.isEmpty && anomalies.isEmpty && devicesReached >= devicesTried }
}

/// The app's one coordinator: owns the unlocked `MobileSession`, moves every
/// blocking FFI call (Argon2id, disk, network) off the main actor, polls for
/// cross-device approvals while the app is active, and keeps AutoFill's
/// packs, Keychain bundles and identities fresh.
@MainActor
@Observable
final class AppModel {
    private(set) var phase: AppPhase = .starting {
        didSet { updatePresentations() }
    }
    private(set) var vaults: [MobileVaultInfo] = [] {
        didSet { if vaults.isEmpty != oldValue.isEmpty { updatePresentations() } }
    }
    private(set) var vaultsLoaded = false
    var selectedVaultId: String?
    /// New vault… or Join a vault…, opened from the vault switcher.
    var vaultSheet: VaultSheet?
    /// Bumped when a device joins or is removed, so Devices reloads.
    private(set) var devicesRevision = 0
    private(set) var approvals: [MobilePendingApproval] = [] {
        didSet { if approvalRequest != nil { updatePresentations() } }
    }
    private(set) var approvalsError: String?
    private(set) var syncStatus: SyncStatus?
    private(set) var isSyncing = false
    /// This iPhone's direct (iroh) network node, up while unlocked and active.
    private(set) var network: MobileNetworkStatus?
    /// The last direct sync with each of the vaults' other devices.
    private(set) var peerSync: [MobilePeerSyncResult] = []
    private(set) var biometricEnrolled = false
    /// How long the app may sit in the background, unlocked (Settings › Security).
    private(set) var autoLock: AutoLockTimeout
    /// Bumped after every edit so lists reload.
    private(set) var revision = 0
    var toast: Toast?
    var alert: String? {
        didSet { updatePresentations() }
    }
    /// A `dbjoin1:` link waiting to be joined, in memory only (never
    /// UserDefaults or disk): it carries the invite's key. Shown as the
    /// join sheet once unlocked; never joined without the user's tap.
    private(set) var pairingLink: PairingLink? {
        didSet { updatePresentations() }
    }
    /// Sheets on screen, the root's pairing sheet included: a new sheet or
    /// alert waits until they've fully closed, so neither is dropped.
    private(set) var openSheets = 0 {
        didSet { updatePresentations() }
    }
    /// The one sheet on screen (or on its way up) that opened by itself;
    /// see `updatePresentations`.
    private(set) var autoSheet: AutoSheet? {
        didSet { if autoSheet?.id != oldValue?.id { autoSheetCheck?.cancel() } }
    }
    /// `autoSheet`'s own `trackedSheet` has appeared: it's really up.
    private var autoSheetShown = false
    /// Waits to see `autoSheet` appear, and asks for it again if SwiftUI
    /// dropped it. One at a time: a new sheet, its appearing and every lock
    /// cancel it.
    private var autoSheetCheck: Task<Void, Never>?
    /// A request MainTabs asked to open (new, picked from the banner, or a
    /// Shortcut's Review), until its sheet is up.
    private var approvalRequest: String?
    /// Sheets MainTabs asked for, in order, until each is up.
    private var mainSheetRequests: [MainSheet] = []
    /// A pairing join is in flight: incoming links are ignored until it ends.
    var isJoining = false
    /// What Shortcuts, a quick action, a control or a notification asked
    /// for, held in memory until unlocked (see `perform(_:)`).
    private(set) var pendingAction: SystemAction? {
        didSet { if mainSheetRequests.contains(.autofillOffer) { updatePresentations() } }
    }
    /// An `otpauth:` link waiting to be saved, in memory only (never
    /// UserDefaults or disk): it carries the code's secret. Shown as the Add
    /// verification code sheet once unlocked; never saved without the user.
    private(set) var otpLink: OtpLink? {
        didSet { updatePresentations() }
    }
    /// A Credential Exchange hand-off from another app, held in memory until
    /// unlocked; its token works once, through the system.
    private(set) var credentialImport: CredentialImportRequest? {
        didSet { updatePresentations() }
    }
    /// A new vault's recovery kit until the user says it's stored, in memory
    /// only, so a rebuilt screen can show it again; every lock drops it. Its
    /// vault stays flagged in `preferences` until then (see `recoveryKitShown`).
    private(set) var unconfirmedKit: MobileVaultCreated?
    /// First run's create: its kit is on screen before the vault opens.
    private(set) var firstRunKit = false
    /// First run's Recover: Add your first vault opens Recover once set up.
    var firstRunRecover = false
    /// First run's join, paired before this device is set up: what arrived
    /// and waits in memory for the passphrase. Nothing is on disk until
    /// `finishFirstJoin`; Cancel and every lock discard it.
    private(set) var firstJoin: MobilePendingJoinInfo?
    /// "Join cancelled. Nothing was saved.", as the desktop says it, under
    /// the code a cancelled join went back to.
    var firstJoinNotice: String?
    private var pendingJoin: MobilePendingJoin?
    /// The old Deadbolt app's store is in this app's container (the app kept its bundle id).
    private(set) var legacyStoreFound = false
    /// First run with the old store here: Welcome asks for its passphrase, until Start fresh.
    private(set) var legacyFirstRun = false

    private(set) var session: MobileSession?
    private let dataDir: URL?
    private let sharedDir: URL?
    /// The old app's private and App Group stores; nil for a test's or demo's own directory.
    private let legacyDir: URL?
    private let legacySharedDir: URL?
    /// `legacy_listen` windows for vaults brought over from the old app (`startLegacyMerge`).
    private var legacyMerge: Task<Void, Never>?
    private var legacyMergeRun: UInt64 = 0
    private var pollTask: Task<Void, Never>?
    private var refreshTask: Task<Void, Never>?
    /// The quiet direct sync `checkPeersIfDue` runs; a sync waits for it.
    private var peerCheck: Task<[MobilePeerSyncResult]?, Never>?
    /// When other devices were last asked directly (a check or a sync).
    private var lastPeerCheck: ContinuousClock.Instant?
    /// Bumped by every `stopNetwork`: a start queued before it doesn't run,
    /// and one in flight doesn't report its node.
    private var networkEpoch: UInt64 = 0
    /// The last network start or stop: each new one runs after it, so an
    /// older stop can never land after a newer start.
    private var networkTail: Task<Void, Never>?
    /// What the next AutoFill refresh covers: these vaults, or nil for all.
    private var pendingVaults: Set<String>? = []
    private var pendingRemote = false
    private var isActive = true
    /// Back from the background since the last active phase: sync once.
    private var wasInBackground = false
    /// Backgrounded and not yet checked against `autoLock` on the way back.
    private var foregroundCheckPending = false
    /// When the app went to the background, on `AutoLock.now()`'s clock.
    private var backgroundedAt: TimeInterval?
    /// Bumped by every lock (and so by Immediately and the iPhone locking):
    /// a passphrase or Face ID unlock whose KDF straddled one is discarded.
    private var lockEpoch: UInt64 = 0
    /// An automatic lock happened off screen: hold the curtain on return so
    /// the unlocked screen's teardown never shows.
    private var holdCurtainOnForeground = false
    /// Keeps the app running briefly in the background (iOS allows about
    /// 30 seconds), so an iPhone lock's protected-data notification, posted
    /// about 10 seconds after the screen locks, still reaches `lock()`.
    private var lockWatch: BackgroundTask?
    let preferences: SecurityPreferences
    /// False in demo mode: the throwaway vault never reaches the Keychain or
    /// iOS's AutoFill suggestions.
    private let publishesAutoFill: Bool
    /// The Face ID wrapping key's home: the Keychain, or memory in demo mode.
    private let biometricKeys: BiometricKeyStore
    /// `AutoLock.now`, or a test's clock.
    private let clock: @Sendable () -> TimeInterval?
    /// Removed in `deinit`, which runs off the main actor.
    @ObservationIgnored nonisolated(unsafe) private var observers: [NSObjectProtocol] = []

    init(
        dataDir: URL? = nil, sharedDir: URL? = nil, preferences: SecurityPreferences = .standard,
        clock: @escaping @Sendable () -> TimeInterval? = AutoLock.now, publishesAutoFill: Bool = true,
        biometricKeys: BiometricKeyStore = .keychain
    ) {
        if let dataDir {
            self.dataDir = dataDir
            self.sharedDir = sharedDir ?? dataDir
            legacyDir = nil
            legacySharedDir = nil
        } else {
            self.dataDir = try? AppGroup.privateDataDirectory()
            self.sharedDir = sharedDir ?? (try? AppGroup.dataDirectory())
            legacyDir = AppGroup.legacyPrivateDirectory()
            legacySharedDir = AppGroup.legacySharedDirectory()
        }
        self.preferences = preferences
        self.publishesAutoFill = publishesAutoFill
        self.biometricKeys = biometricKeys
        self.clock = clock
        autoLock = preferences.autoLock
        start()
        observeLifecycle()
    }

    /// Releasing `lockWatch` ends its background task (`BackgroundTask.deinit`).
    deinit {
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    var dataPath: String { dataDir?.path(percentEncoded: false) ?? "" }
    var sharedPath: String { sharedDir?.path(percentEncoded: false) ?? "" }

    var selectedVault: MobileVaultInfo? {
        vaults.first { $0.id == selectedVaultId } ?? vaults.first { $0.isDefault } ?? vaults.first
    }

    private func start() {
        guard dataDir != nil, sharedDir != nil else {
            phase = .welcome
            alert = AppGroup.Failure.containerUnavailable(AppGroup.identifier).description
            return
        }
        protectStore()
        phase = mobileIsInitialized(dataDir: dataPath) ? .locked : .welcome
        legacyStoreFound = legacyDir.map { mobileLegacyDetect(legacyDir: $0.path(percentEncoded: false)) } ?? false
        legacyFirstRun = phase == .welcome && legacyStoreFound
    }

    private func protectStore() {
        guard let dataDir, let sharedDir else { return }
        AppGroup.protectDirectoryRecursively(at: dataDir)
        if sharedDir.standardizedFileURL != dataDir.standardizedFileURL {
            AppGroup.protectDirectoryRecursively(at: sharedDir)
        }
        biometricKeys.migrateOnLaunch()
        refreshBiometricState()
    }

    private func refreshBiometricState() {
        let token = (try? mobileBiometricToken(dataDir: dataPath)) ?? nil
        biometricEnrolled = token != nil && biometricKeys.exists()
    }

    // MARK: - Running FFI calls

    /// Runs `work` on a background thread: every `MobileSession` call blocks.
    nonisolated static func background<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    /// Runs `work` against the unlocked session, off the main actor. A
    /// `Locked` error means the session went away underneath us: show unlock.
    func run<T: Sendable>(_ work: @escaping @Sendable (MobileSession) throws -> T) async throws -> T {
        guard let session else { throw MobileError.Locked }
        do {
            return try await Self.background { try work(session) }
        } catch MobileError.Locked {
            lock()
            throw MobileError.Locked
        }
    }

    /// `run` for edits: reloads lists and refreshes AutoFill afterwards,
    /// repacking only `vault` when the edit touched just that one.
    func mutate<T: Sendable>(
        vault: String? = nil, _ work: @escaping @Sendable (MobileSession) throws -> T
    ) async throws -> T {
        let result = try await run(work)
        revision += 1
        scheduleAutofillRefresh(vault: vault)
        return result
    }

    // MARK: - Setup, unlock and lock

    /// Sets up this iPhone, then turns on Face ID first when `enableFaceID`
    /// (nil: biometrics weren't offered, so nothing is opted out). Cancelling
    /// that prompt still finishes setup, on the passphrase alone.
    func createDevice(passphrase: String, deviceName: String, enableFaceID: Bool? = nil) async -> Bool {
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        do {
            let session = try await Self.background {
                try MobileSession.setupSplit(
                    privateDir: dir, sharedDir: shared, passphrase: passphrase, deviceName: deviceName
                )
            }
            if let enableFaceID { preferences.faceIDOptedOut = !enableFaceID }
            await didUnlock(session, epoch: epoch, enrollFaceID: enableFaceID == true)
            // Set up but discarded (the app left, or the iPhone locked): unlock next.
            if phase == .welcome { phase = .locked }
            return true
        } catch {
            report(error)
            return false
        }
    }

    /// First run's Create: sets up this iPhone, makes its first vault and
    /// holds the vault's recovery kit on screen (`firstRunKit`) until the
    /// user has stored it. A vault that can't be made leaves the device set
    /// up with none: Add your first vault follows.
    func createFirstVault(passphrase: String, deviceName: String, enableFaceID: Bool? = nil) async -> Bool {
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        do {
            let session = try await Self.background {
                try MobileSession.setupSplit(
                    privateDir: dir, sharedDir: shared, passphrase: passphrase, deviceName: deviceName
                )
            }
            var created: MobileVaultCreated?
            var failure: Error?
            do {
                created = try await Self.background { try session.createVault(name: "personal") }
            } catch {
                failure = error
            }
            if let enableFaceID { preferences.faceIDOptedOut = !enableFaceID }
            let opened = await didUnlock(session, epoch: epoch, enrollFaceID: enableFaceID == true)
            if let created {
                recoveryKitShown(created)
                firstRunKit = opened
            } else if opened, let failure {
                report(failure)
            }
            if phase == .welcome { phase = .locked }
            return true
        } catch {
            report(error)
            return false
        }
    }

    /// First run's join, step one: pairs with the device showing `code`
    /// on a fresh key, before anything is saved. The vault waits in memory
    /// (`firstJoin`) for `finishFirstJoin`. A failed join keeps its key,
    /// so trying again never adds this device twice.
    func startFirstJoin(_ code: JoinCode, deviceName: String) async throws {
        let pending = try pendingJoin ?? MobilePendingJoin(deviceName: deviceName)
        pendingJoin = pending
        isJoining = true
        defer { isJoining = false }
        let arrived: MobilePendingJoinInfo = try await LongCall.run {
            switch code {
            case let .words(words):
                return try pending.joinIroh(code: words)
            case let .invite(payload):
                let preview = try pending.inspectQrInvite(qrPayload: payload, nowUnix: 0)
                return try pending.acceptQrInvite(
                    qrPayload: payload, selectedVaultIds: preview.vaults.map(\.vaultId), nowUnix: 0
                )
            }
        }
        guard pendingJoin === pending else { throw CancellationError() }
        firstJoin = arrived
    }

    /// First run's join, step two: sets this iPhone up on the key that
    /// joined, stores what arrived and opens it. A weak passphrase is
    /// refused and the vault keeps waiting.
    func finishFirstJoin(passphrase: String, enableFaceID: Bool? = nil) async -> Bool {
        guard let pending = pendingJoin, let arrived = firstJoin else { return false }
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        do {
            let session = try await Self.background {
                try pending.finishSplit(privateDir: dir, sharedDir: shared, passphrase: passphrase)
            }
            pendingJoin = nil
            firstJoin = nil
            endPairing()
            if let enableFaceID { preferences.faceIDOptedOut = !enableFaceID }
            if await didUnlock(session, epoch: epoch, enrollFaceID: enableFaceID == true) {
                let vaults = arrived.vaults
                show(verbatim: vaults.count == 1 ? "Joined \(vaults[0])" : "Joined \(vaults.count) vaults")
            }
            if phase == .welcome { phase = .locked }
            return true
        } catch {
            report(error)
            return false
        }
    }

    /// Back or Cancel on first run's join: ends a running pairing and
    /// discards what arrived. Nothing was saved; `saying` puts that under
    /// the code, as the desktop does after Cancel.
    func cancelFirstJoin(saying: Bool = false) {
        if firstJoin != nil {
            firstJoinNotice = saying ? String(localized: "Join cancelled. Nothing was saved.") : nil
        }
        firstJoin = nil
        guard let pending = pendingJoin else { return }
        pendingJoin = nil
        Task.detached(priority: .userInitiated) { pending.cancel() }
    }

    // MARK: - The old Deadbolt app

    /// The old app's store, as the core takes it.
    private var legacyPaths: (String, String)? {
        guard let legacyDir else { return nil }
        return (legacyDir.path(percentEncoded: false), legacySharedDir?.path(percentEncoded: false) ?? "")
    }

    /// Vaults brought over from the old app that haven't met another device's copy yet.
    private var legacyMergePending: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: "legacyMergePending") ?? []) }
        set { UserDefaults.standard.set(Array(newValue).sorted(), forKey: "legacyMergePending") }
    }

    /// First run's Start fresh: Welcome's own choices instead of the old vault.
    func startFresh() { legacyFirstRun = false }

    /// First run with the old app's store here: checks its passphrase, sets this iPhone
    /// up under it and brings every old vault over. A wrong passphrase is thrown for the
    /// screen to say (nothing is set up); anything else is reported.
    func setupFromLegacy(passphrase: String, deviceName: String, enableFaceID: Bool? = nil) async throws -> Bool {
        guard let paths = legacyPaths else { return false }
        let (old, oldShared) = paths
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        do {
            let (session, imported) = try await Self.background {
                try MobileSession.legacySetup(
                    privateDir: dir, sharedDir: shared, legacyDir: old, legacySharedDir: oldShared,
                    passphrase: passphrase, deviceName: deviceName
                )
            }
            legacyMergePending.formUnion(imported.vaults.map(\.id))
            if let enableFaceID { preferences.faceIDOptedOut = !enableFaceID }
            if await didUnlock(session, epoch: epoch, enrollFaceID: enableFaceID == true) {
                show(verbatim: Self.legacySummary(imported))
            }
            if phase == .welcome { phase = .locked }
            legacyFirstRun = false
            return true
        } catch MobileError.WrongPassphrase {
            throw MobileError.WrongPassphrase
        } catch {
            report(error)
            return false
        }
    }

    /// Settings' Bring over old vault: the old app's vaults into this set-up iPhone,
    /// skipping ones brought over before. A wrong passphrase is thrown, as above.
    func importLegacy(passphrase: String) async throws -> Bool {
        guard let paths = legacyPaths else { return false }
        let (old, oldShared) = paths
        do {
            let imported = try await run {
                try $0.legacyImport(legacyDir: old, legacySharedDir: oldShared, passphrase: passphrase)
            }
            legacyMergePending.formUnion(imported.vaults.map(\.id))
            if !imported.vaults.isEmpty { await vaultsAdded(imported.vaults) }
            show(verbatim: Self.legacySummary(imported))
            startLegacyMerge()
            return true
        } catch MobileError.WrongPassphrase {
            throw MobileError.WrongPassphrase
        } catch {
            report(error)
            return false
        }
    }

    nonisolated static func legacySummary(_ imported: MobileLegacyImport) -> String {
        switch imported.vaults.count {
        case 0: imported.skipped.isEmpty ? "No vaults to bring over" : "Already brought over"
        case 1: "Brought over \(imported.vaults[0].name)"
        default: "Brought over \(imported.vaults.count) vaults"
        }
    }

    /// How long each `legacy_listen` waits, and the pause between rounds. Short: the core
    /// takes one call at a time, so a long wait would hold up everything else.
    nonisolated static let legacyListenWindowMs: UInt64 = 8_000
    nonisolated static let legacyListenPause: Duration = .seconds(20)

    /// While unlocked and active, looks for other devices that brought over the same old
    /// vault and merges with them. A merged vault takes the other device's id, and stops
    /// being looked for; so does one this device no longer holds.
    private func startLegacyMerge() {
        guard legacyMerge == nil, let session, isActive, !legacyMergePending.isEmpty else { return }
        legacyMergeRun &+= 1
        let run = legacyMergeRun
        let window = Self.legacyListenWindowMs
        legacyMerge = Task { [weak self] in
            defer { if let self, self.legacyMergeRun == run { self.legacyMerge = nil } }
            while !Task.isCancelled {
                guard let self, self.session === session, self.isActive else { return }
                if !self.vaultsLoaded { await self.reloadVaults() }
                let held = Set(self.vaults.map(\.id))
                let pending = self.legacyMergePending
                if self.vaultsLoaded, !pending.isSubset(of: held) { self.legacyMergePending = pending.intersection(held) }
                let ids = pending.intersection(held).sorted()
                if ids.isEmpty { return }
                for id in ids {
                    let result = try? await LongCall.run { try session.legacyListen(vault: id, timeoutMs: window) }
                    guard !Task.isCancelled, self.session === session else { return }
                    guard let result, result.joined else { continue }
                    self.legacyMergePending.remove(id)
                    if self.selectedVaultId == id { self.selectedVaultId = result.vault.id }
                    await self.reloadVaults()
                    self.revision += 1
                    self.scheduleAutofillRefresh()
                    self.show(verbatim: "Merged \(result.vault.name) with your other device")
                }
                try? await Task.sleep(for: Self.legacyListenPause)
            }
        }
    }

    private func stopLegacyMerge() {
        legacyMergeRun &+= 1
        legacyMerge?.cancel()
        legacyMerge = nil
    }

    /// `offerFaceID` is the unlock screen's "Turn on Face ID" box, or nil
    /// when it wasn't shown. Unchecking it opts out of the offer.
    func unlock(passphrase: String, offerFaceID: Bool? = nil) async -> Bool {
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        do {
            let session = try await Self.background {
                try MobileSession.unlockPassphraseSplit(
                    privateDir: dir, sharedDir: shared, passphrase: passphrase
                )
            }
            if offerFaceID == false { preferences.faceIDOptedOut = true }
            return await didUnlock(session, epoch: epoch, enrollFaceID: offerFaceID == true)
        } catch {
            report(error)
            return false
        }
    }

    func unlockWithFaceID() async {
        guard biometricEnrolled else { return }
        let dir = dataPath
        let shared = sharedPath
        let epoch = lockEpoch
        let changed = String(
            localized: "\(Biometrics.label) changed on this \(ThisDevice.kind). Unlock with your passphrase to turn \(Biometrics.label) back on."
        )
        do {
            let context = try await Biometrics.verify(reason: String(localized: "Unlock your vaults"))
            guard let keyBox = try biometricKeys.read(context) else {
                throw MobileError.InvalidBiometric
            }
            defer { keyBox.scrub() }
            let session = try await Self.background {
                defer { keyBox.scrub() }
                return try keyBox.withData { keyData in
                    try MobileSession.unlockBiometricSplit(
                        privateDir: dir, sharedDir: shared, wrappingKey: keyData
                    )
                }
            }
            await didUnlock(session, epoch: epoch)
        } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            return
        } catch MobileError.InvalidBiometric {
            forgetFaceID(reason: changed)
        } catch let error as KeychainError where error.status == errSecItemNotFound || error.status == errSecAuthFailed {
            // The key is gone, or the Keychain no longer accepts this Face ID
            // (enrollment changed): ask for the passphrase, as for a changed key.
            forgetFaceID(reason: changed)
        } catch {
            report(error)
        }
    }

    private func forgetFaceID(reason: String) {
        _ = try? mobileClearBiometric(dataDir: dataPath)
        try? biometricKeys.delete()
        biometricEnrolled = false
        alert = reason
    }

    /// Turns Face ID unlock on (after a fresh Face ID check) or off. Turning
    /// it off opts out of the unlock screen's offer; turning it on opts back in.
    @discardableResult
    func setFaceID(_ enabled: Bool) async -> FaceIDChange {
        defer { refreshBiometricState() }
        do {
            if enabled {
                let currentSession = session
                let dir = dataPath
                let context = try await Biometrics.verify(reason: String(localized: "Turn on \(Biometrics.label) unlock"))
                let token = context.evaluatedPolicyDomainState ?? Data()
                var enrolled = try await run { try $0.enrollBiometric(token: token) }
                defer {
                    if !enrolled.wrappingKey.isEmpty {
                        enrolled.wrappingKey.resetBytes(in: 0..<enrolled.wrappingKey.count)
                    }
                }
                let slotId = enrolled.slotId
                guard self.session === currentSession else {
                    _ = try? await Self.background {
                        try mobileRollbackBiometric(dataDir: dir, slotId: slotId)
                    }
                    return .interrupted
                }
                do {
                    try biometricKeys.save(enrolled.wrappingKey, context)
                } catch {
                    do {
                        _ = try await run { try $0.rollbackBiometric(slotId: slotId) }
                    } catch MobileError.Locked {
                        _ = try? await Self.background {
                            try mobileRollbackBiometric(dataDir: dir, slotId: slotId)
                        }
                    } catch {}
                    throw error
                }
                do {
                    try await run { try $0.commitBiometric(slotId: slotId) }
                } catch MobileError.Locked {
                    try await Self.background {
                        try mobileCommitBiometric(dataDir: dir, slotId: slotId)
                    }
                }
                biometricKeys.deleteLegacyShared()
            } else {
                _ = try await run { try $0.clearBiometric() }
                try biometricKeys.delete()
            }
            preferences.faceIDOptedOut = !enabled
            return .done
        } catch Biometrics.Failure.cancelled {
            return .cancelled
        } catch Biometrics.Failure.interrupted {
            return .interrupted
        } catch {
            return .failed(ErrorText.describe(error))
        }
    }

    func setAutoLock(_ timeout: AutoLockTimeout) {
        autoLock = timeout
        preferences.autoLock = timeout
    }

    /// Lists vaults before showing them, so the root view never flashes the
    /// wrong screen (or swaps one out from under a sheet).
    /// With `enrollFaceID`, Face ID is turned on before the unlocked screen
    /// shows. The user cancelling opts out of the offer; an error is reported
    /// once unlocked, since the screen that asked is gone by then.
    /// A KDF that finished after a lock (`epoch` moved), in the background
    /// or behind the iPhone's lock screen is zeroized at once, never kept.
    /// Two unlocks that overlap (Face ID and a passphrase) never both land:
    /// the one that finishes second is zeroized, not swapped in over the first.
    @discardableResult
    private func didUnlock(_ session: MobileSession, epoch: UInt64, enrollFaceID: Bool = false) async -> Bool {
        let app = UIApplication.shared
        guard self.session == nil, epoch == lockEpoch, app.applicationState != .background, app.isProtectedDataAvailable else {
            Self.zeroize(session)
            return false
        }
        self.session = session
        if enrollFaceID {
            let change = await setFaceID(true)
            if FaceIDOffer.optsOut(after: change) { preferences.faceIDOptedOut = true }
            if case let .failed(message) = change { alert = message }
            guard self.session === session else { return false }
            guard Self.inForeground() else { return discardUnlock() }
        }
        await reloadVaults()
        guard self.session === session else { return false }
        guard Self.inForeground() else { return discardUnlock() }
        phase = .unlocked
        startPolling()
        startNetwork()
        startLegacyMerge()
        scheduleAutofillRefresh(syncRemote: true)
        return true
    }

    /// Not in the background and not behind the iPhone's lock screen.
    private static func inForeground() -> Bool {
        let app = UIApplication.shared
        return app.applicationState != .background && app.isProtectedDataAvailable
    }

    /// The app left (or the iPhone locked) while an unlock was finishing:
    /// it never shows; its keys are wiped like any lock's.
    private func discardUnlock() -> Bool {
        lock(animated: false)
        return false
    }

    /// Zeroizes `session`'s keys off the main actor inside a UIKit
    /// background task, so the wipe finishes even if iOS suspends the app.
    private static func zeroize(_ session: MobileSession) {
        let task = BackgroundTask(name: "Lock Deadbolt")
        Task {
            defer { task.end() }
            await Task.detached(priority: .high) { session.lock() }.value
        }
    }

    /// Drops the session and zeroizes its keys in the core inside a UIKit
    /// background task, so the wipe finishes even if iOS suspends the app.
    /// Not `animated` (every automatic lock), the unlocked screen and its
    /// sheets go at once instead of fading or sliding away on screen.
    func lock(animated: Bool = true) {
        // What a Shortcut asked for never outlives a lock.
        pendingAction = nil
        approvalRequest = nil
        mainSheetRequests = []
        autoSheetCheck?.cancel()
        lockEpoch &+= 1
        backgroundedAt = nil
        foregroundCheckPending = false
        endLockWatch()
        var transaction = Transaction()
        transaction.disablesAnimations = !animated
        firstRunKit = false
        cancelFirstJoin()
        guard let session else {
            withTransaction(transaction) {
                pairingLink = nil
                isJoining = false
                otpLink = nil
                credentialImport = nil
                unconfirmedKit = nil
            }
            return
        }
        self.session = nil
        if !animated, !isActive || UIApplication.shared.applicationState != .active {
            holdCurtainOnForeground = true
        }
        withTransaction(transaction) {
            pairingLink = nil
            isJoining = false
            otpLink = nil
            credentialImport = nil
            phase = .locked
            // The unlocked screen's sheets go with it, whether or not each
            // gets to report its own disappearance.
            openSheets = 0
            unconfirmedKit = nil
            vaults = []
            vaultsLoaded = false
            approvals = []
            network = nil
            peerSync = []
        }
        stopPolling()
        stopLegacyMerge()
        refreshTask?.cancel()
        pendingVaults = []
        pendingRemote = false
        Self.zeroize(session)
    }

    // MARK: - Scene phase and auto-lock

    /// Inactive (app switcher, Face ID sheet, Control Center) pauses polling.
    /// Background starts the auto-lock clock (or locks, for Immediately);
    /// coming back checks it before anything unlocked runs, then syncs once.
    func scenePhaseChanged(active: Bool, background: Bool) {
        isActive = active
        if active {
            defer { wasInBackground = false }
            willEnterForeground()
            guard session != nil else { return }
            startPolling()
            startNetwork()
            startLegacyMerge()
            if wasInBackground { scheduleAutofillRefresh(syncRemote: true) }
        } else {
            stopPolling()
            stopLegacyMerge()
            // UIKit's notification normally got here first; this is the backstop.
            if background, UIApplication.shared.applicationState == .background { didEnterBackground() }
        }
    }

    /// UIKit's lifecycle notifications arrive synchronously, ahead of
    /// SwiftUI's scene phase: the clock starts the moment the app leaves,
    /// and an expired lock lands before the privacy curtain lifts.
    private func observeLifecycle() {
        let center = NotificationCenter.default
        let events: [(Notification.Name, @MainActor @Sendable (AppModel) -> Void)] = [
            (UIApplication.didEnterBackgroundNotification, { $0.didEnterBackground() }),
            (UIApplication.willEnterForegroundNotification, { $0.willEnterForeground() }),
            // The iPhone itself locked: never hold unwrapped keys behind its lock screen.
            (UIApplication.protectedDataWillBecomeUnavailableNotification, { $0.lock(animated: false) }),
            (UIApplication.willTerminateNotification, { $0.lock(animated: false) }),
        ]
        for (name, action) in events {
            // UIKit posts these on the main thread; a nil queue runs the block
            // synchronously, before the post returns.
            observers.append(center.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    action(self)
                }
            })
        }
    }

    /// Starts the auto-lock clock once per trip to the background, or locks
    /// at once for Immediately. Polling has already stopped.
    func didEnterBackground() {
        stopPolling()
        stopNetwork()
        stopLegacyMerge()
        pendingAction = nil
        // A Shortcut's sheet is dropped with its action; the AutoFill offer waits.
        mainSheetRequests.removeAll { $0 != .autofillOffer }
        // A waiting AutoFill refresh would sync over a network iOS is about
        // to suspend: the return (`wasInBackground`) syncs everything instead.
        refreshTask?.cancel()
        wasInBackground = true
        // An unlock still deriving its key started before the app left: it
        // could finish long after the auto-lock would have run. Discard it.
        if session == nil { lockEpoch &+= 1 }
        guard !foregroundCheckPending else { return }
        foregroundCheckPending = true
        backgroundedAt = clock()
        if autoLock == .immediately {
            lock(animated: false)
        } else if session != nil, lockWatch == nil {
            lockWatch = BackgroundTask(name: "Watch for iPhone lock")
        }
    }

    private func endLockWatch() {
        lockWatch?.end()
        lockWatch = nil
    }

    /// Locks when the app was away at least `autoLock`, before the unlocked
    /// screen, its polling or a waiting pairing invite can be used. The
    /// privacy curtain stays up a moment longer so nothing shows while the
    /// unlocked screen and its sheets go. Runs once per trip.
    func willEnterForeground() {
        if holdCurtainOnForeground {
            holdCurtainOnForeground = false
            PrivacyCurtain.shared.hold(for: 0.45)
        }
        guard foregroundCheckPending else { return }
        foregroundCheckPending = false
        endLockWatch()
        let since = backgroundedAt
        backgroundedAt = nil
        guard session != nil,
              AutoLock.shouldLockOnForeground(backgroundedAt: since, nowUptime: clock(), timeout: autoLock)
        else { return }
        PrivacyCurtain.shared.hold(for: 0.45)
        lock(animated: false)
    }

    // MARK: - Vaults

    func reloadVaults() async {
        let current = session
        guard current != nil else { return }
        do {
            let list = try await run { try $0.listVaults() }
            guard self.session === current else { return }
            vaults = list
            vaultsLoaded = true
            if selectedVaultId == nil || !list.contains(where: { $0.id == selectedVaultId }) {
                selectedVaultId = (list.first { $0.isDefault } ?? list.first)?.id
            }
        } catch MobileError.Locked {
            return
        } catch {
            report(error)
        }
    }

    /// The vault switcher's choice: it selects items, devices and settings,
    /// and stays the default for the next unlock.
    func select(_ vaultId: String) {
        guard vaultId != selectedVaultId else { return }
        selectedVaultId = vaultId
        Task {
            guard (try? await run { try $0.setDefaultVault(vault: vaultId) }) != nil else { return }
            await reloadVaults()
            // AutoFill lists the default vault first.
            scheduleAutofillRefresh(vault: vaultId)
        }
    }

    func devicesChanged() { devicesRevision += 1 }

    /// After this device left or deleted a vault: select another, and let
    /// AutoFill drop its pack and bundle.
    func vaultLeft(_ vaultId: String) async {
        if selectedVaultId == vaultId { selectedVaultId = nil }
        revision += 1
        await reloadVaults()
        scheduleAutofillRefresh()
    }

    /// After a vault is created, joined or recovered: list it and publish its pack.
    func vaultAdded(_ vault: MobileVaultInfo) async {
        await vaultsAdded([vault])
    }

    /// A new vault's kit is on screen. Its vault is flagged first, by id: if
    /// the kit is lost before "I've stored these words" (a lock, the app
    /// being closed), its settings say so.
    func recoveryKitShown(_ created: MobileVaultCreated) {
        preferences.unsavedRecoveryKits.insert(created.vault.id)
        if session != nil { unconfirmedKit = created }
    }

    func recoveryKitStored(vault id: String) {
        preferences.unsavedRecoveryKits.remove(id)
        if unconfirmedKit?.vault.id == id {
            unconfirmedKit = nil
            firstRunKit = false
        }
    }

    /// The vault's kit was lost unconfirmed (and isn't still on screen).
    func recoveryKitUnsaved(_ vaultId: String) -> Bool {
        unconfirmedKit?.vault.id != vaultId && preferences.unsavedRecoveryKits.contains(vaultId)
    }

    /// After pairing joins one or more vaults: select the first, list them
    /// and publish their packs.
    func vaultsAdded(_ added: [MobileVaultInfo]) async {
        if let first = added.first { selectedVaultId = first.id }
        revision += 1
        await reloadVaults()
        scheduleAutofillRefresh(syncRemote: true)
    }

    // MARK: - Pairing links

    /// What the pairing sheet should show. The link it already shows stays;
    /// a new one waits until unlocked and until every sheet and alert has
    /// closed (a different link first closes the old sheet), because SwiftUI
    /// drops a presentation made while another is still on screen.
    nonisolated static func pairingToPresent(
        link: PairingLink?, shown: PairingLink?, unlocked: Bool, alert: Bool, openSheets: Int
    ) -> PairingLink? {
        guard let link, unlocked else { return nil }
        if shown?.id == link.id { return link }
        guard shown == nil, !alert, openSheets == 0 else { return nil }
        return link
    }


    /// A `dbjoin1:` link from the Camera app. Holds it until the user has
    /// unlocked (or set up this iPhone) and taps Join; never joins on its own.
    /// Other schemes are ignored, and so is every link while a join is in
    /// flight; a malformed invite replaces any waiting one with an alert.
    func handleIncomingURL(_ url: URL) {
        // Settle the auto-lock first: an expired lock must not wipe this link.
        willEnterForeground()
        if OtpLink.handles(url) { return receiveOtpLink(url.absoluteString) }
        guard url.scheme?.lowercased() == PairingLink.scheme, !isJoining else { return }
        guard let payload = PairingLink.payload(from: url) else {
            pairingLink = nil
            alert = String(localized: "That link isn't a Deadbolt code.")
            return
        }
        alert = nil
        pairingLink = PairingLink(payload: payload)
    }

    /// Hands the waiting invite to the pairing screen once, leaving only the
    /// sheet's identity behind.
    func takePairingPayload() -> String? {
        guard let link = pairingLink, !link.payload.isEmpty else { return nil }
        pairingLink = PairingLink(payload: "", id: link.id)
        return link.payload
    }

    /// Cancelled, finished or dismissed: forget that link (and only that
    /// one, so a newer link that arrived meanwhile survives).
    func endPairing(_ id: UUID? = nil) {
        guard id == nil || pairingLink?.id == id else { return }
        pairingLink = nil
    }

    // MARK: - System actions

    /// From outside the app: Lock locks at once; anything else waits until
    /// unlocked (in memory only), and is dropped if the app leaves first.
    /// The main screen takes it with `takePendingAction()`.
    func perform(_ action: SystemAction) {
        if action == .lock {
            lock(animated: isActive && UIApplication.shared.applicationState == .active)
            return
        }
        // Settle the auto-lock first, as for links: an expired lock comes before the action.
        willEnterForeground()
        pendingAction = action
    }

    func takePendingAction() -> SystemAction? {
        guard phase == .unlocked, let action = pendingAction else { return nil }
        pendingAction = nil
        return action
    }

    // MARK: - Verification-code links and credential imports

    /// A setup link from the Camera app or a website (`apple-otpauth:` read
    /// as `otpauth:`). It waits until unlocked and the user picks a login;
    /// HOTP or a malformed link replaces any waiting one with an alert.
    func receiveOtpLink(_ raw: String) {
        switch OtpLink.parse(raw) {
        case let .success(link):
            alert = nil
            otpLink = link
        case let .failure(failure):
            otpLink = nil
            alert = failure.message
        }
    }

    /// Saved, cancelled or swiped away: forget that link (only that one),
    /// and close its sheet. A newer link waiting behind it opens next.
    func endOtpLink(_ id: UUID) {
        if presentedOtpLink?.id == id { autoSheet = nil }
        if otpLink?.id == id { otpLink = nil }
    }

    /// Another app chose Deadbolt in the system's export sheet. The token
    /// waits until unlocked; the import itself always waits for the user.
    func receiveCredentialImport(token: UUID) {
        willEnterForeground()
        credentialImport = CredentialImportRequest(token: token)
    }

    func endCredentialImport(_ id: UUID) {
        if presentedCredentialImport?.id == id { autoSheet = nil }
        if credentialImport?.id == id { credentialImport = nil }
    }

    // MARK: - Sheets that open by themselves

    // Every sheet that opens without a tap on what's on screen goes through
    // `updatePresentations`, under one rule: it opens only onto a clear
    // screen (unlocked, no sheet up or on its way up, no alert); otherwise
    // it waits, and every change to any of those tries again. That covers
    // Join a vault, code links and imports (RootView, IncomingSheets)
    // and MainTabs' request sheet, Shortcut sheets and AutoFill offer.
    // SwiftUI drops a sheet asked for while another presentation (or a tab
    // switch) is under way, without a word: a sheet whose `trackedSheet`
    // hasn't appeared a second after it was asked for is let go and asked
    // for again (`autoSheetDropped`), so no state ever says "showing" over
    // an empty screen.

    var presentedPairing: PairingLink? {
        if case let .pairing(link)? = autoSheet { link } else { nil }
    }

    var presentedOtpLink: OtpLink? {
        if case let .otpLink(link)? = autoSheet { link } else { nil }
    }

    var presentedCredentialImport: CredentialImportRequest? {
        if case let .credentialImport(request)? = autoSheet { request } else { nil }
    }

    var presentedApproval: MobilePendingApproval? {
        if case let .approval(approval)? = autoSheet { approval } else { nil }
    }

    var presentedMainSheet: MainSheet? {
        if case let .main(sheet)? = autoSheet { sheet } else { nil }
    }

    /// Nothing above the screen: no sheet, none on its way up, no alert.
    var screenIsClear: Bool { openSheets == 0 && autoSheet == nil && alert == nil }

    /// MainTabs: open this request once the screen is clear (now, if it is).
    func requestApproval(_ id: String) {
        guard presentedApproval?.reqId != id else { return }
        approvalRequest = id
        updatePresentations()
    }

    /// MainTabs: open this sheet once the screen is clear (now, if it is).
    func requestSheet(_ sheet: MainSheet) {
        if !mainSheetRequests.contains(sheet) { mainSheetRequests.append(sheet) }
        updatePresentations()
    }

    /// A self-opening sheet was swiped away or dismissed itself.
    func endAutoSheet(_ sheet: AutoSheet) {
        if autoSheet?.id == sheet.id { autoSheet = nil }
    }

    /// `opensItself`: the sheet is `autoSheet`, now really on screen.
    func sheetAppeared(opensItself: Bool = false) {
        if opensItself, let shown = autoSheet, !autoSheetShown {
            autoSheetShown = true
            autoSheetCheck?.cancel()
            switch shown {
            case let .approval(approval) where approvalRequest == approval.reqId: approvalRequest = nil
            case let .main(sheet): mainSheetRequests.removeAll { $0 == sheet }
            default: break
            }
        }
        openSheets += 1
    }

    func sheetDisappeared(opensItself: Bool = false) {
        // Gone, whether or not its binding was told: the slot is free.
        if opensItself, autoSheetShown {
            autoSheetShown = false
            autoSheet = nil
        }
        openSheets = max(0, openSheets - 1)
    }

    /// What's up stays until it ends: a code link or an import never closes
    /// for a newer one, which waits; only a different pairing link first
    /// closes the old check, and locking closes everything. The next sheet
    /// opens in this order: Join a vault, a code link, an import, a
    /// request from another device, what a Shortcut asked for, then the
    /// AutoFill offer (after any Shortcut action still to take).
    /// `drops`: how many times in a row SwiftUI has dropped what it asked for.
    private func updatePresentations(drops: Int = 0) {
        let unlocked = phase == .unlocked
        // All but Join a vault need a vault, and MainTabs on screen.
        let tabs = unlocked && !vaults.isEmpty
        if let id = approvalRequest, !approvals.contains(where: { $0.reqId == id }) { approvalRequest = nil }
        if preferences.autofillOffered { mainSheetRequests.removeAll { $0 == .autofillOffer } }
        switch autoSheet {
        case nil:
            break
        case let .pairing(shown)?:
            let kept = Self.pairingToPresent(
                link: pairingLink, shown: shown, unlocked: unlocked, alert: alert != nil, openSheets: openSheets
            )
            if kept != shown { autoSheet = kept.map(AutoSheet.pairing) }
        case .some:
            if !tabs { autoSheet = nil }
        }
        guard autoSheet == nil, unlocked, openSheets == 0, alert == nil else { return }
        let next: AutoSheet? = if let pairingLink {
            .pairing(pairingLink)
        } else if !tabs {
            nil
        } else if let otpLink {
            .otpLink(otpLink)
        } else if let credentialImport {
            .credentialImport(credentialImport)
        } else if let id = approvalRequest, let approval = approvals.first(where: { $0.reqId == id }) {
            .approval(approval)
        } else if let sheet = mainSheetRequests.first(where: { $0 != .autofillOffer || pendingAction == nil }) {
            .main(sheet)
        } else {
            nil
        }
        guard let next else { return }
        autoSheet = next
        autoSheetShown = false
        autoSheetCheck = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            guard !Task.isCancelled else { return }
            self?.autoSheetDropped(next, drops: drops + 1)
        }
    }

    /// Asked for this many times in a row and never up: let go until the
    /// next change, so the screen it holds isn't blocked for good.
    private static let autoSheetTries = 5

    /// `sheet` hasn't appeared a second after it was asked for: SwiftUI
    /// dropped it. Its request still waits, so it's asked for again, but a
    /// frame later: put back in the same turn, SwiftUI would see one
    /// unchanged sheet and never present it.
    private func autoSheetDropped(_ sheet: AutoSheet, drops: Int) {
        guard autoSheet?.id == sheet.id, !autoSheetShown else { return }
        autoSheet = nil
        guard drops < Self.autoSheetTries else { return }
        autoSheetCheck = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(100))
            guard !Task.isCancelled, let self, autoSheet == nil else { return }
            updatePresentations(drops: drops)
        }
    }

    // MARK: - Approvals

    /// The desktop's cadence (#384): every 3 seconds while a request is
    /// pending, every 15 seconds otherwise.
    nonisolated static func pollInterval(pending: Bool) -> Duration {
        pending ? .seconds(3) : .seconds(15)
    }

    private func startPolling() {
        guard pollTask == nil, isActive, session != nil else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                self?.checkPeersIfDue()
                await self?.pollApprovals()
                let pending = self?.approvals.isEmpty == false
                try? await Task.sleep(for: AppModel.pollInterval(pending: pending))
            }
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    func pollApprovals() async {
        guard let current = session else { return }
        do {
            // Requests reach this iPhone two ways: a vault's remote mailbox,
            // and directly from the asking device over iroh. A mailbox that
            // can't be reached doesn't hide the direct ones.
            let (pending, mailboxError) = try await run { session in
                var seen = Set<String>()
                var mailbox: [MobilePendingApproval] = []
                var mailboxError: String?
                do {
                    mailbox = try session.pollPendingApprovals(nowUnix: 0)
                } catch MobileError.Locked {
                    throw MobileError.Locked
                } catch {
                    mailboxError = ErrorText.describe(error)
                }
                let direct = (try? session.pendingApprovals(nowUnix: 0)) ?? []
                return ((mailbox + direct).filter { seen.insert($0.reqId).inserted }, mailboxError)
            }
            // Locked (or locked and unlocked again) meanwhile: not this session's list.
            guard self.session === current else { return }
            let now = UInt64(Date().timeIntervalSince1970)
            approvals = pending.filter { $0.expiresUnix > now }.sorted { $0.issuedUnix > $1.issuedUnix }
            approvalsError = mailboxError
        } catch MobileError.Locked {
        } catch {
            guard self.session === current else { return }
            approvalsError = ErrorText.describe(error)
        }
    }

    /// How often an open, unlocked app asks its other devices directly.
    static let peerCheckInterval: Duration = .seconds(15)

    /// Pushes from other devices commit into the core as they arrive, but only
    /// `syncPeers()` reports them (#455). While unlocked and active, run it
    /// quietly every `peerCheckInterval` (never alongside a sync, without a
    /// spinner or toast) so pushed items show up without a manual sync.
    private func checkPeersIfDue() {
        guard let session, isActive, !isSyncing, peerCheck == nil,
              lastPeerCheck.map({ ContinuousClock.now - $0 >= Self.peerCheckInterval }) ?? true
        else { return }
        lastPeerCheck = .now
        let check = Task.detached(priority: .utility) { () -> [MobilePeerSyncResult]? in
            // No node or no other devices: nothing to ask, and nothing dialed.
            guard let status = try? session.networkStatus(), status.running, status.knownPeers > 0 else { return nil }
            return try? session.syncPeers()
        }
        peerCheck = check
        Task { [weak self] in
            let peers = await check.value
            guard let self else { return }
            peerCheck = nil
            guard self.session === session, let peers else { return }
            peerSync = peers
            // What arrived can touch any vault, and add or rename one.
            guard peers.contains(where: { $0.received > 0 }) else { return }
            await reloadVaults()
            guard self.session === session else { return }
            revision += 1
            scheduleAutofillRefresh()
        }
    }

    /// Allow runs a fresh Face ID check first; only its success sets
    /// `uvVerified`. Deny signs and sends at once, without Face ID.
    func decide(
        _ approval: MobilePendingApproval, allow: Bool, allowSession: Bool = false, chosen: [MobileApprovalChoice] = []
    ) async throws {
        if allow {
            // Names the asking device chose: one clean line in the system's prompt.
            func line(_ text: String) -> String {
                ApprovalDisplay.clean(text, limit: 80).replacingOccurrences(of: "\n", with: " ")
            }
            _ = try await Biometrics.verify(
                reason: String(localized: "Allow \(line(approval.originDeviceName)) to use \(line(approval.vaultName))")
            )
        }
        let verified = allow
        try await run {
            try $0.decideApproval(
                reqId: approval.reqId, allow: allow, allowSession: allowSession,
                chosen: chosen, uvVerified: verified, nowUnix: 0
            )
        }
        approvals.removeAll { $0.reqId == approval.reqId }
        show(allow ? "Allowed" : "Denied", symbol: allow ? "checkmark.shield.fill" : "xmark.shield.fill")
    }

    // MARK: - Sync and AutoFill

    /// Debounces AutoFill refreshes. Requests merge until it runs: the vaults
    /// edits touched (`vault`), or every vault (nil), and a remote sync if
    /// any asked for one. A refresh due while a sync runs waits for it.
    func scheduleAutofillRefresh(syncRemote: Bool = false, vault: String? = nil) {
        if let vault { pendingVaults?.insert(vault) } else { pendingVaults = nil }
        pendingRemote = pendingRemote || syncRemote
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(self?.pendingRemote == true ? 50 : 600))
            while self?.isSyncing == true, !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(200))
            }
            guard !Task.isCancelled, let self else { return }
            let only = pendingVaults, remote = pendingRemote
            pendingVaults = []
            pendingRemote = false
            await syncNow(remote: remote, quiet: true, only: only)
        }
    }

    /// Syncs vaults that have a remote (when `remote`), drains AutoFill's
    /// outbox, repacks each vault (or just `only`), stores fresh bundles in
    /// the Keychain and republishes AutoFill identities if they changed.
    func syncNow(remote: Bool = true, quiet: Bool = false, only: Set<String>? = nil) async {
        guard session != nil, !isSyncing else { return }
        isSyncing = true
        defer { isSyncing = false }
        // A quiet direct check in flight finishes first: one sync at a time.
        _ = await peerCheck?.value
        guard let session, let sharedDir else { return }
        let vaults = self.vaults
        let privateDir = self.dataDir
        // The direct network is down outside the foreground.
        let direct = remote && isActive
        if direct { lastPeerCheck = .now }
        let publishes = publishesAutoFill
        do {
            let (outcome, peers) = try await Self.background {
                // Other devices first, directly, so the repack below already
                // holds what they sent. Offline devices are only reported.
                var peers: [MobilePeerSyncResult]?
                var peerError: String?
                if direct {
                    do {
                        peers = try session.syncPeers()
                    } catch MobileError.Locked {
                        throw MobileError.Locked
                    } catch {
                        // Only a problem when there was another device to reach.
                        if ((try? session.networkStatus())?.knownPeers ?? 0) > 0 { peerError = ErrorText.describe(error) }
                    }
                }
                // What they sent can touch any vault, and add or rename one:
                // list them again and repack every one.
                let received = peers?.contains { $0.received > 0 } == true
                var result = try AutoFillPublisher.refresh(
                    session: session, vaults: received ? (try? session.listVaults()) ?? vaults : vaults,
                    dataDir: sharedDir, syncRemote: remote, only: received ? nil : only, storesBundles: publishes
                )
                if let privateDir, privateDir.standardizedFileURL != sharedDir.standardizedFileURL {
                    AppGroup.protectDirectoryRecursively(at: privateDir)
                }
                if let peers {
                    result.status.pulled += peers.reduce(0) { $0 + $1.received }
                    result.status.pushed += peers.reduce(0) { $0 + $1.sent }
                    result.status.devicesTried = peers.count
                    result.status.devicesReached = peers.filter { $0.error == nil }.count
                }
                // After `complete` was decided: a missed device never holds
                // back AutoFill's identities.
                if let peerError { result.status.failures.append(String(localized: "Direct sync: \(peerError)")) }
                result.status.usedRemote = remote && vaults.contains { $0.isMember && $0.hasRemote }
                return (result, peers)
            }
            // Locked (or relocked) while the refresh ran: publish nothing.
            guard self.session === session else { return }
            if let peers { peerSync = peers }
            if outcome.complete, publishesAutoFill { try? await CredentialStoreSync.publish(outcome.records) }
            syncStatus = outcome.status
            if outcome.status.pulled > 0 {
                await reloadVaults()
                guard self.session === session else { return }
            }
            if outcome.status.drained > 0 || outcome.status.pulled > 0 { revision += 1 }
            if !quiet {
                let status = outcome.status
                show(status.summary, symbol: status.isClean ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
            }
        } catch MobileError.Locked {
            return
        } catch {
            if !quiet { report(error) }
        }
    }

    // MARK: - Direct network

    /// Starts this iPhone's iroh node (idempotent), so other devices can
    /// sync with it and ask it for approvals while the app is open. iOS
    /// suspends the app's sockets in the background, so the node stops
    /// there and starts again on the way back.
    func startNetwork() {
        guard let session, isActive else { return }
        let epoch = networkEpoch
        let previous = networkTail
        networkTail = Task { [weak self] in
            await previous?.value
            // Stopped (or locked) since it was asked for: the stop stands.
            guard let self, self.session === session, isActive, epoch == networkEpoch else { return }
            let status = try? await Self.background { try session.startNetwork() }
            guard self.session === session, epoch == networkEpoch else { return }
            network = status
        }
    }

    private func stopNetwork() {
        networkEpoch &+= 1
        guard let session else { return }
        network = nil
        let previous = networkTail
        networkTail = Task {
            await previous?.value
            await Task.detached(priority: .utility) { session.stopNetwork() }.value
        }
    }

    func refreshNetworkStatus() async {
        guard let session else { return }
        let epoch = networkEpoch
        let status = try? await Self.background { try session.networkStatus() }
        guard self.session === session, epoch == networkEpoch else { return }
        network = status
    }

    #if DEBUG
    /// Demo mode only: shows a request without another device asking.
    func demoSetApprovals(_ list: [MobilePendingApproval]) {
        stopPolling()
        approvals = list
    }
    #endif

    // MARK: - Feedback

    /// `label` names what was copied ("Password", a field's title).
    func copy(_ value: String, label: String, policy: ClipboardPolicy = .secret) {
        Clipboard.copy(value, policy: policy)
        show(policy == .secret ? "\(label) copied · clears in 30s" : "\(label) copied", symbol: "doc.on.doc.fill")
    }

    func show(_ message: LocalizedStringResource, symbol: String = "checkmark.circle.fill") {
        show(verbatim: String(localized: message), symbol: symbol)
    }

    /// A message that's already localized (or comes from the core).
    func show(verbatim message: String, symbol: String = "checkmark.circle.fill") {
        let toast = Toast(message: message, symbol: symbol)
        self.toast = toast
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            if self?.toast == toast { self?.toast = nil }
        }
    }

    func report(_ error: Error) {
        if case MobileError.Locked = error { return }
        if case Biometrics.Failure.cancelled = error { return }
        if case Biometrics.Failure.interrupted = error { return }
        alert = ErrorText.describe(error)
    }
}

/// A UIKit background task that ends exactly once: when the work finishes or
/// when iOS says time is up.
@MainActor
final class BackgroundTask {
    /// Read in `deinit`, which runs off the main actor.
    nonisolated(unsafe) private var id: UIBackgroundTaskIdentifier = .invalid

    init(name: String) {
        id = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            self?.end()
        }
    }

    /// Dropped without `end()`: end it anyway, so iOS never kills the app
    /// for a task left running.
    deinit {
        let task = id
        guard task != .invalid else { return }
        Task { @MainActor in UIApplication.shared.endBackgroundTask(task) }
    }

    func end() {
        let task = id
        guard task != .invalid else { return }
        id = .invalid
        UIApplication.shared.endBackgroundTask(task)
    }
}

/// Plain-English text for every error the app can show.
enum ErrorText {
    static func describe(_ error: Error) -> String {
        switch error {
        case let error as MobileError: describe(error)
        // Biometrics.Failure and KeychainError are LocalizedErrors.
        default: error.localizedDescription
        }
    }

    static func describe(_ error: MobileError) -> String {
        switch error {
        case .Locked: String(localized: "Deadbolt is locked.")
        case .NotInitialized: String(localized: "Deadbolt isn't set up here yet.")
        case .AlreadyInitialized: String(localized: "Deadbolt is already set up here.")
        case .WrongPassphrase: String(localized: "That passphrase isn't right.")
        case .InvalidBiometric: String(localized: "\(Biometrics.label) unlock needs to be turned on again.")
        case .VerificationRequired: String(localized: "\(Biometrics.label) is required to allow this request.")
        // The core's own words, as it wrote them.
        case let .NotFound(message), let .InvalidInput(message), let .Forbidden(message),
             let .Conflict(message), let .Expired(message), let .Corrupt(message), let .Io(message):
            message
        case let .Network(message): String(localized: "Network: \(message)")
        }
    }
}