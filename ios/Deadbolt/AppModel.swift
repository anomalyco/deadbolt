import Foundation
import Observation
import UIKit

enum AppPhase: Equatable {
    case starting, welcome, locked, unlocked
}

struct Toast: Identifiable, Equatable {
    let id = UUID()
    let message: String
    var symbol = "checkmark.circle.fill"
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
}

/// The app's one coordinator: owns the unlocked `MobileSession`, moves every
/// blocking FFI call (Argon2id, disk, network) off the main actor, polls for
/// cross-device approvals while the app is active, and keeps AutoFill's
/// packs, Keychain bundles and identities fresh.
@MainActor
@Observable
final class AppModel {
    private(set) var phase: AppPhase = .starting {
        didSet { updatePairingPresentation() }
    }
    private(set) var vaults: [MobileVaultInfo] = []
    private(set) var vaultsLoaded = false
    var selectedVaultId: String?
    private(set) var approvals: [MobilePendingApproval] = []
    private(set) var approvalsError: String?
    private(set) var syncStatus: SyncStatus?
    private(set) var isSyncing = false
    private(set) var biometricEnrolled = false
    /// Bumped after every edit so lists reload.
    private(set) var revision = 0
    var toast: Toast?
    var alert: String? {
        didSet { updatePairingPresentation() }
    }
    /// A `dbjoin1:` link waiting to be checked, in memory only (never
    /// UserDefaults or disk): it carries the invite's key. Shown as the
    /// pairing sheet once unlocked; never joined without the user.
    private(set) var pairingLink: PairingLink? {
        didSet { updatePairingPresentation() }
    }
    /// The link the root view's pairing sheet shows (see `pairingToPresent`).
    private(set) var presentedPairing: PairingLink?
    /// Sheets on screen, the root's pairing sheet included: a new sheet or
    /// alert waits until they've fully closed, so neither is dropped.
    private(set) var openSheets = 0 {
        didSet { updatePairingPresentation() }
    }
    /// A pairing join is in flight: incoming links are ignored until it ends.
    var isJoining = false

    private(set) var session: MobileSession?
    private let dataDir: URL?
    private var pollTask: Task<Void, Never>?
    private var refreshTask: Task<Void, Never>?
    /// What the next AutoFill refresh covers: these vaults, or nil for all.
    private var pendingVaults: Set<String>? = []
    private var pendingRemote = false
    private var isActive = true
    private var wasInBackground = false

    init(dataDir: URL? = nil) {
        self.dataDir = dataDir ?? (try? AppGroup.dataDirectory())
        start()
    }

    var dataPath: String { dataDir?.path(percentEncoded: false) ?? "" }

    var selectedVault: MobileVaultInfo? {
        vaults.first { $0.id == selectedVaultId } ?? vaults.first { $0.isDefault } ?? vaults.first
    }

    private func start() {
        guard dataDir != nil else {
            phase = .welcome
            alert = AppGroup.Failure.containerUnavailable(AppGroup.identifier).description
            return
        }
        refreshBiometricState()
        phase = mobileIsInitialized(dataDir: dataPath) ? .locked : .welcome
    }

    private func refreshBiometricState() {
        let token = (try? mobileBiometricToken(dataDir: dataPath)) ?? nil
        biometricEnrolled = token != nil && KeychainStore.exists(account: KeychainStore.Account.biometricKey)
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

    func createDevice(passphrase: String, deviceName: String) async -> Bool {
        let dir = dataPath
        do {
            let session = try await Self.background {
                try MobileSession.setup(dataDir: dir, passphrase: passphrase, deviceName: deviceName)
            }
            await didUnlock(session)
            return true
        } catch {
            report(error)
            return false
        }
    }

    func unlock(passphrase: String) async -> Bool {
        let dir = dataPath
        do {
            let session = try await Self.background {
                try MobileSession.unlockPassphrase(dataDir: dir, passphrase: passphrase)
            }
            await didUnlock(session)
            return true
        } catch {
            report(error)
            return false
        }
    }

    func unlockWithFaceID() async {
        guard biometricEnrolled else { return }
        let dir = dataPath
        do {
            let context = try await Biometrics.verify(reason: "Unlock your vaults")
            guard let key = try KeychainStore.read(account: KeychainStore.Account.biometricKey, context: context) else {
                throw MobileError.InvalidBiometric
            }
            let session = try await Self.background { try MobileSession.unlockBiometric(dataDir: dir, wrappingKey: key) }
            await didUnlock(session)
        } catch Biometrics.Failure.cancelled {
            return
        } catch MobileError.InvalidBiometric {
            forgetFaceID(reason: "Face ID changed on this iPhone. Unlock with your passphrase, then turn Face ID back on in Settings.")
        } catch let error as KeychainError where error.status == errSecItemNotFound {
            forgetFaceID(reason: "Face ID changed on this iPhone. Unlock with your passphrase, then turn Face ID back on in Settings.")
        } catch {
            report(error)
        }
    }

    private func forgetFaceID(reason: String) {
        _ = try? mobileClearBiometric(dataDir: dataPath)
        try? KeychainStore.delete(account: KeychainStore.Account.biometricKey)
        biometricEnrolled = false
        alert = reason
    }

    func setFaceID(_ enabled: Bool) async {
        do {
            if enabled {
                let context = try await Biometrics.verify(reason: "Turn on Face ID unlock")
                let token = context.evaluatedPolicyDomainState ?? Data()
                let enrolled = try await run { try $0.enrollBiometric(token: token) }
                try KeychainStore.save(enrolled.wrappingKey, account: KeychainStore.Account.biometricKey)
            } else {
                _ = try await run { try $0.clearBiometric() }
                try KeychainStore.delete(account: KeychainStore.Account.biometricKey)
            }
        } catch Biometrics.Failure.cancelled {
        } catch {
            report(error)
        }
        refreshBiometricState()
    }

    /// Lists vaults before showing them, so the root view never flashes the
    /// wrong screen (or swaps one out from under a sheet).
    private func didUnlock(_ session: MobileSession) async {
        self.session = session
        await reloadVaults()
        guard self.session === session else { return }
        phase = .unlocked
        startPolling()
        scheduleAutofillRefresh(syncRemote: true)
    }

    /// Drops the session and zeroizes its keys in Rust inside a UIKit
    /// background task, so the wipe finishes even if iOS suspends the app.
    func lock() {
        pairingLink = nil
        isJoining = false
        guard let session else { return }
        self.session = nil
        phase = .locked
        vaults = []
        vaultsLoaded = false
        approvals = []
        stopPolling()
        refreshTask?.cancel()
        pendingVaults = []
        pendingRemote = false
        let task = BackgroundTask(name: "Lock Deadbolt")
        Task {
            defer { task.end() }
            await Task.detached(priority: .high) { session.lock() }.value
        }
    }

    // MARK: - Scene phase

    /// Inactive (app switcher, Face ID sheet, Control Center) pauses polling;
    /// background locks. Coming back from the background syncs once.
    func scenePhaseChanged(active: Bool, background: Bool) {
        isActive = active
        if active {
            defer { wasInBackground = false }
            guard session != nil else { return }
            startPolling()
            if wasInBackground { scheduleAutofillRefresh(syncRemote: true) }
        } else {
            stopPolling()
            if background {
                wasInBackground = true
                lock()
            }
        }
    }

    // MARK: - Vaults

    func reloadVaults() async {
        do {
            let list = try await run { try $0.listVaults() }
            vaults = list
            vaultsLoaded = true
            if selectedVaultId == nil || !list.contains(where: { $0.id == selectedVaultId }) {
                selectedVaultId = (list.first { $0.isDefault } ?? list.first)?.id
            }
        } catch {
            report(error)
        }
    }

    /// After a vault is created, joined or recovered: list it and publish its pack.
    func vaultAdded(_ vault: MobileVaultInfo) async {
        await vaultsAdded([vault])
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

    private func updatePairingPresentation() {
        let next = Self.pairingToPresent(
            link: pairingLink, shown: presentedPairing, unlocked: phase == .unlocked,
            alert: alert != nil, openSheets: openSheets
        )
        if next != presentedPairing { presentedPairing = next }
    }

    func sheetAppeared() { openSheets += 1 }
    func sheetDisappeared() { openSheets = max(0, openSheets - 1) }

    /// A `dbjoin1:` link from the Camera app. Holds it until the user has
    /// unlocked (or set up this iPhone) and checked its code; never joins.
    /// Other schemes are ignored, and so is every link while a join is in
    /// flight; a malformed invite replaces any waiting one with an alert.
    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == PairingLink.scheme, !isJoining else { return }
        guard let payload = PairingLink.payload(from: url) else {
            pairingLink = nil
            alert = "That link isn't a Deadbolt pairing code. Make a new one on your Mac."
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
        guard session != nil else { return }
        do {
            let pending = try await run { try $0.pollPendingApprovals(nowUnix: 0) }
            let now = UInt64(Date().timeIntervalSince1970)
            approvals = pending.filter { $0.expiresUnix > now }.sorted { $0.issuedUnix > $1.issuedUnix }
            approvalsError = nil
        } catch MobileError.Locked {
        } catch {
            approvalsError = ErrorText.describe(error)
        }
    }

    /// Allow runs a fresh Face ID check first; only its success sets
    /// `uvVerified`. Deny signs and sends at once, without Face ID.
    func decide(
        _ approval: MobilePendingApproval, allow: Bool, allowSession: Bool = false, chosen: [MobileApprovalChoice] = []
    ) async throws {
        if allow {
            _ = try await Biometrics.verify(reason: "Allow \(approval.originDeviceName) to use \(approval.vaultName)")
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
        guard let session, let dataDir, !isSyncing else { return }
        isSyncing = true
        defer { isSyncing = false }
        let vaults = self.vaults
        do {
            let outcome = try await Self.background {
                try AutoFillPublisher.refresh(
                    session: session, vaults: vaults, dataDir: dataDir, syncRemote: remote, only: only
                )
            }
            // Locked (or relocked) while the refresh ran: publish nothing.
            guard self.session === session else { return }
            if outcome.complete { try? await CredentialStoreSync.publish(outcome.records) }
            syncStatus = outcome.status
            if outcome.status.drained > 0 { revision += 1 }
            if !quiet { show(outcome.complete ? "Synced" : "Synced with problems") }
        } catch MobileError.Locked {
            return
        } catch {
            if !quiet { report(error) }
        }
    }

    // MARK: - Feedback

    func copy(_ value: String, label: String, policy: ClipboardPolicy = .secret) {
        Clipboard.copy(value, policy: policy)
        show(policy == .secret ? "\(label) copied · clears in 30s" : "\(label) copied", symbol: "doc.on.doc.fill")
    }

    func show(_ message: String, symbol: String = "checkmark.circle.fill") {
        let toast = Toast(message: message, symbol: symbol)
        self.toast = toast
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            if self?.toast == toast { self?.toast = nil }
        }
    }

    func report(_ error: Error) {
        if case Biometrics.Failure.cancelled = error { return }
        alert = ErrorText.describe(error)
    }
}

/// A UIKit background task that ends exactly once: when the work finishes or
/// when iOS says time is up.
@MainActor
final class BackgroundTask {
    private var id: UIBackgroundTaskIdentifier = .invalid

    init(name: String) {
        id = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            self?.end()
        }
    }

    func end() {
        guard id != .invalid else { return }
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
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
        case .Locked: "Deadbolt is locked."
        case .NotInitialized: "This iPhone isn't set up yet."
        case .AlreadyInitialized: "This iPhone is already set up."
        case .WrongPassphrase: "That passphrase isn't right."
        case .InvalidBiometric: "Face ID unlock needs to be turned on again."
        case .VerificationRequired: "Face ID is required to allow this request."
        case let .NotFound(message), let .InvalidInput(message), let .Forbidden(message),
             let .Conflict(message), let .Expired(message), let .Corrupt(message), let .Io(message):
            message
        case let .Network(message): "Network: \(message)"
        }
    }
}