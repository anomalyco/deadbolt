// State machine driving `DeadboltAutoFill.appex` across silent fill, unlock,
// searchable credential picker, and extension configuration sync.

import AuthenticationServices
import Foundation

@MainActor
public protocol ExtensionContextCompleting: AnyObject {
    func completePassword(
        user: String,
        password: String,
        beforeCompletion: (@Sendable () async -> Void)?
    )
    func completeCredential(_ reply: AutofillReply, rpId: String)
    func completeExtensionConfiguration()
    func cancelRequest(code: ASExtensionError.Code)
}

@MainActor
public final class AutoFillControllerModel {
    public static let silentTimeout: TimeInterval = 2.4
    public static let statusTimeout: TimeInterval = 2.0
    public static let interactiveTimeout: TimeInterval = 120.0

    public enum Screen: Equatable, Sendable {
        case connecting(String)
        case notInitialized
        case locked(
            touchIdReady: Bool,
            touchIdReset: Bool,
            unlocking: Bool,
            touchIdInFlight: Bool,
            error: String?
        )
        case syncingConfiguration
        case picker
        case failed(String)
    }

    public enum Mode: Equatable, Sendable {
        case idle
        case directPasswordFill(
            login: LoginRef,
            fallbackUsername: String,
            service: AutofillService
        )
        case picker(services: [AutofillService])
        case configuration
        case credential(command: AutofillCommand, rpId: String)
    }

    private let client: any AutofillDaemonClient
    private let launcher: any DaemonLaunching
    private let identitySyncer: IdentitySyncer?
    private weak var completer: (any ExtensionContextCompleting)?
    private let pollIntervalsMS: [UInt64]

    public private(set) var mode: Mode = .idle
    public private(set) var screen: Screen = .connecting("Starting Deadbolt…")
    public private(set) var contextLabel: String = "Deadbolt"

    public private(set) var allLogins: [SiteLogin] = []
    public private(set) var filteredLogins: [SiteLogin] = []
    public private(set) var selectedIndex: Int = 0
    public private(set) var searchQuery: String = ""
    public private(set) var unassociated: Bool = false
    public private(set) var filling: Bool = false
    public private(set) var pickerError: String?

    public private(set) var passkeyRequest: PasskeyRequest?
    public private(set) var forOTP = false
    private var pickerPasskeys: [LoginRef: SitePasskey] = [:]

    private var touchIdReady = false
    private var touchIdReset = false
    private var unlocking = false
    private var touchIdInFlight = false
    private var unlockError: String?
    private var pendingPickerFill: SiteLogin?

    private var activeCall: CallHandle?
    private var currentTask: Task<Void, Never>?
    private var finished = false

    public var onChange: (@MainActor () -> Void)?

    public init(
        client: any AutofillDaemonClient,
        launcher: any DaemonLaunching,
        identitySyncer: IdentitySyncer?,
        completer: any ExtensionContextCompleting,
        pollIntervalsMS: [UInt64] = [40, 80, 120, 180, 250, 300, 350, 400, 500, 600, 600, 600]
    ) {
        self.client = client
        self.launcher = launcher
        self.identitySyncer = identitySyncer
        self.completer = completer
        self.pollIntervalsMS = pollIntervalsMS
    }

    public var hasMultipleVaults: Bool {
        Set(allLogins.map(\.vault)).count > 1
    }

    public var selectedIsPasskey: Bool {
        guard let selectedLogin else { return false }
        return passkeyRequest != nil && pickerPasskeys[selectedLogin.login] != nil
    }

    public var selectedLogin: SiteLogin? {
        guard selectedIndex >= 0, selectedIndex < filteredLogins.count else {
            return nil
        }
        return filteredLogins[selectedIndex]
    }

    // MARK: - Silent fill (`provideCredentialWithoutUserInteraction`)

    public static func performSilentPasswordFill(
        recordIdentifier: String?,
        fallbackUsername: String,
        service: AutofillService,
        client: any AutofillDaemonClient,
        completer: any ExtensionContextCompleting
    ) async {
        guard let rawRecord = recordIdentifier,
              let loginRef = LoginRef.fromRecordIdentifier(rawRecord)
        else {
            completer.cancelRequest(code: .credentialIdentityNotFound)
            return
        }
        guard service.kind != .app else {
            completer.cancelRequest(code: .userInteractionRequired)
            return
        }
        do {
            let reply = try await client.send(
                .autofillFill(
                    service: service,
                    login: loginRef,
                    want: [.username, .password],
                    interactive: false
                ),
                timeout: silentTimeout,
                handle: nil
            )
            guard case let .autofillFill(fill) = reply,
                  let password = fill.values.password,
                  !password.isEmpty
            else {
                completer.cancelRequest(code: .credentialIdentityNotFound)
                return
            }
            let user = fill.values.username ?? fallbackUsername
            // Silent fills have a short system deadline. Re-index on the next
            // interactive/configuration request, before completing that request:
            // macOS may terminate the extension as soon as it delivers a password.
            completer.completePassword(user: user, password: password, beforeCompletion: nil)
        } catch let callError as DaemonCallError {
            completer.cancelRequest(code: callError.extensionErrorCodeForSilentRequest)
        } catch {
            completer.cancelRequest(code: .failed)
        }
    }

    // MARK: - Interactive entry points

    public func beginDirectPasswordFill(
        recordIdentifier: String?,
        fallbackUsername: String,
        service: AutofillService
    ) {
        cancelInFlightWork()
        finished = false
        contextLabel = service.displayHost
        guard let rawRecord = recordIdentifier,
              let loginRef = LoginRef.fromRecordIdentifier(rawRecord)
        else {
            finishCancel(.credentialIdentityNotFound)
            return
        }
        mode = .directPasswordFill(
            login: loginRef,
            fallbackUsername: fallbackUsername,
            service: service
        )
        setScreen(.connecting("Connecting to Deadbolt…"))
        runTask { [weak self] in
            await self?.driveDirectPasswordFill(
                login: loginRef,
                fallbackUsername: fallbackUsername,
                service: service
            )
        }
    }

    public func beginCredentialList(services: [AutofillService], passkey: PasskeyRequest? = nil, forOTP: Bool = false) {
        self.passkeyRequest = passkey
        self.forOTP = forOTP
        cancelInFlightWork()
        finished = false
        mode = .picker(services: services)
        if let web = services.first(where: { $0.kind != .app }) {
            contextLabel = web.displayHost
        } else {
            contextLabel = "All Passwords"
        }
        searchQuery = ""
        allLogins = []
        filteredLogins = []
        selectedIndex = 0
        unassociated = false
        pickerError = nil
        pendingPickerFill = nil
        setScreen(.connecting("Connecting to Deadbolt…"))
        runTask { [weak self] in
            await self?.driveCredentialList(services: services)
        }
    }

    public func beginExtensionConfiguration() {
        cancelInFlightWork()
        finished = false
        mode = .configuration
        contextLabel = "AutoFill Setup"
        setScreen(.connecting("Connecting to Deadbolt…"))
        runTask { [weak self] in
            await self?.driveExtensionConfiguration()
        }
    }

    /// The system already selected this credential (or asked to register it).
    public func beginCredential(_ command: AutofillCommand, rpId: String) {
        cancelInFlightWork()
        finished = false
        mode = .credential(command: command, rpId: rpId)
        contextLabel = rpId
        setScreen(.connecting("Connecting to Deadbolt…"))
        runTask { [weak self] in
            guard let self, let status = await self.connectAndFetchStatus() else { return }
            self.touchIdReady = status.touchIdReady
            self.touchIdReset = status.touchIdReset
            if !status.initialized { self.setScreen(.notInitialized); return }
            if status.unlocked || status.touchIdReady {
                if !status.unlocked {
                    self.touchIdInFlight = true
                    self.refreshLockedScreen()
                }
                await self.executeCredential(command, rpId: rpId, wasUnlocked: status.unlocked)
            } else {
                self.refreshLockedScreen()
            }
        }
    }

    private func executeCredential(_ command: AutofillCommand, rpId: String, wasUnlocked: Bool) async {
        do {
            let reply = try await callDaemon(command, timeout: Self.interactiveTimeout)
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdInFlight = false
            let hash: String
            switch reply {
            case let .autofillPasskeyAssertion(value): hash = value.identitiesHash
            case let .autofillPasskeyCreated(value): hash = value.identitiesHash
            case let .autofillFill(value): hash = value.identitiesHash
            default:
                finishCancel(.failed)
                return
            }
            if let syncer = identitySyncer {
                _ = await syncer.syncIfNeeded(client: client, reportedHash: hash, timeout: 2.0)
            }
            guard !Task.isCancelled, !finished else { return }
            finished = true
            completer?.completeCredential(reply, rpId: rpId)
        } catch {
            await handleCeremonyError(error, wasUnlocked: wasUnlocked)
        }
    }

    /// How a credential or password ceremony that failed ends. Touch ID
    /// cancelled on an unlocked vault ends the request (prompting again would
    /// loop); on a locked one it returns to the passphrase.
    private func handleCeremonyError(_ error: any Error, wasUnlocked: Bool) async {
        guard !Task.isCancelled, !finished, !unlocking else { return }
        touchIdInFlight = false
        guard let err = error as? DaemonCallError else {
            setScreen(.failed("Could not provide this credential."))
            return
        }
        if err.isBiometricCancelled {
            if wasUnlocked {
                finishCancel(.userCanceled)
            } else {
                await refreshStatusAfterFailedBiometric()
            }
            return
        }
        // `submitPassphrase`, `cancelByUser` or the sheet going away
        // cancelled this call; each drives the next step.
        if err.isLocalCancelled { return }
        switch err {
        case let .daemonError(code, message):
            switch code {
            case .locked:
                unlockError = nil
                refreshLockedScreen()
            case .notInitialized:
                setScreen(.notInitialized)
            case .notFound, .domainMismatch:
                finishCancel(.credentialIdentityNotFound)
            case .exists:
                if #available(macOS 15.0, *) {
                    finishCancel(.matchedExcludedCredential)
                } else {
                    finishCancel(.failed)
                }
            default:
                if wasUnlocked {
                    setScreen(.failed(err.userFacingUnlockMessage))
                } else {
                    unlockError = message
                    refreshLockedScreen()
                }
            }
        default:
            setScreen(.failed(err.userFacingUnlockMessage))
        }
    }

    public static func performSilentCredential(
        _ command: AutofillCommand, rpId: String,
        client: any AutofillDaemonClient, completer: any ExtensionContextCompleting
    ) async {
        do {
            let reply = try await client.send(command, timeout: silentTimeout, handle: nil)
            completer.completeCredential(reply, rpId: rpId)
        } catch let err as DaemonCallError {
            completer.cancelRequest(code: err.extensionErrorCodeForSilentRequest)
        } catch {
            completer.cancelRequest(code: .failed)
        }
    }
    // MARK: - User actions

    public func cancelByUser() {
        cancelInFlightWork()
        finishCancel(.userCanceled)
    }

    public func handleViewDisappearing() {
        cancelInFlightWork()
    }

    public func openDeadboltApp() {
        cancelInFlightWork()
        Task { @MainActor [launcher, weak self] in
            _ = await launcher.openContainingApp()
            self?.finishCancel(.userCanceled)
        }
    }

    public func retryConnection() {
        switch mode {
        case .idle:
            break
        case let .directPasswordFill(login, fallbackUsername, service):
            beginDirectPasswordFill(
                recordIdentifier: login.recordIdentifier,
                fallbackUsername: fallbackUsername,
                service: service
            )
        case let .credential(command, rpId):
            beginCredential(command, rpId: rpId)
        case let .picker(services):
            beginCredentialList(services: services, passkey: passkeyRequest, forOTP: forOTP)
        case .configuration:
            beginExtensionConfiguration()
        }
    }

    public func clearUnlockError() {
        guard unlockError != nil else { return }
        unlockError = nil
        refreshLockedScreen()
    }

    public func promptTouchID() {
        guard touchIdReady, !unlocking, !touchIdInFlight, !finished else { return }
        unlockError = nil
        touchIdInFlight = true
        refreshLockedScreen()
        let mode = self.mode
        runTask { [weak self] in
            guard let self else { return }
            // A credential or fill asks Touch ID once, in its own daemon call.
            switch mode {
            case let .credential(command, rpId):
                await self.executeCredential(command, rpId: rpId, wasUnlocked: false)
            case let .directPasswordFill(login, fallbackUsername, service):
                await self.executeInteractiveDirectFill(
                    login: login,
                    fallbackUsername: fallbackUsername,
                    service: service,
                    wasUnlocked: false
                )
            default:
                await self.unlockWithTouchID()
            }
        }
    }

    private func unlockWithTouchID() async {
        do {
            _ = try await callDaemon(.unlockBiometric, timeout: Self.interactiveTimeout)
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdInFlight = false
            await resumeAfterUnlock()
        } catch let err as DaemonCallError {
            // Once this task is cancelled, a fill has finished, or a passphrase
            // unlock is running, something else owns the next step and must not
            // be raced or have its error overwritten.
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdInFlight = false
            if err.isLocalCancelled {
                // A local cancel (the sheet going away) already shut the
                // prompt down; only redraw, never re-poll the status.
                refreshLockedScreen()
                return
            }
            if !err.isBiometricCancelled {
                unlockError = err.userFacingUnlockMessage
            }
            await refreshStatusAfterFailedBiometric()
        } catch {
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdInFlight = false
            unlockError = "Could not unlock with Touch ID."
            refreshLockedScreen()
        }
    }

    public func submitPassphrase(_ rawPassphrase: String) {
        guard !unlocking, !finished else { return }
        if rawPassphrase.isEmpty {
            if touchIdReady && !touchIdInFlight {
                promptTouchID()
            }
            return
        }
        // Cancel an in-flight Touch ID prompt if the user submitted their passphrase instead.
        activeCall?.cancel()
        touchIdInFlight = false
        unlocking = true
        unlockError = nil
        refreshLockedScreen()

        runTask { [weak self] in
            guard let self else { return }
            do {
                _ = try await self.callDaemon(
                    .unlock(passphrase: rawPassphrase),
                    timeout: Self.interactiveTimeout
                )
                guard !Task.isCancelled, !self.finished else { return }
                self.unlocking = false
                await self.resumeAfterUnlock()
            } catch let err as DaemonCallError {
                guard !Task.isCancelled, !self.finished else { return }
                self.unlocking = false
                if err.isLocalCancelled {
                    self.refreshLockedScreen()
                    return
                }
                self.unlockError = err.userFacingUnlockMessage
                self.refreshLockedScreen()
            } catch {
                guard !Task.isCancelled, !self.finished else { return }
                self.unlocking = false
                self.unlockError = "That passphrase didn't unlock this device."
                self.refreshLockedScreen()
            }
        }
    }

    public func updateSearchQuery(_ query: String) {
        searchQuery = query
        pickerError = nil
        applyFilter()
        notify()
    }

    public func moveSelection(delta: Int) {
        guard !filteredLogins.isEmpty else { return }
        let next = max(0, min(filteredLogins.count - 1, selectedIndex + delta))
        guard next != selectedIndex else { return }
        selectedIndex = next
        notify()
    }

    public func selectRow(_ index: Int) {
        guard index >= 0, index < filteredLogins.count else { return }
        selectedIndex = index
        pickerError = nil
        notify()
    }

    public func fillSelected() {
        guard let item = selectedLogin, !filling, !finished else { return }
        fillPickerLogin(item)
    }

    public func fillRow(_ index: Int) {
        guard index >= 0, index < filteredLogins.count, !filling, !finished else { return }
        selectedIndex = index
        fillPickerLogin(filteredLogins[index])
    }

    // MARK: - Internal flows

    private func driveDirectPasswordFill(
        login: LoginRef,
        fallbackUsername: String,
        service: AutofillService
    ) async {
        guard let status = await connectAndFetchStatus() else { return }
        guard status.initialized else {
            setScreen(.notInitialized)
            return
        }
        touchIdReady = status.touchIdReady
        touchIdReset = status.touchIdReset

        if status.unlocked || status.touchIdReady {
            if !status.unlocked {
                touchIdInFlight = true
                refreshLockedScreen()
            }
            await executeInteractiveDirectFill(
                login: login,
                fallbackUsername: fallbackUsername,
                service: service,
                wasUnlocked: status.unlocked
            )
        } else {
            touchIdInFlight = false
            unlocking = false
            unlockError = nil
            refreshLockedScreen()
        }
    }

    private func executeInteractiveDirectFill(
        login: LoginRef,
        fallbackUsername: String,
        service: AutofillService,
        wasUnlocked: Bool
    ) async {
        let targetService: AutofillService? = service.kind == .app ? nil : service
        do {
            let reply = try await callDaemon(
                .autofillFill(
                    service: targetService,
                    login: login,
                    want: [.username, .password],
                    interactive: true
                ),
                timeout: Self.interactiveTimeout
            )
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdInFlight = false
            guard case let .autofillFill(fill) = reply,
                  let password = fill.values.password,
                  !password.isEmpty
            else {
                finishCancel(.credentialIdentityNotFound)
                return
            }
            let user = fill.values.username ?? fallbackUsername
            deliverPassword(
                user: user,
                password: password,
                reportedHash: fill.identitiesHash
            )
        } catch {
            await handleCeremonyError(error, wasUnlocked: wasUnlocked)
        }
    }

    private func driveCredentialList(services: [AutofillService]) async {
        guard let status = await connectAndFetchStatus() else { return }
        guard status.initialized else {
            setScreen(.notInitialized)
            return
        }
        touchIdReady = status.touchIdReady
        touchIdReset = status.touchIdReset

        if status.unlocked {
            await loadPickerItems(services: services)
        } else {
            unlocking = false
            unlockError = nil
            touchIdInFlight = false
            refreshLockedScreen()
            if status.touchIdReady {
                promptTouchID()
            }
        }
    }

    private func driveExtensionConfiguration() async {
        guard let status = await connectAndFetchStatus() else { return }
        guard status.initialized else {
            setScreen(.notInitialized)
            return
        }
        touchIdReady = status.touchIdReady
        touchIdReset = status.touchIdReset

        if status.unlocked {
            await syncConfigurationAndFinish(reportedHash: nil)
        } else {
            unlocking = false
            unlockError = nil
            touchIdInFlight = false
            refreshLockedScreen()
            if status.touchIdReady {
                promptTouchID()
            }
        }
    }

    private func resumeAfterUnlock() async {
        switch mode {
        case .idle:
            break
        case let .directPasswordFill(login, fallbackUsername, service):
            setScreen(.connecting("Filling password…"))
            await executeInteractiveDirectFill(
                login: login,
                fallbackUsername: fallbackUsername,
                service: service,
                wasUnlocked: true
            )
        case let .credential(command, rpId):
            await executeCredential(command, rpId: rpId, wasUnlocked: true)
        case let .picker(services):
            if let pending = pendingPickerFill {
                pendingPickerFill = nil
                setScreen(.picker)
                fillPickerLogin(pending)
            } else {
                await loadPickerItems(services: services)
            }
        case .configuration:
            await syncConfigurationAndFinish(reportedHash: nil)
        }
    }

    private func syncConfigurationAndFinish(reportedHash: String?) async {
        setScreen(.syncingConfiguration)
        if let syncer = identitySyncer {
            _ = await syncer.syncIfNeeded(
                client: client,
                reportedHash: reportedHash,
                timeout: 10.0
            )
        }
        guard !Task.isCancelled, !finished else { return }
        finished = true
        completer?.completeExtensionConfiguration()
    }

    private func loadPickerItems(services: [AutofillService]) async {
        do {
            let reply = try await callDaemon(
                .autofillList(services: services, rpId: passkeyRequest?.rpId,
                    allowedCredentials: passkeyRequest?.allowed ?? [], forOtp: forOTP),
                timeout: Self.statusTimeout
            )
            guard !Task.isCancelled, !finished else { return }
            guard case let .autofillList(list) = reply else {
                setScreen(.failed("Unexpected response from Deadbolt."))
                return
            }
            pickerPasskeys = Dictionary(uniqueKeysWithValues: list.passkeys.map { ($0.passkey, $0) })
            allLogins = list.passkeys.map { key in
                SiteLogin(login: key.passkey, vault: key.vault, title: key.username ?? "Passkey",
                    username: "Passkey", hasPassword: false)
            } + list.logins
            unassociated = list.unassociated
            pickerError = nil
            applyFilter()
            setScreen(.picker)
            if let syncer = identitySyncer {
                let clientRef = client
                let hash = list.identitiesHash
                Task {
                    _ = await syncer.syncIfNeeded(client: clientRef, reportedHash: hash)
                }
            }
        } catch let err as DaemonCallError {
            guard !Task.isCancelled, !finished else { return }
            if err.isLocalCancelled { return }
            if case let .daemonError(code, _) = err, code == .locked {
                refreshLockedScreen()
                return
            }
            setScreen(.failed(err.userFacingUnlockMessage))
        } catch {
            guard !Task.isCancelled, !finished else { return }
            setScreen(.failed("Could not load logins from Deadbolt."))
        }
    }

    private func fillPickerLogin(_ item: SiteLogin) {
        guard case let .picker(services) = mode else { return }
        let targetService: AutofillService? = unassociated
            ? nil
            : services.first(where: { $0.kind != .app })
        if let request = passkeyRequest, pickerPasskeys[item.login] != nil {
            beginCredential(.autofillPasskeyGet(rpId: request.rpId, passkey: item.login,
                clientDataHash: request.clientDataHash, verify: request.verify, interactive: true),
                rpId: request.rpId)
            return
        }
        if forOTP {
            beginCredential(.autofillFill(service: targetService, login: item.login, want: [.totp], interactive: true),
                rpId: contextLabel)
            return
        }
        filling = true
        pickerError = nil
        notify()

        runTask { [weak self] in
            guard let self else { return }
            do {
                let reply = try await self.callDaemon(
                    .autofillFill(
                        service: targetService,
                        login: item.login,
                        want: [.username, .password],
                        interactive: true
                    ),
                    timeout: Self.interactiveTimeout
                )
                guard !Task.isCancelled, !self.finished else { return }
                self.filling = false
                guard case let .autofillFill(fill) = reply,
                      let password = fill.values.password,
                      !password.isEmpty
                else {
                    self.pickerError = "This login does not have a password."
                    self.notify()
                    return
                }
                let user = fill.values.username ?? item.username ?? ""
                self.deliverPassword(
                    user: user,
                    password: password,
                    reportedHash: fill.identitiesHash
                )
            } catch let err as DaemonCallError {
                guard !Task.isCancelled, !self.finished else { return }
                self.filling = false
                if err.isBiometricCancelled || err.isLocalCancelled {
                    self.notify()
                    return
                }
                if case let .daemonError(code, _) = err, code == .locked {
                    self.pendingPickerFill = item
                    self.refreshLockedScreen()
                    if self.touchIdReady {
                        self.promptTouchID()
                    }
                    return
                }
                self.pickerError = err.userFacingUnlockMessage
                self.notify()
            } catch {
                guard !Task.isCancelled, !self.finished else { return }
                self.filling = false
                self.pickerError = "Could not fill password."
                self.notify()
            }
        }
    }

    private func connectAndFetchStatus() async -> AutofillStatusReply? {
        do {
            let reply = try await callDaemon(
                .autofillStatus,
                timeout: Self.statusTimeout
            )
            guard !Task.isCancelled, !finished else { return nil }
            if case let .autofillStatus(st) = reply {
                return st
            }
        } catch let err as DaemonCallError {
            guard !Task.isCancelled, !finished else { return nil }
            if case .cancelled = err {
                return nil
            }
            if case .daemonUnavailable = err {
                setScreen(.connecting("Starting Deadbolt…"))
                _ = await launcher.startInBackground()
                guard !Task.isCancelled, !finished else { return nil }
                for waitMS in pollIntervalsMS {
                    guard !Task.isCancelled, !finished else { return nil }
                    try? await Task.sleep(nanoseconds: waitMS * 1_000_000)
                    guard !Task.isCancelled, !finished else { return nil }
                    let reply = try? await callDaemon(.autofillStatus, timeout: 1.0)
                    guard !Task.isCancelled, !finished else { return nil }
                    if let reply, case let .autofillStatus(st) = reply {
                        return st
                    }
                }
                guard !Task.isCancelled, !finished else { return nil }
                setScreen(
                    .failed("Can't reach Deadbolt. Open Deadbolt to start its background daemon.")
                )
                return nil
            }
            setScreen(.failed(err.userFacingUnlockMessage))
            return nil
        } catch {
            guard !Task.isCancelled, !finished else { return nil }
            setScreen(.failed("Can't reach Deadbolt."))
            return nil
        }
        guard !Task.isCancelled, !finished else { return nil }
        setScreen(.failed("Unexpected status reply from Deadbolt."))
        return nil
    }

    private func refreshStatusAfterFailedBiometric() async {
        if let reply = try? await callDaemon(.autofillStatus, timeout: Self.statusTimeout),
           case let .autofillStatus(st) = reply
        {
            guard !Task.isCancelled, !finished, !unlocking else { return }
            touchIdReady = st.touchIdReady
            touchIdReset = st.touchIdReset
            if st.unlocked {
                await resumeAfterUnlock()
                return
            }
        }
        guard !Task.isCancelled, !finished, !unlocking else { return }
        refreshLockedScreen()
    }

    private func applyFilter() {
        filteredLogins = allLogins.filter { $0.matchesSearch(searchQuery) }
        if filteredLogins.isEmpty {
            selectedIndex = 0
        } else if selectedIndex >= filteredLogins.count {
            selectedIndex = filteredLogins.count - 1
        }
    }

    private func callDaemon(
        _ command: AutofillCommand,
        timeout: TimeInterval
    ) async throws -> AutofillReply {
        let handle = CallHandle()
        activeCall = handle
        defer {
            if activeCall === handle {
                activeCall = nil
            }
        }
        return try await client.send(command, timeout: timeout, handle: handle)
    }

    private func runTask(_ block: @escaping @MainActor () async -> Void) {
        currentTask?.cancel()
        currentTask = Task { @MainActor in
            await block()
        }
    }

    private func cancelInFlightWork() {
        activeCall?.cancel()
        activeCall = nil
        currentTask?.cancel()
        currentTask = nil
        touchIdInFlight = false
        unlocking = false
        filling = false
        // An identity sync this screen started must not write its hash after
        // the next screen's sync already replaced it.
        identitySyncer?.cancelInFlightWork()
    }

    private func refreshLockedScreen() {
        setScreen(
            .locked(
                touchIdReady: touchIdReady,
                touchIdReset: touchIdReset,
                unlocking: unlocking,
                touchIdInFlight: touchIdInFlight,
                error: unlockError
            )
        )
    }

    private func setScreen(_ next: Screen) {
        screen = next
        notify()
    }

    private func notify() {
        onChange?()
    }

    private func deliverPassword(
        user: String,
        password: String,
        reportedHash: String
    ) {
        guard !finished else { return }
        finished = true
        let syncer = identitySyncer
        let clientRef = client
        completer?.completePassword(user: user, password: password) {
            if let syncer {
                _ = await syncer.syncIfNeeded(client: clientRef, reportedHash: reportedHash)
            }
        }
    }

    private func finishCancel(_ code: ASExtensionError.Code) {
        guard !finished else { return }
        finished = true
        completer?.cancelRequest(code: code)
    }
}
