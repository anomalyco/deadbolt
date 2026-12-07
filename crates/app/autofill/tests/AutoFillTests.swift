// Headless unit, live-daemon socket, and offscreen snapshot suite for
// `DeadboltAutoFill.appex`. Invoked by `crates/app/tests/app/autofill.rs`
// (and `--snap-dir <dir>` for offscreen UI stills; never opens a window).

import AppKit
import AuthenticationServices
import Darwin
import Foundation

private func check(
    _ condition: Bool,
    _ message: @autoclosure () -> String = "assertion failed",
    file: StaticString = #filePath,
    line: UInt = #line
) throws {
    if !condition {
        throw TestFailure("\(file):\(line): \(message())")
    }
}

private struct TestFailure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) {
        self.description = description
    }
}

// MARK: - Test Doubles

@MainActor
private final class RecordingCompleter: ExtensionContextCompleting {
    struct DeliveredPassword: Equatable {
        let user: String
        let password: String
    }

    var deliveredPasswords: [DeliveredPassword] = []
    var configurationCompletedCount = 0
    var cancelledCodes: [ASExtensionError.Code] = []
    var beforeCompletionCount = 0
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func completePassword(
        user: String,
        password: String,
        beforeCompletion: (@Sendable () async -> Void)?
    ) {
        Task { @MainActor in
            if let beforeCompletion {
                self.beforeCompletionCount += 1
                await beforeCompletion()
            }
            self.deliveredPasswords.append(DeliveredPassword(user: user, password: password))
            self.wakeAll()
        }
    }

    var deliveredCredentials: [AutofillReply] = []
    func completeCredential(_ reply: AutofillReply, rpId: String) { deliveredCredentials.append(reply) }

    func completeExtensionConfiguration() {
        configurationCompletedCount += 1
        wakeAll()
    }

    func cancelRequest(code: ASExtensionError.Code) {
        cancelledCodes.append(code)
        wakeAll()
    }

    func waitForCompletion(timeoutSeconds: TimeInterval = 5.0) async throws {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while deliveredPasswords.isEmpty && configurationCompletedCount == 0 && cancelledCodes.isEmpty {
            if Date() >= deadline {
                throw TestFailure("timed out waiting for extension completion")
            }
            try? await Task.sleep(nanoseconds: 15_000_000)
        }
    }

    private func wakeAll() {
        let current = waiters
        waiters.removeAll()
        for waiter in current {
            waiter.resume()
        }
    }
}

private actor MockIdentityStore: IdentityStoreProviding {
    var enabled: Bool
    var replacedBatches: [[PasswordIdentity]] = []
    var removeAllCalls = 0

    init(enabled: Bool = true) {
        self.enabled = enabled
    }

    func setEnabled(_ value: Bool) {
        enabled = value
    }

    func isEnabled() async -> Bool {
        enabled
    }

    func replaceIdentities(_ snapshot: AutofillIdentitiesReply) async throws {
        replacedBatches.append(snapshot.passwords)
    }

    func removeAllIdentities() async throws {
        removeAllCalls += 1
    }

    func batches() -> [[PasswordIdentity]] {
        replacedBatches
    }
}

private struct NoopLauncher: DaemonLaunching {
    func startInBackground() async -> Bool { false }
    func openContainingApp() async -> Bool { false }
}

private actor CountingMockClient: AutofillDaemonClient {
    var snapshot: AutofillIdentitiesReply
    var fill: AutofillFillReply?
    private(set) var calls: [AutofillCommand] = []

    init(snapshot: AutofillIdentitiesReply, fill: AutofillFillReply? = nil) {
        self.snapshot = snapshot
        self.fill = fill
    }

    func setSnapshot(_ next: AutofillIdentitiesReply) {
        snapshot = next
    }

    func send(
        _ command: AutofillCommand,
        timeout: TimeInterval,
        handle: CallHandle?
    ) async throws -> AutofillReply {
        calls.append(command)
        switch command {
        case .autofillIdentities:
            return .autofillIdentities(snapshot)
        case .autofillStatus:
            return .autofillStatus(AutofillStatusReply(initialized: true, unlocked: true, touchIdReady: false))
        case .autofillFill where fill != nil:
            return .autofillFill(fill!)
        default:
            throw DaemonCallError.daemonError(code: .forbidden, message: "unexpected mock call")
        }
    }

    func callCount() -> Int {
        calls.count
    }
}

@MainActor
private func waitUntil(
    timeoutSeconds: TimeInterval = 5.0,
    _ description: String,
    predicate: @MainActor () -> Bool
) async throws {
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while !predicate() {
        if Date() >= deadline {
            throw TestFailure("timed out waiting for \(description)")
        }
        try? await Task.sleep(nanoseconds: 15_000_000)
    }
}

// MARK: - Unit & Wire Tests

private func testUnitAndWire() async throws {
    let vaultHex = String(repeating: "Ab", count: 32)
    let itemHex = String(repeating: "0F", count: 16)
    let parsed = LoginRef.fromRecordIdentifier("\(vaultHex):\(itemHex)")
    try check(parsed == LoginRef(vault: vaultHex.lowercased(), item: itemHex.lowercased()))
    try check(LoginRef.fromRecordIdentifier("short:id") == nil)
    try check(LoginRef.fromRecordIdentifier(String(repeating: "a", count: 97)) == nil)
    let badHex = String(repeating: "z", count: 64) + ":" + String(repeating: "0", count: 32)
    try check(LoginRef.fromRecordIdentifier(badHex) == nil)

    // Symlink-resolving bundle locator.
    let tmp = FileManager.default.temporaryDirectory
        .appendingPathComponent("deadbolt-autofill-locate-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmp) }
    let realApp = tmp.appendingPathComponent("Real/Deadbolt.app", isDirectory: true)
    let appex = realApp.appendingPathComponent("Contents/PlugIns/DeadboltAutoFill.appex", isDirectory: true)
    let helper = realApp.appendingPathComponent("Contents/Helpers/deadbolt", isDirectory: false)
    try FileManager.default.createDirectory(at: appex, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(
        at: helper.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )
    try Data("#!/bin/sh\n".utf8).write(to: helper)
    let linkDir = tmp.appendingPathComponent("Linked", isDirectory: true)
    try FileManager.default.createDirectory(at: linkDir, withIntermediateDirectories: true)
    let appexLink = linkDir.appendingPathComponent("DeadboltAutoFill.appex")
    try FileManager.default.createSymbolicLink(at: appexLink, withDestinationURL: appex)

    let located = ContainingBundle.locate(from: appexLink)
    try check(located?.appURL == realApp.resolvingSymlinksInPath().standardizedFileURL)
    try check(located?.daemonBinaryURL == helper.resolvingSymlinksInPath().standardizedFileURL)
    try check(ContainingBundle.locate(from: realApp) == nil)

    // Silent vs interactive error mapping.
    let lockedErr = DaemonCallError.daemonError(code: .locked, message: "locked")
    try check(lockedErr.extensionErrorCodeForSilentRequest == .userInteractionRequired)
    let interactionErr = DaemonCallError.daemonError(code: .interactionRequired, message: "touch id")
    try check(interactionErr.extensionErrorCodeForSilentRequest == .userInteractionRequired)
    let domainErr = DaemonCallError.daemonError(code: .domainMismatch, message: "mismatch")
    try check(domainErr.extensionErrorCodeForSilentRequest == .credentialIdentityNotFound)
    try check(domainErr.extensionErrorCodeForInteractiveRequest == .credentialIdentityNotFound)
    try check(DaemonCallError.cancelled.extensionErrorCodeForInteractiveRequest == .userCanceled)

    // A local `CallHandle` cancel is not the daemon's biometric cancel: the
    // passphrase path or a dismissed sheet must not reseed the status.
    try check(DaemonCallError.cancelled.isLocalCancelled)
    try check(!DaemonCallError.cancelled.isBiometricCancelled)
    let biometricCancel = DaemonCallError.daemonError(
        code: .cancelled,
        message: "Touch ID prompt was cancelled."
    )
    try check(biometricCancel.isBiometricCancelled)
    try check(!biometricCancel.isLocalCancelled)
    // By the daemon's code, never by what a message happens to say.
    let mentionsCancel = DaemonCallError.daemonError(
        code: .failed,
        message: "The sync was cancelled."
    )
    try check(!mentionsCancel.isBiometricCancelled)

    // A wrong passphrase is its own code; other refusals keep their words,
    // even ones that mention a passphrase.
    let wrongPassphrase = DaemonCallError.daemonError(
        code: .wrongPassphrase,
        message: "wrong passphrase"
    )
    try check(
        wrongPassphrase.userFacingUnlockMessage == "That passphrase didn't unlock this device."
    )
    let backedOff = DaemonCallError.daemonError(
        code: .rateLimited,
        message: "Too many wrong passphrases. Try again in 30 s."
    )
    try check(
        backedOff.userFacingUnlockMessage == "Too many wrong passphrases. Try again in 30 s."
    )
    let other = DaemonCallError.daemonError(
        code: .failed,
        message: "The passphrase prompt could not be shown."
    )
    try check(other.userFacingUnlockMessage == "The passphrase prompt could not be shown.")

    // IdentitySyncer hash deduplication & 0600 file permissions.
    let hashFile = tmp.appendingPathComponent("identities.hash")
    let hashStore = FileIdentityHashStore(fileURL: hashFile)
    let idStore = MockIdentityStore(enabled: true)
    let syncer = IdentitySyncer(store: idStore, hashStore: hashStore)
    let snap1 = AutofillIdentitiesReply(
        identitiesHash: "hash-one",
        passwords: [
            PasswordIdentity(
                domain: "github.com",
                username: "alex@example.com",
                recordId: "\(vaultHex.lowercased()):\(itemHex.lowercased())",
                rank: 3
            ),
        ]
    )
    let mockClient = CountingMockClient(snapshot: snap1)
    let didSync1 = await syncer.syncIfNeeded(client: mockClient, reportedHash: "hash-one")
    try check(didSync1, "first sync should populate identity store")
    try check(hashStore.readHash() == "hash-one")
    try check(await mockClient.callCount() == 1)
    try check(await idStore.batches().count == 1)

    let attrs = try FileManager.default.attributesOfItem(atPath: hashFile.path)
    let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
    try check(perms == 0o600, "identities.hash must be mode 0600, got \(String(describing: perms))")

    // Same reportedHash skips even calling the daemon socket.
    let didSync2 = await syncer.syncIfNeeded(client: mockClient, reportedHash: "hash-one")
    try check(!didSync2, "identical hash must skip sync")
    try check(await mockClient.callCount() == 1, "must not query socket when hash matches")

    // Disabled store clears cached hash so re-enabling re-syncs.
    await idStore.setEnabled(false)
    let didSyncDisabled = await syncer.syncIfNeeded(client: mockClient, reportedHash: "hash-two")
    try check(!didSyncDisabled)
    try check(hashStore.readHash() == nil)
}

// MARK: - Socket Cancellation Test

@MainActor
private func testSilentFillDefersIndexing() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let hashStore = FileIdentityHashStore(fileURL: dir.appendingPathComponent("identities.hash"))
    hashStore.writeHash("old-hash")
    let store = MockIdentityStore()
    let syncer = IdentitySyncer(store: store, hashStore: hashStore)
    let client = CountingMockClient(
        snapshot: AutofillIdentitiesReply(identitiesHash: "edited-hash", passwords: []),
        fill: AutofillFillReply(
            values: SiteValues(username: "alex", password: "test-password"),
            identitiesHash: "edited-hash"
        )
    )
    let completer = RecordingCompleter()
    await AutoFillControllerModel.performSilentPasswordFill(
        recordIdentifier: String(repeating: "a", count: 64) + ":" + String(repeating: "b", count: 32),
        fallbackUsername: "fallback",
        service: AutofillService(identifier: "example.com", kind: .domain),
        client: client,
        completer: completer
    )
    try await completer.waitForCompletion()
    try check(completer.deliveredPasswords == [.init(user: "alex", password: "test-password")])
    try check(completer.beforeCompletionCount == 0, "silent delivery must not await indexing")
    try check(await client.callCount() == 1, "silent fill must not fetch identities")
    try check(hashStore.readHash() == "old-hash", "deferred indexing must remain pending")
    try check(await store.batches().isEmpty)

    // The next configuration request completes indexing before macOS can end it.
    let configuration = RecordingCompleter()
    let model = AutoFillControllerModel(client: client, launcher: NoopLauncher(), identitySyncer: syncer, completer: configuration)
    model.beginExtensionConfiguration()
    try await configuration.waitForCompletion()
    try check(configuration.configurationCompletedCount == 1)
    try check(hashStore.readHash() == "edited-hash")
    try check(await store.batches().count == 1)
}

private func testSocketCancellation() throws {
    let dir = URL(fileURLWithPath: "/tmp")
        .appendingPathComponent("db-af-\(UInt32.random(in: 100_000 ... 999_999))", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let sockPath = dir.appendingPathComponent("s").path

    let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    try check(listenFD >= 0, "socket() failed")
    defer { _ = Darwin.close(listenFD) }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let addrSize = socklen_t(MemoryLayout<sockaddr_un>.size)
    addr.sun_len = UInt8(addrSize)
    let bytes = Array(sockPath.utf8)
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        for (i, b) in bytes.enumerated() {
            raw[i] = b
        }
        raw[bytes.count] = 0
    }
    let bindRC = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.bind(listenFD, sockPtr, addrSize)
        }
    }
    try check(bindRC == 0, "bind() failed")
    try check(Darwin.listen(listenFD, 4) == 0, "listen() failed")

    let accepted = DispatchSemaphore(value: 0)
    let releasePeer = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        var peerAddr = sockaddr()
        var peerLen: socklen_t = 0
        let clientFD = Darwin.accept(listenFD, &peerAddr, &peerLen)
        accepted.signal()
        _ = releasePeer.wait(timeout: .now() + 5.0)
        if clientFD >= 0 {
            _ = Darwin.close(clientFD)
        }
    }

    let handle = CallHandle()
    DispatchQueue.global().async {
        _ = accepted.wait(timeout: .now() + 2.0)
        usleep(40_000)
        handle.cancel()
    }

    let started = DispatchTime.now().uptimeNanoseconds
    let outcome = autofillCall(
        socketPath: sockPath,
        command: .autofillStatus,
        timeoutSecs: 10.0,
        handle: handle,
        daemon: nil
    )
    releasePeer.signal()
    let elapsedMS = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
    try check(outcome == .failed(.cancelled), "expected .cancelled, got \(outcome)")
    try check(elapsedMS < 2_000, "cancel took too long: \(elapsedMS)ms")
}

// MARK: - Offscreen UI Snapshot & Rendering Test

@MainActor
private func renderSnapshots(outputDir: URL?) async throws {
    _ = NSApplication.shared
    let vaultA = String(repeating: "a", count: 64)
    let vaultB = String(repeating: "b", count: 64)
    let item1 = String(repeating: "1", count: 32)
    let item2 = String(repeating: "2", count: 32)
    let item3 = String(repeating: "3", count: 32)

    let sampleLogins = [
        SiteLogin(
            login: LoginRef(vault: vaultA, item: item1),
            vault: "personal",
            title: "GitHub",
            username: "alex@example.com",
            hasPassword: true,
            hasOtp: true,
            urls: ["https://github.com/login"]
        ),
        SiteLogin(
            login: LoginRef(vault: vaultB, item: item2),
            vault: "team",
            title: "GitHub Enterprise",
            username: "alex-ops",
            hasPassword: true,
            hasOtp: false,
            urls: ["https://github.com"]
        ),
        SiteLogin(
            login: LoginRef(vault: vaultA, item: item3),
            vault: "personal",
            title: "GitHub Sandbox",
            username: nil,
            hasPassword: true,
            urls: ["https://gist.github.com"],
            signIn: SignInInfo(provider: "google", account: "alex@example.com")
        ),
    ]

    actor SceneDaemon: AutofillDaemonClient {
        enum Mode {
            case lockedTouchID
            case picker(unassociated: Bool, logins: [SiteLogin])
            case notInitialized
        }

        let mode: Mode
        init(mode: Mode) { self.mode = mode }

        func send(
            _ command: AutofillCommand,
            timeout: TimeInterval,
            handle: CallHandle?
        ) async throws -> AutofillReply {
            switch mode {
            case .notInitialized:
                return .autofillStatus(
                    AutofillStatusReply(initialized: false, unlocked: false, touchIdReady: false)
                )
            case .lockedTouchID:
                switch command {
                case .autofillStatus:
                    return .autofillStatus(
                        AutofillStatusReply(initialized: true, unlocked: false, touchIdReady: true)
                    )
                case .unlockBiometric:
                    throw DaemonCallError.cancelled
                case .unlock:
                    throw DaemonCallError.daemonError(
                        code: .wrongPassphrase,
                        message: "wrong passphrase"
                    )
                default:
                    throw DaemonCallError.daemonError(code: .locked, message: "locked")
                }
            case let .picker(unassociated, logins):
                switch command {
                case .autofillStatus:
                    return .autofillStatus(
                        AutofillStatusReply(
                            initialized: true,
                            unlocked: true,
                            touchIdReady: true,
                            identitiesHash: "snap-hash"
                        )
                    )
                case .autofillList:
                    return .autofillList(
                        AutofillListReply(
                            logins: logins,
                            unassociated: unassociated,
                            canVerify: true,
                            identitiesHash: "snap-hash"
                        )
                    )
                default:
                    throw DaemonCallError.daemonError(code: .failed, message: "unused")
                }
            }
        }
    }

    func verifyPNG(_ data: Data?, name: String) throws {
        guard let data else {
            throw TestFailure("renderOffscreenPNG returned nil for \(name)")
        }
        let magic: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
        try check(data.count > 1_000, "PNG too small for \(name): \(data.count) bytes")
        try check(Array(data.prefix(8)) == magic, "invalid PNG header for \(name)")
        if let outputDir {
            try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)
            try data.write(to: outputDir.appendingPathComponent("\(name).png"))
        }
    }

    // 1. Picker scene (multiple vaults, keyboard hint, dark mode)
    let completer1 = RecordingCompleter()
    let pickerModel = AutoFillControllerModel(
        client: SceneDaemon(mode: .picker(unassociated: false, logins: sampleLogins)),
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: completer1
    )
    let pickerView = AutoFillRootView(model: pickerModel)
    pickerModel.beginCredentialList(
        services: [AutofillService(identifier: "github.com", kind: .domain)]
    )
    try await waitUntil("picker screen") { pickerModel.screen == .picker }
    try verifyPNG(pickerView.renderOffscreenPNG(), name: "autofill-picker")

    // 2. Unassociated native app picker scene (warning banner)
    let completer2 = RecordingCompleter()
    let appPickerModel = AutoFillControllerModel(
        client: SceneDaemon(mode: .picker(unassociated: true, logins: sampleLogins)),
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: completer2
    )
    let appPickerView = AutoFillRootView(model: appPickerModel)
    appPickerModel.beginCredentialList(
        services: [AutofillService(identifier: "com.acme.desktop", kind: .app)]
    )
    try await waitUntil("unassociated picker screen") { appPickerModel.screen == .picker }
    try verifyPNG(appPickerView.renderOffscreenPNG(), name: "autofill-unassociated-app")

    // 3. Locked screen (Touch ID button + passphrase fallback)
    let completer3 = RecordingCompleter()
    let lockedModel = AutoFillControllerModel(
        client: SceneDaemon(mode: .lockedTouchID),
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: completer3
    )
    let lockedView = AutoFillRootView(model: lockedModel)
    lockedModel.beginCredentialList(
        services: [AutofillService(identifier: "github.com", kind: .domain)]
    )
    try await waitUntil("locked screen") {
        if case let .locked(ready, _, _, inFlight, _) = lockedModel.screen {
            return ready && !inFlight
        }
        return false
    }
    try verifyPNG(lockedView.renderOffscreenPNG(), name: "autofill-locked")

    // 4. Locked screen with passphrase error
    lockedModel.submitPassphrase("wrong-passphrase")
    try await waitUntil("locked error screen") {
        if case let .locked(_, _, unlocking, _, err) = lockedModel.screen {
            return !unlocking && err != nil
        }
        return false
    }
    try verifyPNG(lockedView.renderOffscreenPNG(), name: "autofill-locked-error")

    // 5. Not initialized onboarding prompt
    let completer4 = RecordingCompleter()
    let uninitModel = AutoFillControllerModel(
        client: SceneDaemon(mode: .notInitialized),
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: completer4
    )
    let uninitView = AutoFillRootView(model: uninitModel)
    uninitModel.beginCredentialList(
        services: [AutofillService(identifier: "github.com", kind: .domain)]
    )
    try await waitUntil("not initialized screen") { uninitModel.screen == .notInitialized }
    try verifyPNG(uninitView.renderOffscreenPNG(), name: "autofill-not-initialized")
}

// MARK: - Live Daemon End-to-End Integration Test

@MainActor
private func testLiveDaemon(
    socketPath: String,
    daemonBinaryPath: String,
    passphrase: String
) async throws {
    let verifiedClient = UnixSocketDaemonClient(socketPath: socketPath, daemonBinary: daemonBinaryPath)

    let tmp = FileManager.default.temporaryDirectory
        .appendingPathComponent("deadbolt-live-af-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmp) }
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)

    let hashStore = FileIdentityHashStore(fileURL: tmp.appendingPathComponent("identities.hash"))
    let idStore = MockIdentityStore(enabled: true)
    let syncer = IdentitySyncer(store: idStore, hashStore: hashStore)

    // 1. Extension configuration sync populates ASCredentialIdentityStore with non-secret metadata.
    let configCompleter = RecordingCompleter()
    let configModel = AutoFillControllerModel(
        client: verifiedClient,
        launcher: NoopLauncher(),
        identitySyncer: syncer,
        completer: configCompleter
    )
    configModel.beginExtensionConfiguration()
    try await configCompleter.waitForCompletion()
    try check(configCompleter.configurationCompletedCount == 1)

    let batches = await idStore.batches()
    try check(batches.count == 1, "expected 1 identity batch, got \(batches.count)")
    let identities = batches[0]
    guard let ghIdentity = identities.first(where: { $0.domain == "github.com" }) else {
        throw TestFailure("missing github.com identity in \(identities)")
    }
    try check(ghIdentity.username == "alex@example.com")
    try check(LoginRef.fromRecordIdentifier(ghIdentity.recordId) != nil)
    try check(hashStore.readHash() != nil)
    FileHandle.standardOutput.write(Data("RECORD_ID=\(ghIdentity.recordId)\n".utf8))

    // 2. Silent fill succeeds when unlocked and domain matches.
    let silentCompleter = RecordingCompleter()
    await AutoFillControllerModel.performSilentPasswordFill(
        recordIdentifier: ghIdentity.recordId,
        fallbackUsername: ghIdentity.username,
        service: AutofillService(identifier: "https://github.com/login", kind: .url),
        client: verifiedClient,
        completer: silentCompleter
    )
    try await silentCompleter.waitForCompletion()
    try check(
        silentCompleter.deliveredPasswords == [
            .init(user: "alex@example.com", password: "gh-secret-password-42"),
        ]
    )

    // 3. Silent fill refuses domain mismatch with .credentialIdentityNotFound.
    let mismatchCompleter = RecordingCompleter()
    await AutoFillControllerModel.performSilentPasswordFill(
        recordIdentifier: ghIdentity.recordId,
        fallbackUsername: ghIdentity.username,
        service: AutofillService(identifier: "evil.example", kind: .domain),
        client: verifiedClient,
        completer: mismatchCompleter
    )
    try await mismatchCompleter.waitForCompletion()
    try check(mismatchCompleter.deliveredPasswords.isEmpty)
    try check(mismatchCompleter.cancelledCodes == [.credentialIdentityNotFound])

    // 4. Silent fill refuses unassociated `.app` service with .userInteractionRequired.
    let appSilentCompleter = RecordingCompleter()
    await AutoFillControllerModel.performSilentPasswordFill(
        recordIdentifier: ghIdentity.recordId,
        fallbackUsername: ghIdentity.username,
        service: AutofillService(identifier: "com.acme.desktop", kind: .app),
        client: verifiedClient,
        completer: appSilentCompleter
    )
    try await appSilentCompleter.waitForCompletion()
    try check(appSilentCompleter.deliveredPasswords.isEmpty)
    try check(appSilentCompleter.cancelledCodes == [.userInteractionRequired])

    // 5. Searchable picker for web domain & unassociated app.
    let pickerCompleter = RecordingCompleter()
    let pickerModel = AutoFillControllerModel(
        client: verifiedClient,
        launcher: NoopLauncher(),
        identitySyncer: syncer,
        completer: pickerCompleter
    )
    pickerModel.beginCredentialList(
        services: [AutofillService(identifier: "com.acme.desktop", kind: .app)]
    )
    try await waitUntil("unassociated picker loaded") { pickerModel.screen == .picker }
    try check(pickerModel.unassociated, "app service must mark picker unassociated")
    try check(pickerModel.allLogins.count >= 2, "expected all logins in unassociated picker")

    pickerModel.updateSearchQuery("linear")
    try check(pickerModel.filteredLogins.count == 1)
    try check(pickerModel.selectedLogin?.username == "alex@linear.example")
    pickerModel.fillSelected()
    try await pickerCompleter.waitForCompletion()
    try check(
        pickerCompleter.deliveredPasswords == [
            .init(user: "alex@linear.example", password: "linear-secret-password-99"),
        ]
    )

    // 6. The daemon's code check refuses a peer that isn't the expected
    // binary before the passphrase is sent.
    do {
        let wrongBinaryClient = UnixSocketDaemonClient(socketPath: socketPath, daemonBinary: "/usr/bin/true")
        _ = try await wrongBinaryClient.send(
            .unlock(passphrase: passphrase),
            timeout: 2.0,
            handle: nil
        )
        throw TestFailure("the daemon check should have rejected /usr/bin/true as daemon binary")
    } catch let err as DaemonCallError {
        guard case .peerRejected = err else {
            throw TestFailure("expected .peerRejected, got \(err)")
        }
    }
}

@MainActor
private func testLiveLockedDaemon(
    socketPath: String,
    daemonBinaryPath: String,
    passphrase: String,
    recordId: String
) async throws {
    let verifiedClient = UnixSocketDaemonClient(socketPath: socketPath, daemonBinary: daemonBinaryPath)

    // 1. Silent fill while locked returns .userInteractionRequired so macOS opens our UI.
    let silentCompleter = RecordingCompleter()
    await AutoFillControllerModel.performSilentPasswordFill(
        recordIdentifier: recordId,
        fallbackUsername: "alex@example.com",
        service: AutofillService(identifier: "github.com", kind: .domain),
        client: verifiedClient,
        completer: silentCompleter
    )
    try await silentCompleter.waitForCompletion()
    try check(silentCompleter.deliveredPasswords.isEmpty)
    try check(silentCompleter.cancelledCodes == [.userInteractionRequired])

    // 2. Interactive direct fill stops on .locked, rejects wrong passphrase, then unlocks and fills!
    let interactiveCompleter = RecordingCompleter()
    let model = AutoFillControllerModel(
        client: verifiedClient,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: interactiveCompleter
    )
    model.beginDirectPasswordFill(
        recordIdentifier: recordId,
        fallbackUsername: "alex@example.com",
        service: AutofillService(identifier: "github.com", kind: .domain)
    )
    try await waitUntil("locked screen reached") {
        if case .locked = model.screen { return true }
        return false
    }

    model.submitPassphrase("definitely-wrong-passphrase")
    try await waitUntil("wrong passphrase error shown") {
        if case let .locked(_, _, unlocking, _, err) = model.screen {
            return !unlocking && err != nil
        }
        return false
    }
    try check(interactiveCompleter.deliveredPasswords.isEmpty)

    model.submitPassphrase(passphrase)
    try await interactiveCompleter.waitForCompletion(timeoutSeconds: 10.0)
    try check(
        interactiveCompleter.deliveredPasswords == [
            .init(user: "alex@example.com", password: "gh-secret-password-42"),
        ]
    )
}


private actor CredentialScenarioClient: AutofillDaemonClient {
    let expected: AutofillCommand
    let reply: AutofillReply
    let unlocked: Bool
    var errors: [DaemonCallError]
    var calls: [AutofillCommand] = []

    init(expected: AutofillCommand, reply: AutofillReply, unlocked: Bool = true, errors: [DaemonCallError] = []) {
        self.expected = expected
        self.reply = reply
        self.unlocked = unlocked
        self.errors = errors
    }

    func commands() -> [AutofillCommand] { calls }

    func send(_ command: AutofillCommand, timeout: TimeInterval, handle: CallHandle?) async throws -> AutofillReply {
        calls.append(command)
        if case .autofillStatus = command {
            return .autofillStatus(AutofillStatusReply(initialized: true, unlocked: unlocked, touchIdReady: true))
        }
        try check(command == expected, "a credential must unlock and verify in one daemon call, unchanged at the Swift boundary")
        if !errors.isEmpty { throw errors.removeFirst() }
        return reply
    }
}

@MainActor
private func testPasskeysAndOTP() async throws {
    let ref = LoginRef(vault: String(repeating: "a", count: 64), item: String(repeating: "b", count: 32))
    let bytes = Data([0, 1, 254, 255])
    try check(Data(base64URL: bytes.base64URL) == bytes)
    try check(Data(base64URL: "AB") == nil, "non-canonical base64url is refused")
    try check(Data(base64URL: "YQ==") == nil, "padding is not canonical")
    let hash = Data(repeating: 1, count: 32).base64URL
    let assertion = AutofillReply.autofillPasskeyAssertion(AutofillPasskeyAssertionReply(
        credentialId: "Y3JlZA", clientDataHash: hash, authenticatorData: "YQ",
        signature: "YQ", userHandle: "dXNlcg", verified: true, identitiesHash: "h"))
    let get = AutofillCommand.autofillPasskeyGet(rpId: "example.com", passkey: ref,
        clientDataHash: hash, verify: .required, interactive: false)
    let completer = RecordingCompleter()
    await AutoFillControllerModel.performSilentCredential(get, rpId: "example.com",
        client: CredentialScenarioClient(expected: get, reply: assertion), completer: completer)
    try check(completer.deliveredCredentials == [assertion])
    await AutoFillControllerModel.performSilentCredential(get, rpId: "example.com",
        client: CredentialScenarioClient(expected: get, reply: assertion,
            errors: [.daemonError(code: .locked, message: "locked")]), completer: completer)
    try check(completer.cancelledCodes.last == .userInteractionRequired)

    let create = AutofillCommand.autofillPasskeyCreate(rpId: "example.com", clientDataHash: hash,
        userId: "dXNlcg", userName: "alex", userDisplayName: "Alex", exclude: ["b2xk"],
        verify: .required, interactive: true)
    let made = AutofillReply.autofillPasskeyCreated(AutofillPasskeyCreatedReply(
        passkey: ref, credentialId: "Y3JlZA", clientDataHash: hash,
        attestationObject: "YQ", authenticatorData: "YQ", publicKey: "YQ",
        verified: true, identitiesHash: "h"))
    let model = AutoFillControllerModel(
        client: CredentialScenarioClient(expected: create, reply: made),
        launcher: NoopLauncher(), identitySyncer: nil, completer: completer)
    model.beginCredential(create, rpId: "example.com")
    try await waitUntil("passkey registration") { completer.deliveredCredentials.count == 2 }
    try check(completer.deliveredCredentials.last == made)

    let otp = AutofillCommand.autofillFill(
        service: AutofillService(identifier: "example.com", kind: .domain),
        login: ref, want: [.totp], interactive: false)
    let filled = AutofillReply.autofillFill(AutofillFillReply(
        values: SiteValues(username: nil, password: nil, totp: "123456"), identitiesHash: "h"))
    await AutoFillControllerModel.performSilentCredential(otp, rpId: "example.com",
        client: CredentialScenarioClient(expected: otp, reply: filled), completer: completer)
    try check(completer.deliveredCredentials.last == filled)

    // A cancelled biometric ceremony returns to the passphrase screen. Retrying
    // Touch ID sends the ceremony itself, never a separate unlock-biometric.
    let retryCompleter = RecordingCompleter()
    let retryClient = CredentialScenarioClient(expected: create, reply: made, unlocked: false,
        errors: [.daemonError(code: .cancelled, message: "cancelled")])
    let retryModel = AutoFillControllerModel(client: retryClient, launcher: NoopLauncher(),
        identitySyncer: nil, completer: retryCompleter)
    retryModel.beginCredential(create, rpId: "example.com")
    try await waitUntil("cancelled passkey returns to passphrase") {
        if case .locked(_, _, false, false, nil) = retryModel.screen { return true }
        return false
    }
    try check(retryCompleter.cancelledCodes.isEmpty)
    retryModel.promptTouchID()
    try await waitUntil("one Touch ID retry completes the ceremony") { retryCompleter.deliveredCredentials == [made] }
    let retried = await retryClient.commands()
    try check(retried.filter { $0 == create }.count == 2)
    try check(!retried.contains(.unlockBiometric), "a separate unlock would prompt twice")

    for error in [
        DaemonCallError.daemonError(code: .notFound, message: "gone"),
        .daemonError(code: .domainMismatch, message: "wrong RP"),
        .daemonError(code: .exists, message: "excluded"),
        .daemonError(code: .notInitialized, message: "not initialized"),
        .daemonError(code: .locked, message: "locked"),
    ] {
        let completed = RecordingCompleter()
        let client = CredentialScenarioClient(expected: create, reply: made, unlocked: true, errors: [error])
        let model = AutoFillControllerModel(client: client, launcher: NoopLauncher(), identitySyncer: nil, completer: completed)
        model.beginCredential(create, rpId: "example.com")
        try await waitUntil("credential error handled") {
            if case .notInitialized = model.screen { return true }
            if case .locked = model.screen { return true }
            return !completed.cancelledCodes.isEmpty
        }
        switch error {
        case .daemonError(.exists, _):
            if #available(macOS 15.0, *) { try check(completed.cancelledCodes == [.matchedExcludedCredential]) }
            else { try check(completed.cancelledCodes == [.failed]) }
        case .daemonError(.notInitialized, _):
            try check(model.screen == .notInitialized)
        case .daemonError(.locked, _):
            if case .locked = model.screen {} else { throw TestFailure("locked needs the passphrase UI") }
        default:
            try check(completed.cancelledCodes == [.credentialIdentityNotFound])
        }
        try check(completed.deliveredCredentials.isEmpty)
    }

    // UV cancellation on an unlocked vault must end the request, not prompt again.
    let cancelledCompleter = RecordingCompleter()
    let cancelledClient = CredentialScenarioClient(expected: create, reply: made, unlocked: true,
        errors: [.daemonError(code: .cancelled, message: "cancelled")])
    let cancelledModel = AutoFillControllerModel(client: cancelledClient, launcher: NoopLauncher(),
        identitySyncer: nil, completer: cancelledCompleter)
    cancelledModel.beginCredential(create, rpId: "example.com")
    try await waitUntil("unlocked UV cancellation ends the request") {
        !cancelledCompleter.cancelledCodes.isEmpty || !cancelledCompleter.deliveredCredentials.isEmpty
    }
    try check(cancelledCompleter.cancelledCodes == [.userCanceled])
    try check(cancelledCompleter.deliveredCredentials.isEmpty)
    let cancelledCalls = await cancelledClient.commands()
    try check(cancelledCalls.filter { $0 == create }.count == 1, "cancelled UV must not retry the ceremony")

    // The same for a password fill: Touch ID cancelled on an unlocked vault
    // ends the request instead of filling (and prompting) again.
    let service = AutofillService(identifier: "example.com", kind: .domain)
    let fill = AutofillCommand.autofillFill(service: service, login: ref,
        want: [.username, .password], interactive: true)
    let fillCompleter = RecordingCompleter()
    let fillClient = CredentialScenarioClient(expected: fill, reply: filled,
        errors: [.daemonError(code: .cancelled, message: "cancelled")])
    let fillModel = AutoFillControllerModel(client: fillClient, launcher: NoopLauncher(),
        identitySyncer: nil, completer: fillCompleter)
    fillModel.beginDirectPasswordFill(recordIdentifier: ref.recordIdentifier,
        fallbackUsername: "alex", service: service)
    try await waitUntil("unlocked fill cancellation ends the request") { !fillCompleter.cancelledCodes.isEmpty }
    try check(fillCompleter.cancelledCodes == [.userCanceled])
    let fillCalls = await fillClient.commands()
    try check(fillCalls.filter { $0 == fill }.count == 1, "cancelled Touch ID must not retry the fill")

    let failedCompleter = RecordingCompleter()
    let failure = DaemonCallError.daemonError(code: .failed, message: "credential failed")
    let failedClient = CredentialScenarioClient(expected: create, reply: made, unlocked: true, errors: [failure])
    let failedModel = AutoFillControllerModel(client: failedClient, launcher: NoopLauncher(),
        identitySyncer: nil, completer: failedCompleter)
    failedModel.beginCredential(create, rpId: "example.com")
    try await waitUntil("unlocked credential error is shown") {
        if case .failed = failedModel.screen { return true }
        if case .locked = failedModel.screen { return true }
        return false
    }
    try check(failedModel.screen == .failed(failure.userFacingUnlockMessage))
    try check(failedCompleter.cancelledCodes.isEmpty && failedCompleter.deliveredCredentials.isEmpty)
    // Matching reportedHash skips a redundant identity fetch before completion.
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let hashStore = FileIdentityHashStore(fileURL: directory.appendingPathComponent("identities.hash"))
    hashStore.writeHash("h")
    let cachedClient = CredentialScenarioClient(expected: create, reply: made, unlocked: true, errors: [])
    let cachedCompleter = RecordingCompleter()
    let cachedModel = AutoFillControllerModel(client: cachedClient, launcher: NoopLauncher(),
        identitySyncer: IdentitySyncer(store: MockIdentityStore(), hashStore: hashStore), completer: cachedCompleter)
    cachedModel.beginCredential(create, rpId: "example.com")
    try await waitUntil("cached identity completion") { cachedCompleter.deliveredCredentials == [made] }
    let cachedCalls = await cachedClient.commands()
    try check(!cachedCalls.contains(.autofillIdentities), "reportedHash avoids a redundant lookup")
}
private actor RaceMockClient: AutofillDaemonClient {
    private var biometricContinuation: CheckedContinuation<AutofillReply, any Error>?
    private var unlockContinuation: CheckedContinuation<AutofillReply, any Error>?
    private var listContinuation: CheckedContinuation<AutofillReply, any Error>?
    private var unlocked = false

    func send(
        _ command: AutofillCommand,
        timeout: TimeInterval,
        handle: CallHandle?
    ) async throws -> AutofillReply {
        switch command {
        case .autofillStatus:
            return .autofillStatus(
                AutofillStatusReply(initialized: true, unlocked: unlocked, touchIdReady: true)
            )
        case .unlockBiometric:
            return try await withCheckedThrowingContinuation { cont in
                self.biometricContinuation = cont
            }
        case .unlock:
            return try await withCheckedThrowingContinuation { cont in
                self.unlockContinuation = cont
            }
        case .autofillList:
            return try await withCheckedThrowingContinuation { cont in
                self.listContinuation = cont
            }
        default:
            throw DaemonCallError.daemonError(code: .forbidden, message: "unexpected")
        }
    }

    func hasBiometricWaiter() -> Bool { biometricContinuation != nil }
    func hasUnlockWaiter() -> Bool { unlockContinuation != nil }
    func hasListWaiter() -> Bool { listContinuation != nil }

    func failBiometric(_ error: any Error) {
        let cont = biometricContinuation
        biometricContinuation = nil
        cont?.resume(throwing: error)
    }

    func succeedUnlock() {
        unlocked = true
        let cont = unlockContinuation
        unlockContinuation = nil
        cont?.resume(returning: .done)
    }

    func failUnlock(_ error: any Error) {
        let cont = unlockContinuation
        unlockContinuation = nil
        cont?.resume(throwing: error)
    }

    func failList(_ error: any Error) {
        let cont = listContinuation
        listContinuation = nil
        cont?.resume(throwing: error)
    }

    func succeedList() {
        let cont = listContinuation
        listContinuation = nil
        cont?.resume(
            returning: .autofillList(
                AutofillListReply(
                    logins: [],
                    passkeys: [],
                    unassociated: false,
                    identitiesHash: "h1"
                )
            )
        )
    }
}

private final class CountingLauncher: DaemonLaunching, @unchecked Sendable {
    private let lock = NSLock()
    private var starts = 0

    func startInBackground() async -> Bool {
        lock.withLock { starts += 1 }
        return false
    }

    func openContainingApp() async -> Bool { false }

    func startCount() -> Int {
        lock.withLock { starts }
    }
}

private actor SuspendableStatusClient: AutofillDaemonClient {
    private var statusCont: CheckedContinuation<AutofillReply, any Error>?
    private var identitiesCont: CheckedContinuation<AutofillReply, any Error>?
    private var fillCont: CheckedContinuation<AutofillReply, any Error>?
    private var unlockCont: CheckedContinuation<AutofillReply, any Error>?
    var listReply: AutofillListReply?
    var autoUnlocked = false
    var autoTouchIdReady = false

    func send(
        _ command: AutofillCommand,
        timeout: TimeInterval,
        handle: CallHandle?
    ) async throws -> AutofillReply {
        switch command {
        case .autofillStatus:
            if autoUnlocked {
                return .autofillStatus(
                    AutofillStatusReply(
                        initialized: true,
                        unlocked: true,
                        touchIdReady: autoTouchIdReady
                    )
                )
            }
            return try await withCheckedThrowingContinuation { cont in
                statusCont = cont
            }
        case .autofillIdentities:
            return try await withCheckedThrowingContinuation { cont in
                identitiesCont = cont
            }
        case .autofillList:
            if let listReply {
                return .autofillList(listReply)
            }
            throw DaemonCallError.daemonError(code: .forbidden, message: "unexpected list")
        case .autofillFill:
            return try await withCheckedThrowingContinuation { cont in
                fillCont = cont
            }
        case .unlock:
            return try await withCheckedThrowingContinuation { cont in
                unlockCont = cont
            }
        default:
            throw DaemonCallError.daemonError(code: .forbidden, message: "unexpected")
        }
    }

    func configurePicker(list: AutofillListReply) {
        self.listReply = list
        self.autoUnlocked = true
    }

    func configureSync() {
        self.autoUnlocked = true
    }

    func hasStatusWaiter() -> Bool { statusCont != nil }
    func hasIdentitiesWaiter() -> Bool { identitiesCont != nil }
    func hasFillWaiter() -> Bool { fillCont != nil }
    func hasUnlockWaiter() -> Bool { unlockCont != nil }

    func failStatus(_ err: any Error) {
        let c = statusCont
        statusCont = nil
        c?.resume(throwing: err)
    }

    func resolveIdentities() {
        let c = identitiesCont
        identitiesCont = nil
        c?.resume(returning: .autofillIdentities(AutofillIdentitiesReply(identitiesHash: "h-sync", passwords: [])))
    }

    func failFill(_ err: any Error) {
        let c = fillCont
        fillCont = nil
        c?.resume(throwing: err)
    }

    func resolveUnlock() {
        let c = unlockCont
        unlockCont = nil
        c?.resume(returning: .done)
    }
}

@MainActor
private func findSecureTextField(in root: NSView) -> NSSecureTextField? {
    if let field = root as? NSSecureTextField {
        return field
    }
    for sub in root.subviews {
        if let found = findSecureTextField(in: sub) {
            return found
        }
    }
    return nil
}

@MainActor
private func waitAsync(
    _ description: String,
    timeoutSeconds: TimeInterval = 5.0,
    predicate: () async -> Bool
) async throws {
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while !(await predicate()) {
        if Date() >= deadline {
            throw TestFailure("timed out waiting for \(description)")
        }
        try? await Task.sleep(nanoseconds: 10_000_000)
    }
}

@MainActor
private func testCancellationGuardsAndViewSecretClearing() async throws {
    let client = RaceMockClient()
    let completer = RecordingCompleter()
    let model = AutoFillControllerModel(
        client: client,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: completer
    )
    let view = AutoFillRootView(model: model)
    model.onChange = { [weak view] in view?.render(focusIfChanged: false) }

    model.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitAsync("biometric waiter") { await client.hasBiometricWaiter() }

    // Hold a strong reference to the reused NSSecureTextField so we can assert
    // `clearBody()` clears its plaintext when leaving `.locked`.
    view.render(focusIfChanged: false)
    guard let passphraseField = findSecureTextField(in: view) else {
        throw TestFailure("expected NSSecureTextField on locked screen")
    }
    passphraseField.stringValue = "partial-secret"

    model.submitPassphrase("real-passphrase")
    try await waitAsync("unlock waiter") { await client.hasUnlockWaiter() }

    // Late non-cancelled Touch ID error must NOT clobber `unlockError` or clear `unlocking`.
    await client.failBiometric(DaemonCallError.daemonError(code: .forbidden, message: "stale bio error"))
    try? await Task.sleep(nanoseconds: 30_000_000)
    guard case let .locked(_, _, unlocking, touchIdInFlight, error) = model.screen else {
        throw TestFailure("expected .locked while passphrase unlock runs, got \(model.screen)")
    }
    try check(unlocking, "stale biometric error must not clear unlocking")
    try check(!touchIdInFlight, "touchIdInFlight should remain false")
    try check(error == nil, "stale biometric error must not overwrite unlockError")

    // Complete unlock and transition `.locked` -> `.picker`: `clearBody()` must wipe the field.
    passphraseField.stringValue = "leftover-secret"
    await client.succeedUnlock()
    try await waitAsync("list waiter") { await client.hasListWaiter() }
    await client.succeedList()
    try await waitUntil("picker screen") { model.screen == .picker }
    try check(passphraseField.stringValue.isEmpty, "clearBody must clear passphraseField on .locked -> .picker")

    // `submitPassphrase` local cancel returns early without overwriting unlockError.
    let cancelClient = RaceMockClient()
    let cancelModel = AutoFillControllerModel(
        client: cancelClient,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: RecordingCompleter()
    )
    let cancelView = AutoFillRootView(model: cancelModel)
    cancelModel.onChange = { [weak cancelView] in cancelView?.render(focusIfChanged: false) }
    cancelModel.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitAsync("cancelClient bio waiter") { await cancelClient.hasBiometricWaiter() }
    guard let cancelField = findSecureTextField(in: cancelView) else {
        throw TestFailure("expected NSSecureTextField on cancelView")
    }
    cancelField.stringValue = "typed-before-esc"
    cancelView.cancelOperation(nil)
    try check(cancelField.stringValue.isEmpty, "cancelOperation must clear passphraseField")
    await cancelClient.failBiometric(DaemonCallError.cancelled)
    try? await Task.sleep(nanoseconds: 20_000_000)
    if case .failed = cancelModel.screen {
        throw TestFailure("cancelled biometric must not move to .failed")
    }

    // 1. Escape while passphraseField has focus (`control(_:textView:doCommandBy:)`) clears secrets.
    let escClient = RaceMockClient()
    let escModel = AutoFillControllerModel(
        client: escClient,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: RecordingCompleter()
    )
    let escView = AutoFillRootView(model: escModel)
    escModel.onChange = { [weak escView] in escView?.render(focusIfChanged: false) }
    escModel.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitAsync("escClient bio waiter") { await escClient.hasBiometricWaiter() }
    guard let escField = findSecureTextField(in: escView) else {
        throw TestFailure("expected NSSecureTextField on escView")
    }
    escField.stringValue = "focused-secret"
    let handled = escView.control(
        escField,
        textView: NSTextView(),
        doCommandBy: #selector(NSResponder.cancelOperation(_:))
    )
    try check(handled, "delegate cancelOperation should return true")
    try check(escField.stringValue.isEmpty, "delegate cancelOperation must clear passphraseField")

    // 2. `submitPassphrase` local cancel redraws locked screen with `unlocking == false` and no error.
    let localCancelClient = RaceMockClient()
    let localCancelModel = AutoFillControllerModel(
        client: localCancelClient,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: RecordingCompleter()
    )
    localCancelModel.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitAsync("localCancel bio waiter") { await localCancelClient.hasBiometricWaiter() }
    localCancelModel.submitPassphrase("secret-pass")
    try await waitAsync("localCancel unlock waiter") { await localCancelClient.hasUnlockWaiter() }
    await localCancelClient.failUnlock(DaemonCallError.cancelled)
    try await waitUntil("unlocking cleared after local cancel") {
        if case let .locked(_, _, unlocking, _, error) = localCancelModel.screen {
            return !unlocking && error == nil
        }
        return false
    }

    // 3. `connectAndFetchStatus` cancelled before `.daemonUnavailable` lands does not launch daemon or fail.
    let statusClient = SuspendableStatusClient()
    let launcher = CountingLauncher()
    let statusModel = AutoFillControllerModel(
        client: statusClient,
        launcher: launcher,
        identitySyncer: nil,
        completer: RecordingCompleter(),
        pollIntervalsMS: [10]
    )
    statusModel.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitAsync("status waiter") { await statusClient.hasStatusWaiter() }
    statusModel.handleViewDisappearing()
    await statusClient.failStatus(DaemonCallError.daemonUnavailable(reason: "down"))
    try? await Task.sleep(nanoseconds: 30_000_000)
    try check(launcher.startCount() == 0, "cancelled connectAndFetchStatus must not start launcher")
    if case .failed = statusModel.screen {
        throw TestFailure("cancelled connectAndFetchStatus must not show .failed")
    }

    // 4. `syncConfigurationAndFinish` cancelled mid-sync must not call completeExtensionConfiguration.
    let syncDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: syncDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: syncDir) }
    let syncClient = SuspendableStatusClient()
    await syncClient.configureSync()
    let syncCompleter = RecordingCompleter()
    let syncer = IdentitySyncer(
        store: MockIdentityStore(),
        hashStore: FileIdentityHashStore(fileURL: syncDir.appendingPathComponent("identities.hash"))
    )
    let syncModel = AutoFillControllerModel(
        client: syncClient,
        launcher: NoopLauncher(),
        identitySyncer: syncer,
        completer: syncCompleter
    )
    syncModel.beginExtensionConfiguration()
    try await waitAsync("identities waiter") { await syncClient.hasIdentitiesWaiter() }
    syncModel.handleViewDisappearing()
    await syncClient.resolveIdentities()
    try? await Task.sleep(nanoseconds: 30_000_000)
    try check(
        syncCompleter.configurationCompletedCount == 0,
        "cancelled syncConfigurationAndFinish must not complete configuration"
    )

    // 5. `resumeAfterUnlock` with `pendingPickerFill` transitions to `.picker` before retrying fill,
    //    so a failed retry shows `.picker` + `pickerError` instead of sticking on `.locked`.
    let login = SiteLogin(
        login: LoginRef(vault: String(repeating: "a", count: 64), item: String(repeating: "b", count: 32)),
        vault: "personal",
        title: "Example",
        username: "alice@example.com",
        hasPassword: true
    )
    let retryClient = SuspendableStatusClient()
    await retryClient.configurePicker(
        list: AutofillListReply(logins: [login], passkeys: [], unassociated: false, identitiesHash: "h1")
    )
    let retryModel = AutoFillControllerModel(
        client: retryClient,
        launcher: NoopLauncher(),
        identitySyncer: nil,
        completer: RecordingCompleter()
    )
    retryModel.beginCredentialList(services: [AutofillService(identifier: "example.com", kind: .domain)])
    try await waitUntil("retry picker ready") { retryModel.screen == .picker }
    retryModel.fillSelected()
    try await waitAsync("initial fill waiter") { await retryClient.hasFillWaiter() }
    await retryClient.failFill(DaemonCallError.daemonError(code: .locked, message: "locked"))
    try await waitUntil("locked after fill returned .locked") {
        if case .locked = retryModel.screen { return true }
        return false
    }
    retryModel.submitPassphrase("secret-pass")
    try await waitAsync("retry unlock waiter") { await retryClient.hasUnlockWaiter() }
    await retryClient.resolveUnlock()
    try await waitAsync("retry fill waiter") { await retryClient.hasFillWaiter() }
    try check(retryModel.screen == .picker, "resumeAfterUnlock must move to .picker before retrying fill")
    await retryClient.failFill(DaemonCallError.daemonError(code: .forbidden, message: "denied"))
    try await waitUntil("retry pickerError shown") {
        retryModel.screen == .picker && retryModel.pickerError != nil && !retryModel.filling
    }
}

@main
struct AutoFillTestRunner {
    static func main() async {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            var snapDir: URL?
            var liveSocket: String?
            var daemonBinary: String?
            var passphrase: String?
            var lockedRecordId: String?

            var idx = 0
            while idx < args.count {
                switch args[idx] {
                case "--snap-dir":
                    idx += 1
                    snapDir = URL(fileURLWithPath: args[idx], isDirectory: true)
                case "--live-socket":
                    idx += 1
                    liveSocket = args[idx]
                case "--daemon-bin":
                    idx += 1
                    daemonBinary = args[idx]
                case "--passphrase":
                    idx += 1
                    passphrase = args[idx]
                case "--locked-record-id":
                    idx += 1
                    lockedRecordId = args[idx]
                default:
                    throw TestFailure("unknown argument: \(args[idx])")
                }
                idx += 1
            }

            if let snapDir, liveSocket == nil {
                try await renderSnapshots(outputDir: snapDir)
                return
            }

            try await testUnitAndWire()
            try await testCancellationGuardsAndViewSecretClearing()
            try await testPasskeysAndOTP()
            try await testSilentFillDefersIndexing()
            try testSocketCancellation()
            try await renderSnapshots(outputDir: snapDir)

            if let liveSocket, let daemonBinary, let passphrase {
                if let lockedRecordId {
                    try await testLiveLockedDaemon(
                        socketPath: liveSocket,
                        daemonBinaryPath: daemonBinary,
                        passphrase: passphrase,
                        recordId: lockedRecordId
                    )
                } else {
                    try await testLiveDaemon(
                        socketPath: liveSocket,
                        daemonBinaryPath: daemonBinary,
                        passphrase: passphrase
                    )
                }
            }
        } catch {
            FileHandle.standardError.write(Data("AutoFillTests failed: \(error)\n".utf8))
            exit(1)
        }
    }
}
