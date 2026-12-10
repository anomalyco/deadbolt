import LocalAuthentication
import UIKit
import XCTest
@testable import Deadbolt

/// Background auto-lock and the Face ID offer: the timeout choices and how
/// they're stored, the fail-closed deadline, and the model's lifecycle.
final class AutoLockTests: XCTestCase {
    private var dir: URL!
    private var suiteName: String!
    private var defaults: UserDefaults!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "deadbolt-lock-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        suiteName = "deadbolt-tests-" + UUID().uuidString
        defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
        defaults.removePersistentDomain(forName: suiteName)
    }

    // MARK: Timeout choices

    func testTimeoutChoicesAndTheirStandard() {
        XCTAssertEqual(AutoLockTimeout.allCases.map(\.rawValue), [0, 60, 300, 900])
        XCTAssertEqual(AutoLockTimeout.allCases.map(\.title), ["Immediately", "1 minute", "5 minutes", "15 minutes"])
        XCTAssertEqual(AutoLockTimeout.standard, .oneMinute)
        XCTAssertEqual(AutoLockTimeout.fiveMinutes.seconds, 300)
    }

    func testStoredValuesDecodeAndAnythingElseIsOneMinute() throws {
        XCTAssertEqual(AutoLockTimeout(stored: 0), .immediately)
        XCTAssertEqual(AutoLockTimeout(stored: 900), .fifteenMinutes)
        XCTAssertEqual(AutoLockTimeout(stored: nil), .oneMinute, "never chosen")
        XCTAssertEqual(AutoLockTimeout(stored: 42), .oneMinute, "unknown seconds")
        XCTAssertEqual(AutoLockTimeout(stored: -60), .oneMinute)
        XCTAssertEqual(AutoLockTimeout(stored: "300"), .oneMinute, "wrong type")
        let encoded = try JSONEncoder().encode(AutoLockTimeout.fiveMinutes)
        XCTAssertEqual(String(decoding: encoded, as: UTF8.self), "300")
        XCTAssertEqual(try JSONDecoder().decode(AutoLockTimeout.self, from: encoded), .fiveMinutes)
    }

    func testFooterSaysWhatEachChoiceDoesWithoutOverpromising() {
        XCTAssertEqual(
            AutoLockTimeout.immediately.footer(),
            "Locks as soon as you leave Deadbolt."
        )
        XCTAssertEqual(
            AutoLockTimeout.fiveMinutes.footer(device: "iPad"),
            "Stays unlocked for 5 minutes after you leave Deadbolt. Locks at once if this iPad locks while Deadbolt is open."
        )
    }

    func testPreferencesPersistAndRecoverFromCorruptValues() {
        let prefs = SecurityPreferences(defaults: defaults)
        XCTAssertEqual(prefs.autoLock, .oneMinute)
        XCTAssertFalse(prefs.faceIDOptedOut)
        prefs.autoLock = .fifteenMinutes
        prefs.faceIDOptedOut = true
        XCTAssertEqual(defaults.integer(forKey: SecurityPreferences.autoLockKey), 900)
        XCTAssertEqual(SecurityPreferences(defaults: defaults).autoLock, .fifteenMinutes)
        XCTAssertTrue(SecurityPreferences(defaults: defaults).faceIDOptedOut)
        defaults.set("forever", forKey: SecurityPreferences.autoLockKey)
        XCTAssertEqual(prefs.autoLock, .oneMinute)
        defaults.set(7, forKey: SecurityPreferences.autoLockKey)
        XCTAssertEqual(prefs.autoLock, .oneMinute)
    }

    // MARK: Deadline

    func testForegroundLocksOnceTheTimeoutHasPassed() {
        func locks(_ at: TimeInterval?, _ now: TimeInterval?, _ timeout: AutoLockTimeout = .oneMinute) -> Bool {
            AutoLock.shouldLockOnForeground(backgroundedAt: at, nowUptime: now, timeout: timeout)
        }
        XCTAssertTrue(locks(100, 100, .immediately), "Immediately always locks")
        XCTAssertFalse(locks(100, 159.9), "under the timeout stays unlocked")
        XCTAssertTrue(locks(100, 160), "exactly at the timeout locks")
        XCTAssertTrue(locks(100, 1_000), "past it locks")
        XCTAssertFalse(locks(100, 399, .fiveMinutes))
        XCTAssertTrue(locks(100, 1_000, .fifteenMinutes))
        XCTAssertTrue(locks(nil, 100), "a missing timestamp fails closed")
        XCTAssertTrue(locks(5_000, 20), "a clock that went backwards (a reboot) fails closed")
        XCTAssertTrue(locks(100, nil), "an unreadable clock now fails closed")
        XCTAssertTrue(locks(100, 0), "a zero reading fails closed")
        XCTAssertTrue(locks(100, -5))
        XCTAssertTrue(locks(0, 30), "a zero timestamp fails closed")
        XCTAssertTrue(locks(-10, 30))
        XCTAssertTrue(locks(nil, nil, .fifteenMinutes))
    }

    func testMonotonicClockMovesForward() throws {
        let first = try XCTUnwrap(AutoLock.now())
        XCTAssertGreaterThan(first, 0)
        XCTAssertGreaterThanOrEqual(try XCTUnwrap(AutoLock.now()), first)
    }

    // MARK: Face ID offer

    func testFaceIDOfferIsCheckedUntilTheUserOptsOut() {
        XCTAssertTrue(FaceIDOffer.defaultOffer(available: true, enrolled: false, optedOut: false))
        XCTAssertFalse(FaceIDOffer.defaultOffer(available: true, enrolled: false, optedOut: true), "opted out: unchecked")
        XCTAssertFalse(FaceIDOffer.defaultOffer(available: true, enrolled: true, optedOut: false), "already on")
        XCTAssertFalse(FaceIDOffer.defaultOffer(available: false, enrolled: false, optedOut: false), "no biometrics")
        XCTAssertTrue(FaceIDOffer.shows(available: true, enrolled: false), "still shown, unchecked, after opting out")
        XCTAssertFalse(FaceIDOffer.shows(available: true, enrolled: true))
        XCTAssertFalse(FaceIDOffer.shows(available: false, enrolled: false))
    }

    func testOnlyTheUsersOwnCancelOptsOut() {
        XCTAssertTrue(FaceIDOffer.optsOut(after: .cancelled))
        XCTAssertFalse(FaceIDOffer.optsOut(after: .interrupted), "a call or the app leaving isn't a choice")
        XCTAssertFalse(FaceIDOffer.optsOut(after: .failed("Keychain save failed")))
        XCTAssertFalse(FaceIDOffer.optsOut(after: .done))
    }

    func testBiometricCancelsAreToldApart() {
        XCTAssertEqual(Biometrics.failure(code: .userCancel, message: nil), .cancelled)
        XCTAssertEqual(Biometrics.failure(code: .systemCancel, message: nil), .interrupted)
        XCTAssertEqual(Biometrics.failure(code: .appCancel, message: nil), .interrupted)
        XCTAssertEqual(Biometrics.failure(code: .authenticationFailed, message: "No match."), .failed("No match."))
        XCTAssertEqual(Biometrics.failure(code: nil, message: nil), .failed("\(Biometrics.label) failed."))
        XCTAssertTrue(["Face ID", "Touch ID"].contains(Biometrics.label))
        XCTAssertTrue(["faceid", "touchid"].contains(Biometrics.symbol))
    }

    // MARK: The model's lifecycle

    @MainActor
    func testSetupWithoutBiometricsOptsNothingOut() async {
        let prefs = SecurityPreferences(defaults: defaults)
        let model = AppModel(dataDir: dir, preferences: prefs, clock: { 1_000 })
        XCTAssertEqual(model.phase, .welcome)
        let created = await model.createDevice(passphrase: "correct horse battery staple setup", deviceName: "Test iPhone", enableFaceID: nil)
        XCTAssertTrue(created)
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertFalse(prefs.faceIDOptedOut, "no offer shown: the unlock screen may still offer it checked")
        XCTAssertFalse(model.biometricEnrolled)
        model.lock()
        XCTAssertEqual(model.phase, .locked)
    }

    @MainActor
    func testBackgroundKeepsTheSessionUntilTheTimeoutAndAPhoneLockLocksAtOnce() async throws {
        let passphrase = "correct horse battery staple lock"
        let session = try MobileSession.setup(dataDir: dir.path(percentEncoded: false), passphrase: passphrase, deviceName: "Test iPhone")
        session.lock()
        let prefs = SecurityPreferences(defaults: defaults)
        let clock = FakeClock()
        let model = AppModel(dataDir: dir, preferences: prefs, clock: { clock.now })
        XCTAssertEqual(model.autoLock, .oneMinute)

        let unlocked = await model.unlock(passphrase: passphrase)
        XCTAssertTrue(unlocked)
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertFalse(prefs.faceIDOptedOut, "no offer shown: nothing opted out")
        model.handleIncomingURL(try XCTUnwrap(URL(string: PairingTests.invite(mode: "lan-http"))))
        XCTAssertNotNil(model.pairingLink)

        model.didEnterBackground()
        clock.now += 59
        model.willEnterForeground()
        XCTAssertEqual(model.phase, .unlocked, "back within a minute: still unlocked")
        XCTAssertNotNil(model.session)
        XCTAssertNotNil(model.pairingLink, "and the invite survives a trip to Settings")

        model.didEnterBackground()
        clock.now += 30
        model.didEnterBackground()
        clock.now += 30
        model.willEnterForeground()
        XCTAssertEqual(model.phase, .locked, "a repeated background never restarts the clock")
        XCTAssertNil(model.session)
        XCTAssertNil(model.pairingLink, "locking forgets the invite")
        model.willEnterForeground()
        XCTAssertEqual(model.phase, .locked)

        let again = await model.unlock(passphrase: passphrase)
        XCTAssertTrue(again)
        model.setAutoLock(.immediately)
        XCTAssertEqual(prefs.autoLock, .immediately, "the choice persists")
        model.didEnterBackground()
        XCTAssertEqual(model.phase, .locked, "Immediately locks on the way out")
        model.willEnterForeground()

        let third = await model.unlock(passphrase: passphrase, offerFaceID: false)
        XCTAssertTrue(third)
        XCTAssertTrue(prefs.faceIDOptedOut, "unchecking the offer opts out")
        model.setAutoLock(.fifteenMinutes)
        model.didEnterBackground()
        NotificationCenter.default.post(name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
        XCTAssertEqual(model.phase, .locked, "the iPhone locking locks at once, whatever the timeout")
        XCTAssertNil(model.session)
    }

    @MainActor
    func testUnsavedRecoveryKitFlagSurvivesLockWhileWordsDropFromMemory() async throws {
        let prefs = SecurityPreferences(defaults: defaults)
        let model = AppModel(dataDir: dir, preferences: prefs, clock: { 1_000 }, publishesAutoFill: false)
        let created = await model.createDevice(passphrase: "correct horse battery staple kit", deviceName: "Test iPhone", enableFaceID: false)
        XCTAssertTrue(created)

        let vault = try await model.run { try $0.createVault(name: "personal") }
        let id = vault.vault.id
        model.recoveryKitShown(vault)
        XCTAssertNotNil(model.unconfirmedKit)
        XCTAssertTrue(prefs.unsavedRecoveryKits.contains(id))
        XCTAssertFalse(model.recoveryKitUnsaved(id), "still on screen, not lost yet")

        model.lock(animated: false)
        XCTAssertNil(model.unconfirmedKit, "locking drops the kit words from memory")
        XCTAssertTrue(prefs.unsavedRecoveryKits.contains(id), "vault id stays flagged in preferences")
        XCTAssertTrue(model.recoveryKitUnsaved(id), "after lock, vault settings should warn the kit was not saved")

        model.recoveryKitStored(vault: id)
        XCTAssertFalse(prefs.unsavedRecoveryKits.contains(id))
        XCTAssertFalse(model.recoveryKitUnsaved(id))
    }

    @MainActor
    func testLockResetsOpenSheetsAndClearsIncomingLinks() async throws {
        let prefs = SecurityPreferences(defaults: defaults)
        let model = AppModel(dataDir: dir, preferences: prefs, clock: { 1_000 }, publishesAutoFill: false)
        let created = await model.createDevice(passphrase: "correct horse battery staple sheets", deviceName: "Test iPhone", enableFaceID: false)
        XCTAssertTrue(created)

        model.sheetAppeared()
        model.sheetAppeared()
        XCTAssertEqual(model.openSheets, 2)
        model.receiveOtpLink("otpauth://totp/GitHub:ryan?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
        XCTAssertNotNil(model.otpLink)
        model.receiveCredentialImport(token: UUID())
        XCTAssertNotNil(model.credentialImport)

        model.lock(animated: false)
        XCTAssertEqual(model.openSheets, 0, "stale sheet counts never block future sheets after unlock")
        XCTAssertNil(model.otpLink, "locking forgets waiting TOTP secrets")
        XCTAssertNil(model.credentialImport)
    }
}

private final class FakeClock: @unchecked Sendable {
    var now: TimeInterval = 1_000
}