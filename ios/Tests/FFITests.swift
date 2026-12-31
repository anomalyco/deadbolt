import XCTest
@testable import Deadbolt

/// Round trips through the Blood mobile core (DeadboltCore.xcframework) via Shared/Core.
final class FFITests: XCTestCase {
    private static let passphrase = "correct horse battery staple vault"
    private var dir: URL!

    private var path: String { dir.path(percentEncoded: false) }

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "deadbolt-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private func login(_ session: MobileSession, vault: String) throws -> MobileItemDetail {
        try session.createItem(
            vault: vault, kind: "login", name: "GitHub",
            fields: [
                MobileFieldInput(name: "username", value: "octo", kind: nil),
                MobileFieldInput(name: "password", value: "hunter2-hunter2", kind: nil),
                MobileFieldInput(name: "url", value: "https://example.com/login", kind: nil),
                MobileFieldInput(name: "otp", value: "JBSWY3DPEHPK3PXP", kind: nil),
            ],
            favorite: true, tags: ["work"]
        )
    }

    // MARK: device and vaults

    func testSetupItemsLockAndUnlock() throws {
        XCTAssertFalse(mobileIsInitialized(dataDir: path))
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        XCTAssertTrue(mobileIsInitialized(dataDir: path))
        XCTAssertEqual(try session.deviceName(), "Test iPhone")

        let created = try session.createVault(name: "personal")
        XCTAssertFalse(created.recoveryKit.isEmpty)
        let vault = created.vault.id
        XCTAssertEqual(try session.listVaults().map(\.id), [vault])

        let item = try login(session, vault: vault)
        XCTAssertTrue(item.hasTotp)
        XCTAssertTrue(item.favorite)
        let found = try session.listItems(vault: vault, query: ["git"], kind: nil, tags: [], favoritesOnly: false, deleted: false)
        XCTAssertEqual(found.map(\.id), [item.id])
        XCTAssertEqual(found.map(\.hasTotp), [true])

        let totp = try session.itemTotp(vault: vault, itemIdOrQuery: item.id, nowUnixMs: 0)
        XCTAssertEqual(totp.code.count, 6)
        XCTAssertEqual(totp.period, 30)
        XCTAssertLessThanOrEqual(totp.remainingMs, 30_000)

        let updated = try session.updateItem(
            vault: vault, itemId: item.id, name: nil,
            setFields: [MobileFieldInput(name: "password", value: "new-password-42", kind: nil)],
            unsetFields: ["otp"], favorite: false, addTags: ["code"], removeTags: ["work"]
        )
        XCTAssertEqual(updated.fields.first { $0.name == "password" }?.value, "new-password-42")
        XCTAssertFalse(updated.hasTotp)
        XCTAssertFalse(updated.favorite)
        XCTAssertEqual(updated.tags, ["code"])

        _ = try session.deleteItem(vault: vault, itemId: item.id)
        XCTAssertTrue(try session.listItems(vault: vault, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: false).isEmpty)
        XCTAssertEqual(try session.restoreItem(vault: vault, itemId: item.id).id, item.id)

        session.lock()
        XCTAssertTrue(session.isLocked())
        XCTAssertThrowsError(try session.listVaults()) { XCTAssertEqual($0 as? MobileError, .Locked) }
        XCTAssertThrowsError(try MobileSession.unlockPassphrase(dataDir: path, passphrase: "not the passphrase at all")) {
            XCTAssertEqual($0 as? MobileError, .WrongPassphrase)
        }
        let again = try MobileSession.unlockPassphrase(dataDir: path, passphrase: Self.passphrase)
        XCTAssertEqual(try again.getItem(vault: vault, itemIdOrQuery: item.id, deleted: false).label, updated.label)
        XCTAssertEqual(try again.listVaults().map(\.id), [vault])
    }

    func testBiometricKeyUnlocksAndClears() throws {
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        XCTAssertNil(try mobileBiometricToken(dataDir: path))
        let enrolled = try session.enrollBiometric(token: Data())
        XCTAssertEqual(enrolled.wrappingKey.count, 32)
        XCTAssertNotNil(try mobileBiometricToken(dataDir: path))
        session.lock()
        _ = try MobileSession.unlockBiometric(dataDir: path, wrappingKey: enrolled.wrappingKey)
        XCTAssertThrowsError(try MobileSession.unlockBiometric(dataDir: path, wrappingKey: Data(count: 32))) {
            XCTAssertEqual($0 as? MobileError, .InvalidBiometric)
        }
        XCTAssertTrue(try mobileClearBiometric(dataDir: path))
        XCTAssertNil(try mobileBiometricToken(dataDir: path))
    }

    // MARK: AutoFill viewer

    func testViewerFillsAndQueuesLogins() throws {
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        let vault = try session.createVault(name: "personal").vault.id
        let item = try login(session, vault: vault)
        let now = UInt64(Date().timeIntervalSince1970)

        var repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        XCTAssertEqual(repack.bundle.count, 149)
        XCTAssertTrue(viewerBundleUsable(bundle: repack.bundle, nowUnix: now))
        var viewer = try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: now)

        XCTAssertEqual(try viewer.lookupSite(query: "example.com").map(\.itemId), [item.id])
        XCTAssertTrue(try viewer.lookupSite(query: "example.org").isEmpty)
        XCTAssertEqual(try viewer.fillSecret(itemId: item.id).password(), "hunter2-hunter2")
        let code = try XCTUnwrap(try viewer.totpCode(itemId: item.id, nowUnix: now))
        XCTAssertEqual(code.code, try session.itemTotp(vault: vault, itemIdOrQuery: item.id, nowUnixMs: now * 1000).code)
        XCTAssertNil(try viewer.lookupItem(itemId: String(repeating: "0", count: 32)))

        // AutoFill saves into the outbox; the app's next repack merges it.
        _ = try viewer.queueLoginWithItemId(
            login: OutboxLogin(url: "https://example.org", username: "new", password: "saved-by-autofill", title: "Example", targetItemId: nil),
            nowMs: now * 1000
        )
        repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        XCTAssertEqual(repack.drainedOutbox, 1)
        viewer = try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: now)
        let saved = try XCTUnwrap(try viewer.lookupSite(query: "example.org").first)
        XCTAssertEqual(try viewer.fillSecret(itemId: saved.itemId).password(), "saved-by-autofill")

        let identities = try session.listAutofillIdentities()
        let loginIdentity = try XCTUnwrap(identities.first { $0.itemId == item.id })
        XCTAssertEqual(loginIdentity.urls, ["https://example.com/login"])
        XCTAssertEqual(loginIdentity.domains, ["example.com"])
        XCTAssertTrue(loginIdentity.hasPassword)
        XCTAssertTrue(loginIdentity.hasTotp)

        // Expired keys are refused before anything opens.
        let later = repack.expiresUnix + 1
        XCTAssertFalse(viewerBundleUsable(bundle: repack.bundle, nowUnix: later))
        XCTAssertThrowsError(try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: later)) { error in
            guard case ViewerError.Expired = error else { return XCTFail("expected Expired, got \(error)") }
        }
    }
}