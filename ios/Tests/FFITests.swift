import CryptoKit
import XCTest
@testable import Deadbolt

/// Real FFI round trips through both Rust libraries: `deadbolt_mobile` (linked
/// into the host app) and `deadbolt_viewer` (linked into this test bundle, as
/// it is into the AutoFill extension: two images, never one).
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

    // MARK: deadbolt_mobile

    func testSetupItemsLockAndUnlock() throws {
        XCTAssertFalse(mobileIsInitialized(dataDir: path))
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        XCTAssertTrue(mobileIsInitialized(dataDir: path))
        XCTAssertEqual(try session.deviceName(), "Test iPhone")

        let created = try session.createVault(name: "personal")
        XCTAssertEqual(created.recoveryKit.split(whereSeparator: \.isWhitespace).count, 24)
        let vault = created.vault.id

        let item = try login(session, vault: vault)
        XCTAssertTrue(item.hasTotp)
        XCTAssertTrue(item.favorite)
        let found = try session.listItems(vault: vault, query: ["git"], kind: nil, tags: [], favoritesOnly: false, deleted: false)
        XCTAssertEqual(found.map(\.id), [item.id])
        XCTAssertEqual(found.map(\.hasTotp), [true])
        XCTAssertEqual(found.map(\.unconfirmed), [false])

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

    func testASoleVaultIsDeletedOnlyWhenAsked() throws {
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        let vault = try session.createVault(name: "personal").vault
        XCTAssertTrue(vault.isAlone)
        XCTAssertThrowsError(try session.leaveVault(vault: vault.id, force: false, delete: false))
        XCTAssertEqual(try session.leaveVault(vault: vault.id, force: false, delete: true), false)
        XCTAssertTrue(try session.listVaults().isEmpty)
    }

    func testAllowWithoutFaceIDIsRefusedInRust() throws {
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        let vault = try session.createVault(name: "personal").vault.id
        let choice = MobileApprovalChoice(vaultId: vault, itemId: String(repeating: "0", count: 32), field: "password")
        XCTAssertThrowsError(try session.decideApproval(
            reqId: String(repeating: "0", count: 32), allow: true, allowSession: false,
            chosen: [choice], uvVerified: false, nowUnix: 0
        )) { XCTAssertEqual($0 as? MobileError, .VerificationRequired) }
        // With no remote configured nothing can be pending.
        XCTAssertTrue(((try? session.pollPendingApprovals(nowUnix: 0)) ?? []).isEmpty)
    }

    // MARK: deadbolt_viewer

    func testViewerFillsSignsAndRegistersPasskeysInRust() throws {
        let session = try MobileSession.setup(dataDir: path, passphrase: Self.passphrase, deviceName: "Test iPhone")
        let vault = try session.createVault(name: "personal").vault.id
        let item = try login(session, vault: vault)
        let now = UInt64(Date().timeIntervalSince1970)

        var repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        XCTAssertEqual(repack.bundle.count, 173)
        XCTAssertTrue(viewerBundleUsable(bundle: repack.bundle, nowUnix: now))
        var viewer = try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: now)

        XCTAssertEqual(try viewer.lookupSite(query: "example.com").map(\.itemId), [item.id])
        XCTAssertEqual(try viewer.fillSecret(itemId: item.id).password(), "hunter2-hunter2")
        let code = try XCTUnwrap(try viewer.totpCode(itemId: item.id, nowUnix: now))
        XCTAssertEqual(code.code, try session.itemTotp(vault: vault, itemIdOrQuery: item.id, nowUnixMs: now * 1000).code)

        // Registration: Rust makes the key and seals it into the outbox.
        let created = try viewer.createPasskey(
            req: OutboxPasskeyRequest(
                rpId: "example.com", username: "octo", userHandle: Data([1, 2, 3, 4]),
                clientDataHash: Data(SHA256.hash(data: Data("register".utf8))),
                displayName: "Octo", title: nil, excludeCredentials: []
            ),
            verified: true, nowMs: now * 1000
        )
        let publicKey = try XCTUnwrap(Self.coseP256Key(in: created.attestationObject))

        // The app merges the outbox and repacks; the viewer then signs with it.
        repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        viewer = try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: now)
        let passkey = try XCTUnwrap(try viewer.lookupRp(rpId: "example.com").first)
        XCTAssertEqual(passkey.passkeyCredentialId, created.credentialId)
        XCTAssertEqual(passkey.passkeyUserHandle, Data([1, 2, 3, 4]))
        XCTAssertNil(try viewer.fillSecret(itemId: passkey.itemId).password())
        // Track E1: a passkey AutoFill saved is unconfirmed until it's used.
        XCTAssertEqual(try passkeySummary(session, vault: vault).unconfirmed, true)

        let challenge = Data(SHA256.hash(data: Data("sign in".utf8)))
        let assertion = try viewer.signPasskey(
            itemId: passkey.itemId, rpId: "example.com", clientDataHash: challenge, verified: true, nowMs: now * 1000
        )
        let authData = Array(assertion.authenticatorData)
        XCTAssertEqual(Data(authData.prefix(32)), Data(SHA256.hash(data: Data("example.com".utf8))))
        XCTAssertEqual(authData[32] & 0x05, 0x05, "user present and verified")
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: assertion.authenticatorData + challenge))

        // The app never receives the passkey's private key.
        let stored = try session.getItem(vault: vault, itemIdOrQuery: passkey.itemId, deleted: false)
        XCTAssertEqual(stored.kind, "passkey")
        XCTAssertFalse(stored.fields.contains { $0.name == "private-key" })

        // AutoFill identities come from Rust with names and ids only.
        let identities = try session.listAutofillIdentities()
        let loginIdentity = try XCTUnwrap(identities.first { $0.itemId == item.id })
        XCTAssertEqual(loginIdentity.urls, ["https://example.com/login"])
        XCTAssertEqual(loginIdentity.domains, ["example.com"])
        XCTAssertTrue(loginIdentity.hasPassword)
        XCTAssertTrue(loginIdentity.hasTotp)
        let passkeyIdentity = try XCTUnwrap(identities.first { $0.itemId == passkey.itemId })
        XCTAssertEqual(passkeyIdentity.rpId, "example.com")
        XCTAssertEqual(passkeyIdentity.credentialId, created.credentialId)
        XCTAssertEqual(passkeyIdentity.userHandle, Data([1, 2, 3, 4]))
        XCTAssertFalse(passkeyIdentity.hasPassword)
        XCTAssertEqual(AutoFillPublisher.records(for: passkeyIdentity).count, 1)

        // Editing a passkey the app sees redacted keeps its key: flag it, then
        // sign again from a fresh pack.
        _ = try session.updateItem(
            vault: vault, itemId: passkey.itemId, name: nil,
            setFields: [MobileFieldInput(name: "unconfirmed", value: "1", kind: nil),
                        MobileFieldInput(name: "rp-unknown", value: "1", kind: nil)],
            unsetFields: [], favorite: nil, addTags: [], removeTags: []
        )
        let flagged = try passkeySummary(session, vault: vault)
        XCTAssertTrue(flagged.unconfirmed)
        XCTAssertTrue(flagged.rpUnknown)
        repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        viewer = try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: now)
        let again = try viewer.signPasskey(
            itemId: passkey.itemId, rpId: "example.com", clientDataHash: challenge, verified: true, nowMs: now * 1000
        )
        let againSignature = try P256.Signing.ECDSASignature(derRepresentation: again.signature)
        XCTAssertTrue(publicKey.isValidSignature(againSignature, for: again.authenticatorData + challenge))

        // Track E1: signing queued a TouchUsed; merging it confirms the passkey.
        repack = try session.repackForAutofill(vault: vault, nowUnix: 0)
        let confirmed = try passkeySummary(session, vault: vault)
        XCTAssertFalse(confirmed.unconfirmed)
        XCTAssertFalse(confirmed.rpUnknown)

        // Expired keys are refused before anything opens.
        let later = repack.expiresUnix + 1
        XCTAssertFalse(viewerBundleUsable(bundle: repack.bundle, nowUnix: later))
        XCTAssertThrowsError(try ViewerHandle.open(vaultDir: repack.vaultDir, bundle: repack.bundle, nowUnix: later)) { error in
            guard case ViewerError.Expired = error else { return XCTFail("expected Expired, got \(error)") }
        }
    }

    private func passkeySummary(_ session: MobileSession, vault: String) throws -> MobileItemSummary {
        try XCTUnwrap(try session.listItems(
            vault: vault, query: [], kind: "passkey", tags: [], favoritesOnly: false, deleted: false
        ).first)
    }

    /// The ES256 public key from a `none` attestation's COSE key
    /// (`-2: x`, `-3: y`, each a 32-byte string).
    static func coseP256Key(in attestation: Data) -> P256.Signing.PublicKey? {
        let bytes = Array(attestation)
        let xTag: [UInt8] = [0x21, 0x58, 0x20], yTag: [UInt8] = [0x22, 0x58, 0x20]
        guard bytes.count >= 70 else { return nil }
        for i in 0...(bytes.count - 70) where Array(bytes[i..<i + 3]) == xTag && Array(bytes[i + 35..<i + 38]) == yTag {
            let point = [0x04] + bytes[i + 3..<i + 35] + bytes[i + 38..<i + 70]
            return try? P256.Signing.PublicKey(x963Representation: point)
        }
        return nil
    }
}