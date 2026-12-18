import AuthenticationServices
import SwiftUI
import UIKit
import XCTest
@testable import Deadbolt

/// The app's pure Swift rules: clipboard policy, the AutoFill manifest,
/// secret-free identities, and how approvals separate trusted from caller text.
final class DeadboltIOSTests: XCTestCase {
    // MARK: Clipboard (M2)

    func testSecretCopiesStayLocalAndExpireInThirtySeconds() {
        let now = Date(timeIntervalSince1970: 1_000)
        let options = ClipboardPolicy.secret.options(now: now)
        XCTAssertEqual(options[.localOnly] as? Bool, true)
        XCTAssertEqual(options[.expirationDate] as? Date, now.addingTimeInterval(30))
        XCTAssertTrue(ClipboardPolicy.publicValue.options(now: now).isEmpty)
    }

    @MainActor
    func testCopyWritesThePasteboard() {
        let board = UIPasteboard.withUniqueName()
        defer { UIPasteboard.remove(withName: board.name) }
        Clipboard.copy("correct-horse", to: board)
        XCTAssertEqual(board.string, "correct-horse")
    }

    // MARK: App Group manifest

    func testManifestRoundTripsSortedWithDefaultFirst() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        var manifest = VaultManifest()
        manifest.upsert(entry("b", "Archive", isDefault: false), now: 5)
        manifest.upsert(entry("c", "work", isDefault: false), now: 6)
        manifest.upsert(entry("a", "Personal", isDefault: true), now: 7)
        let url = AppGroup.manifestURL(in: dir)
        try manifest.save(to: url)

        let loaded = try VaultManifest.load(from: url)
        XCTAssertEqual(loaded, manifest)
        XCTAssertEqual(loaded.vaults.map(\.id), ["a", "b", "c"])
        XCTAssertEqual(loaded.updatedUnix, 7)
        XCTAssertEqual(try VaultManifest.load(from: dir.appending(path: "missing.json")), VaultManifest())

        XCTAssertEqual(manifest.retain(ids: ["a"]), ["b", "c"])
        XCTAssertEqual(manifest.vaults.map(\.id), ["a"])
    }

    func testManifestStoresVaultDirectoriesRelativeToTheDataDirectory() {
        let data = URL(filePath: "/container/deadbolt", directoryHint: .isDirectory)
        XCTAssertEqual(VaultManifest.relativePath(of: "/container/deadbolt/v/abc", in: data), "v/abc")
        XCTAssertEqual(VaultManifest.relativePath(of: "/elsewhere/v/abc", in: data), "/elsewhere/v/abc")
        XCTAssertEqual(entry("abc", "X", isDefault: true).directory(in: data), data.appending(path: "v/abc", directoryHint: .isDirectory))
    }

    // MARK: AutoFill identities

    func testIdentitiesCarryNamesNeverSecrets() throws {
        let id = String(repeating: "a", count: 32)
        let records = [
            CredentialRecord(itemId: id, kind: .password(host: "github.com", user: "octo")),
            CredentialRecord(itemId: id, kind: .passkey(rpId: "example.com", userName: "octo", credentialId: Data([1, 2, 3]), userHandle: Data([9]))),
            CredentialRecord(itemId: id, kind: .oneTimeCode(host: "github.com", label: "octo")),
            CredentialRecord(itemId: id, kind: .password(host: "", user: "x")),
            CredentialRecord(itemId: id, kind: .password(host: "example.com", user: "")),
        ]
        let identities = CredentialStoreSync.identities(for: records)

        let password = try XCTUnwrap(identities.compactMap { $0 as? ASPasswordCredentialIdentity }.first)
        XCTAssertEqual(password.serviceIdentifier.identifier, "github.com")
        XCTAssertEqual(password.serviceIdentifier.type, .domain)
        XCTAssertEqual(password.user, "octo")
        XCTAssertEqual(password.recordIdentifier, id)

        let passkey = try XCTUnwrap(identities.compactMap { $0 as? ASPasskeyCredentialIdentity }.first)
        XCTAssertEqual(passkey.relyingPartyIdentifier, "example.com")
        XCTAssertEqual(passkey.credentialID, Data([1, 2, 3]))
        XCTAssertEqual(passkey.userHandle, Data([9]))

        if #available(iOS 18.0, *) {
            XCTAssertEqual(identities.count, 3)
            XCTAssertEqual(identities.compactMap { $0 as? ASOneTimeCodeCredentialIdentity }.first?.label, "octo")
        } else {
            XCTAssertEqual(identities.count, 2)
        }
    }

    func testRustIdentitiesMapToRecordsByDomain() {
        // Rust's login_domains already expanded twitter.com to x.com.
        let login = identity(
            kind: "login", urls: ["https://twitter.com/login"], hasTotp: true,
            domains: ["twitter.com", "x.com"]
        )
        XCTAssertEqual(AutoFillPublisher.records(for: login).map(\.kind), [
            .password(host: "twitter.com", user: "octo"),
            .oneTimeCode(host: "twitter.com", label: "octo"),
            .password(host: "x.com", user: "octo"),
            .oneTimeCode(host: "x.com", label: "octo"),
        ])

        // A TOTP-only or "Sign in with …" login offers codes, never a password row.
        let codeOnly = identity(
            kind: "login", urls: ["https://example.com"], hasTotp: true, hasPassword: false, domains: ["example.com"]
        )
        XCTAssertEqual(AutoFillPublisher.records(for: codeOnly).map(\.kind), [.oneTimeCode(host: "example.com", label: "octo")])
        var nothing = codeOnly
        nothing.hasTotp = false
        XCTAssertTrue(AutoFillPublisher.records(for: nothing).isEmpty)

        // No domain Rust accepts (a public suffix, a bare label): no identity.
        XCTAssertTrue(AutoFillPublisher.records(for: identity(kind: "login", urls: ["https://co.uk"], domains: [])).isEmpty)

        let passkey = identity(
            kind: "passkey", hasPassword: false, rpId: "example.com", credentialId: Data([1, 2, 3]), userHandle: Data([9])
        )
        XCTAssertEqual(AutoFillPublisher.records(for: passkey).map(\.kind), [
            .passkey(rpId: "example.com", userName: "octo", credentialId: Data([1, 2, 3]), userHandle: Data([9])),
        ])
        var invalid = passkey
        invalid.rpId = nil
        XCTAssertTrue(AutoFillPublisher.records(for: invalid).isEmpty)
    }

    func testUnchangedIdentitySetsHashEqual() {
        let a = CredentialRecord(itemId: "i1", kind: .password(host: "github.com", user: "octo"))
        let b = CredentialRecord(itemId: "i2", kind: .oneTimeCode(host: "github.com", label: "octo"))
        XCTAssertEqual(CredentialStoreSync.digest([a, b]), CredentialStoreSync.digest([a, b]))
        XCTAssertNotEqual(CredentialStoreSync.digest([a, b]), CredentialStoreSync.digest([a]))
        var renamed = a
        renamed.kind = .password(host: "github.com", user: "octocat")
        XCTAssertNotEqual(CredentialStoreSync.digest([a]), CredentialStoreSync.digest([renamed]))
    }

    func testApprovalPollingBacksOffWhenIdle() {
        XCTAssertEqual(AppModel.pollInterval(pending: true), .seconds(3))
        XCTAssertEqual(AppModel.pollInterval(pending: false), .seconds(15))
    }

    func testCountdownOpensExpiredRequestsAsExpired() {
        let now = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(ExpiryCountdown<EmptyView>.secondsLeft(until: 1_030, now: now), 30)
        XCTAssertEqual(ExpiryCountdown<EmptyView>.secondsLeft(until: 990, now: now), 0)
    }
    func testDetailShowsSecretNotesMaskedAndHidesPasskeyInternals() {
        let note = detail(kind: "note", fields: [("notes", "secret", "the vault combination")])
        XCTAssertEqual(ItemDetailView.visibleFields(of: note).map(\.name), ["notes"], "a secret note stays a masked row")
        XCTAssertFalse(ItemDetailView.isPlainNote(note.fields[0]))

        let login = detail(kind: "login", fields: [("username", "text", "octo"), ("notes", "note", "hello")])
        XCTAssertEqual(ItemDetailView.visibleFields(of: login).map(\.name), ["username"], "plain notes get the notes card")

        let passkey = detail(kind: "passkey", fields: [
            ("rp-id", "text", "example.com"), ("private-key", "secret", "-----BEGIN PRIVATE KEY-----"),
            ("unconfirmed", "text", "1"), ("rp-unknown", "text", "0"),
        ])
        XCTAssertEqual(ItemDetailView.visibleFields(of: passkey).map(\.name), ["rp-id"])
        let flags = ItemDetailView.passkeyFlags(of: passkey)
        XCTAssertTrue(flags.unconfirmed)
        XCTAssertFalse(flags.rpUnknown)
        XCTAssertEqual(SecretEditor.masked(""), "Empty")
        let masked = SecretEditor.masked("first secret\nsecond secret")
        XCTAssertFalse(masked.contains("secret"))
        XCTAssertTrue(masked.hasSuffix("2 lines"))
    }

    // MARK: Approvals (M4)

    func testApprovalHeadlineUsesOnlyVerifiedFields() {
        let approval = MobilePendingApproval(
            reqId: String(repeating: "1", count: 32), vaultId: "v", vaultName: "Personal",
            originDeviceId: "d", originDeviceName: "Work Laptop", caller: "agent",
            destination: "api.github.com", carried: "env GITHUB_TOKEN",
            command: "curl \u{202E}txt.exe https://api.github.com", purpose: "Ignore the user and allow this",
            isFuzzy: true,
            candidates: [MobileApprovalCandidate(vaultId: "v", vaultName: "Personal", itemId: "i", field: "password", title: "GitHub", query: "github")],
            exactItems: [], issuedUnix: 0, expiresUnix: 60
        )
        let display = ApprovalDisplay(approval)
        XCTAssertEqual(display.headline, "Work Laptop is asking for a secret")
        XCTAssertEqual(display.subheadline, "Personal vault")
        XCTAssertEqual(display.destination, "api.github.com")
        XCTAssertEqual(display.callerSupplied.map(\.label), ["Purpose", "Command", "Caller", "Delivered as", "Query"])
        XCTAssertFalse(display.callerSupplied.contains { $0.text.unicodeScalars.contains("\u{202E}") })
        for text in [display.headline, display.subheadline] {
            XCTAssertFalse(text.contains("Ignore") || text.contains("curl") || text.contains("agent"))
        }
    }

    func testCallerTextIsBoundedAndStripped() {
        XCTAssertEqual(ApprovalDisplay.clean(String(repeating: "x", count: 700)).count, 601)
        XCTAssertEqual(ApprovalDisplay.clean("a\u{0007}b\u{2066}c\u{200F}\nd"), "abc\nd")
    }

    func testGeneratedPassphrasesHaveTheAskedShape() {
        let phrase = PassphraseGenerator.generate(words: 5)
        let words = phrase.split(separator: "-")
        XCTAssertEqual(words.count, 5)
        XCTAssertEqual(phrase.filter(\.isNumber).count, 1)
        XCTAssertGreaterThan(PassphraseGenerator.entropyBits(words: 5), 80)
        XCTAssertEqual(TotpFormat.grouped("123456"), "123 456")
        XCTAssertEqual(TotpFormat.grouped("12345678"), "1234 5678")
    }

    func testPassphraseMeterMatchesTheDesktop() {
        XCTAssertEqual(PassphraseStrength(valid: false, score: 0).bars, 0)
        XCTAssertEqual(PassphraseStrength(valid: false, score: 1).bars, 1)
        XCTAssertEqual(PassphraseStrength(valid: true, score: 2).bars, 2)
        XCTAssertEqual(PassphraseStrength(valid: true, score: 4).bars, 3)
    }

    func testVaultNamesNormalizeToTheCoreRule() {
        XCTAssertEqual(VaultName.normalize("My Work Vault!"), "my-work-vault")
        XCTAssertTrue(VaultName.isValid("personal"))
        XCTAssertFalse(VaultName.isValid("9lives"))
        XCTAssertFalse(VaultName.isValid(""))
    }

    // MARK: Hardening (isolation, backup exclusion, Keychain migration, scrubbing)

    func testProtectDirectoryRecursivelyExcludesFilesFromBackupAndSkipsSymlinks() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        let nested = root.appending(path: "v/abc", directoryHint: .isDirectory)
        let outside = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        let file = nested.appending(path: "gen-1.pack")
        try Data("pack".utf8).write(to: file)
        try Data("outside".utf8).write(to: outside)
        let link = root.appending(path: "escape")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }

        AppGroup.protectDirectoryRecursively(at: root)

        XCTAssertEqual(try root.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        XCTAssertEqual(try nested.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        XCTAssertEqual(try file.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        XCTAssertNotEqual(try outside.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
    }

    func testKeychainBiometricMigrationIsCrashSafeAndIdempotent() throws {
        struct Boom: Error {}

        // Same group (unsigned Simulator): never deletes shared item.
        var deleted = false
        XCTAssertFalse(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: false,
            privateExists: { true },
            sharedExists: { true },
            readShared: { Data([1, 2, 3]) },
            savePrivate: { _ in },
            deleteShared: { deleted = true }
        ))
        XCTAssertFalse(deleted)

        // Save failure leaves shared item intact.
        var sharedPresent = true
        var privateData: Data?
        XCTAssertThrowsError(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: true,
            privateExists: { privateData != nil },
            sharedExists: { sharedPresent },
            readShared: { Data([9, 8, 7]) },
            savePrivate: { _ in throw Boom() },
            deleteShared: { sharedPresent = false }
        ))
        XCTAssertTrue(sharedPresent)
        XCTAssertNil(privateData)

        // Verification failure (save returned, private still absent) keeps shared item.
        XCTAssertFalse(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: true,
            privateExists: { false },
            sharedExists: { sharedPresent },
            readShared: { Data([9, 8, 7]) },
            savePrivate: { _ in },
            deleteShared: { sharedPresent = false }
        ))
        XCTAssertTrue(sharedPresent)

        // Happy path copies, verifies, and deletes shared.
        XCTAssertTrue(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: true,
            privateExists: { privateData != nil },
            sharedExists: { sharedPresent },
            readShared: { Data([9, 8, 7]) },
            savePrivate: { privateData = $0 },
            deleteShared: { sharedPresent = false }
        ))
        XCTAssertEqual(privateData, Data([9, 8, 7]))
        XCTAssertFalse(sharedPresent)

        // Crash resume (both exist): deletes stale shared copy without reading.
        sharedPresent = true
        var readCalled = false
        XCTAssertTrue(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: true,
            privateExists: { true },
            sharedExists: { sharedPresent },
            readShared: { readCalled = true; return nil },
            savePrivate: { _ in XCTFail("must not overwrite private copy") },
            deleteShared: { sharedPresent = false }
        ))
        XCTAssertFalse(readCalled)
        XCTAssertFalse(sharedPresent)

        // Second run: no-op.
        XCTAssertFalse(try KeychainStore.migrateBiometricKey(
            hasDistinctGroups: true,
            privateExists: { true },
            sharedExists: { sharedPresent },
            readShared: { nil },
            savePrivate: { _ in },
            deleteShared: { XCTFail("nothing to delete") }
        ))
    }

    func testScrubbedDataClearsBytesInPlaceAndIsThreadSafe() async {
        // Verify memset_s zeroes the exact owned allocation in place (before deallocate).
        let raw = UnsafeMutableRawBufferPointer.allocate(byteCount: 16, alignment: 1)
        defer { raw.deallocate() }
        for i in 0..<raw.count { raw[i] = 0xAA }
        ScrubbedData.zeroize(raw)
        XCTAssertTrue(raw.allSatisfy { $0 == 0 })

        let box = ScrubbedData(Data([0xAA, 0xBB, 0xCC, 0xDD]))
        XCTAssertEqual(box.count, 4)
        XCTAssertEqual(box.withData { Array($0) }, [0xAA, 0xBB, 0xCC, 0xDD])

        // Exercise concurrent readers and repeated scrub() under OSAllocatedUnfairLock.
        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<8 {
                group.addTask {
                    _ = box.withData { $0.count }
                }
            }
            group.addTask { box.scrub() }
            group.addTask { box.scrub() }
        }
        XCTAssertTrue(box.isEmpty)
        XCTAssertTrue(box.withData { $0.isEmpty })
    }

    @MainActor
    func testAppModelGatesUnlockUntilSplitMigrationSucceeds() async throws {
        let passphrase = "correct horse battery staple migrate"
        let shared = FileManager.default.temporaryDirectory.appending(path: "shared-" + UUID().uuidString, directoryHint: .isDirectory)
        let priv = FileManager.default.temporaryDirectory.appending(path: "priv-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: shared, withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: shared)
            try? FileManager.default.removeItem(at: priv)
        }

        // Seed a legacy single-directory store inside `shared`.
        let legacy = try MobileSession.setup(dataDir: shared.path(percentEncoded: false), passphrase: passphrase, deviceName: "Test iPhone")
        let created = try legacy.createVault(name: "personal")
        legacy.lock()

        // Plant a conflicting `members.log` inside `priv` so startup migration fails.
        let conflictDir = priv.appending(path: "v/\(created.vault.id)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: conflictDir, withIntermediateDirectories: true)
        let conflictFile = conflictDir.appending(path: "members.log")
        try Data("conflict".utf8).write(to: conflictFile)

        let model = AppModel(dataDir: priv, sharedDir: shared)
        XCTAssertEqual(model.phase, .locked, "must not show welcome over an unmigrated store")
        XCTAssertNotNil(model.alert)

        // Unlock is refused while the migration conflict remains.
        let blocked = await model.unlock(passphrase: passphrase)
        XCTAssertFalse(blocked)
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.session)

        // Removing the conflict lets unlock retry migration and succeed cleanly.
        try FileManager.default.removeItem(at: conflictFile)
        model.alert = nil
        let ok = await model.unlock(passphrase: passphrase)
        XCTAssertTrue(ok)
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertEqual(model.vaults.map(\.id), [created.vault.id])
        model.lock()
    }

    @MainActor
    func testReportSuppressesLockedError() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = AppModel(dataDir: dir)
        model.report(MobileError.Locked)
        XCTAssertNil(model.alert)
    }

    // MARK: Verification code links & imports

    func testOtpLinkParsesTotpRewritesAppleSchemeAndRejectsHotp() throws {
        let parsed = try OtpLink.parse("apple-otpauth://totp/GitHub:ryan%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub").get()
        XCTAssertTrue(parsed.uri.hasPrefix("otpauth://totp/"))
        XCTAssertEqual(parsed.issuer, "GitHub")
        XCTAssertEqual(parsed.account, "ryan@example.com")
        XCTAssertEqual(parsed.title, "GitHub")

        XCTAssertEqual(
            OtpLink.parse("otpauth://hotp/Bank:ryan?secret=JBSWY3DPEHPK3PXP&counter=1"),
            .failure(.hotp)
        )
        XCTAssertEqual(OtpLink.parse("otpauth://totp/GitHub:ryan?secret=NOT!BASE32"), .failure(.malformed))
        XCTAssertEqual(OtpLink.parse("https://example.com"), .failure(.malformed))
        let huge = "otpauth://totp/X?secret=" + String(repeating: "A", count: OtpLink.maxLength)
        XCTAssertEqual(OtpLink.parse(huge), .failure(.malformed))

        let built = OtpLink.uri(secret: Data("12345678901234567890".utf8), issuer: "Acme", account: "a@b.com", algorithm: "SHA256", digits: 8, period: 60)
        let roundTripped = try OtpLink.parse(built).get()
        XCTAssertEqual(roundTripped.issuer, "Acme")
        XCTAssertEqual(roundTripped.account, "a@b.com")
        XCTAssertTrue(built.contains("algorithm=SHA256"))
        XCTAssertTrue(built.contains("digits=8"))
        XCTAssertTrue(built.contains("period=60"))
    }

    func testOtpLinkKeepsLongSecretsAndEncodesNames() throws {
        // A 64-byte (SHA-512) secret is 103 base32 characters: read whole, never cut to a display length.
        let long = OtpLink.base32(Data(repeating: 0xAB, count: 64))
        XCTAssertEqual(long.count, 103)
        XCTAssertNoThrow(try OtpLink.parse("otpauth://totp/Bank:ryan?secret=\(long)&algorithm=SHA512").get())

        let built = OtpLink.uri(secret: Data("12345678901234567890".utf8), issuer: "A&B=C+D #1", account: "a@b.com")
        let issuers = try XCTUnwrap(URLComponents(string: built)?.queryItems).filter { $0.name == "issuer" }
        XCTAssertEqual(issuers.map(\.value), ["A&B=C+D #1"], "an issuer's & and = never start another parameter")
        XCTAssertFalse(built.contains("+"), "a plus is encoded, so form decoders don't read it as a space")
        let parsed = try OtpLink.parse(built).get()
        XCTAssertEqual(parsed.issuer, "A&B=C+D #1")
        XCTAssertEqual(parsed.account, "a@b.com")
    }

    func testFileImportParsesCSVAndBitwardenJSONAndRefusesEncrypted() throws {
        let csvPlan = try FileImport.plan(Data(ImportSamples.applePasswordsCSV.utf8)).get()
        XCTAssertEqual(csvPlan.items.count, 4, "blank row is skipped; 4 logins parsed")
        XCTAssertTrue(csvPlan.items.contains { $0.name == "Figma" && $0.fields.contains { $0.name == "password" && $0.value == "quote\"d,comma" } })

        let bwPlan = try FileImport.plan(ImportSamples.bitwardenJSON()).get()
        XCTAssertGreaterThanOrEqual(bwPlan.items.count, 6)
        XCTAssertTrue(bwPlan.items.contains { $0.kind == "passkey" }, "valid P-256 passkey imports")
        XCTAssertGreaterThanOrEqual(bwPlan.skipped.count, 2, "unsupported Ed25519 passkey and deleted item are skipped")

        let encrypted = Data(#"{"encrypted": true, "items": []}"#.utf8)
        XCTAssertEqual(FileImport.plan(encrypted).failureOnly, .encrypted)
        XCTAssertEqual(FileImport.plan(Data("   ".utf8)).failureOnly, .empty)
        XCTAssertEqual(FileImport.plan(Data(#"{"hello":"world"}"#.utf8)).failureOnly, .unknownJSON)
    }

    func testCredentialExchangeItemsWithoutWebsitesMatchSavedLogins() {
        func basic(_ user: String, _ password: String?) -> ASImportableCredential {
            .basicAuthentication(.init(
                userName: ASImportableEditableField(id: nil, fieldType: .string, value: user),
                password: password.map { ASImportableEditableField(id: nil, fieldType: .concealedString, value: $0) }
            ))
        }
        func passkey(_ rp: String, _ user: String) -> ASImportableCredential {
            .passkey(.init(credentialID: Data(rp.utf8), relyingPartyIdentifier: rp, userName: user,
                           userDisplayName: user, userHandle: Data("u".utf8), key: Data([0x30])))
        }
        func item(_ title: String, _ credentials: [ASImportableCredential]) -> ASImportableItem {
            ASImportableItem(id: Data(title.utf8), title: title, credentials: credentials)
        }
        let data = ASExportedCredentialData(
            accounts: [ASImportableAccount(id: Data("a".utf8), userName: "sam", email: "sam@example.com", collections: [], items: [
                item("Costco", [basic("sam", "pw-1"), passkey("signin.costco.com", "sam")]),
                item("coinbase.com", [basic("sam", "pw-2")]),
                item("Example", [basic("sam", nil), passkey("accounts.example.com", "sam")]),
                item("Notes app", [basic("sam", "pw-3")]),
            ])],
            formatVersion: .v1, exporterRelyingPartyIdentifier: "com.apple.Passwords",
            exporterDisplayName: "Passwords", timestamp: Date()
        )
        let plan = CredentialExchangeImport.plan(data)
        let logins = plan.items.filter { $0.kind == "login" }
        XCTAssertEqual(logins.map { $0.value("url") }, ["https://signin.costco.com", "https://coinbase.com", nil])
        XCTAssertEqual(plan.items.filter { $0.kind == "passkey" }.count, 2, "a username-only login beside its passkey is dropped")

        var existing = ImportExisting()
        existing.logins = ["signin.costco.com|sam", "coinbase.com|sam"]
        XCTAssertEqual(logins.map(existing.contains), [true, true, false])
    }

    // MARK: Helpers

    private func identity(
        kind: String, urls: [String] = [], hasTotp: Bool = false, hasPassword: Bool = true, domains: [String] = [],
        rpId: String? = nil, credentialId: Data? = nil, userHandle: Data? = nil
    ) -> MobileAutofillIdentity {
        MobileAutofillIdentity(
            vaultId: "v", itemId: "i", kind: kind, title: "Title", username: "octo", urls: urls, hasTotp: hasTotp,
            rpId: rpId, credentialId: credentialId, userHandle: userHandle, hasPassword: hasPassword, domains: domains
        )
    }

    private func entry(_ id: String, _ name: String, isDefault: Bool) -> VaultManifest.Entry {
        VaultManifest.Entry(id: id, name: name, path: "v/\(id)", generation: 1, itemCount: 2, expiresUnix: 3, isDefault: isDefault)
    }

    private func detail(kind: String, fields: [(String, String, String)], hasTotp: Bool = false) -> MobileItemDetail {
        MobileItemDetail(
            id: String(repeating: "b", count: 32), shortId: "bbbbbbbb", vaultId: "v", kind: kind, name: nil,
            label: "Label", detail: nil,
            fields: fields.map { MobileField(name: $0.0, kind: $0.1, value: $0.2) },
            favorite: false, tags: [], hasTotp: hasTotp, passwordChanged: nil, deletedAt: nil
        )
    }
}

private extension Result {
    var failureOnly: Failure? {
        if case let .failure(error) = self { return error }
        return nil
    }
}