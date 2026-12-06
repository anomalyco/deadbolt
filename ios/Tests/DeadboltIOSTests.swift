import AuthenticationServices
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
        let url = dir.appending(path: "vaults.json")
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
            CredentialRecord(itemId: id, kind: .password(site: "https://github.com/login", user: "octo")),
            CredentialRecord(itemId: id, kind: .passkey(rpId: "example.com", userName: "octo", credentialId: Data([1, 2, 3]), userHandle: Data([9]))),
            CredentialRecord(itemId: id, kind: .oneTimeCode(site: "github.com", label: "octo")),
            CredentialRecord(itemId: id, kind: .password(site: "not a url", user: "x")),
            CredentialRecord(itemId: id, kind: .password(site: "https://example.com", user: "")),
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

    func testRustIdentitiesMapToRecords() {
        let login = MobileAutofillIdentity(
            vaultId: "v", itemId: "i1", kind: "login", title: "GitHub", username: "octo",
            urls: ["https://github.com", "https://gist.github.com"], hasTotp: true,
            rpId: nil, credentialId: nil, userHandle: nil
        )
        XCTAssertEqual(AutoFillPublisher.records(for: login).map(\.kind), [
            .password(site: "https://github.com", user: "octo"),
            .oneTimeCode(site: "https://github.com", label: "octo"),
            .password(site: "https://gist.github.com", user: "octo"),
            .oneTimeCode(site: "https://gist.github.com", label: "octo"),
        ])
        let passkey = MobileAutofillIdentity(
            vaultId: "v", itemId: "i2", kind: "passkey", title: "example.com", username: "octo",
            urls: [], hasTotp: false, rpId: "example.com", credentialId: Data([1, 2, 3]), userHandle: Data([9])
        )
        XCTAssertEqual(AutoFillPublisher.records(for: passkey).map(\.kind), [
            .passkey(rpId: "example.com", userName: "octo", credentialId: Data([1, 2, 3]), userHandle: Data([9])),
        ])
        var invalid = passkey
        invalid.rpId = nil
        XCTAssertTrue(AutoFillPublisher.records(for: invalid).isEmpty)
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
        XCTAssertEqual(display.headline, "Work Laptop is asking")
        XCTAssertEqual(display.subheadline, "for a secret in Personal")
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

    func testVaultNamesNormalizeToTheCoreRule() {
        XCTAssertEqual(VaultName.normalize("My Work Vault!"), "my-work-vault")
        XCTAssertTrue(VaultName.isValid("personal"))
        XCTAssertFalse(VaultName.isValid("9lives"))
        XCTAssertFalse(VaultName.isValid(""))
    }

    // MARK: Helpers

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