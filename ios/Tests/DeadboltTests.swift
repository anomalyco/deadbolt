import CryptoKit
import XCTest

@testable import Deadbolt

final class PasskeyTests: XCTestCase {
    func testAssertionVerifiesUnderThePasskeysPublicKey() throws {
        let key = P256.Signing.PrivateKey()
        // The desktop stores PKCS#8, base64url.
        let pkcs8 = Base64URL.encode(key.derRepresentation)
        let hash = Data(SHA256.hash(data: Data("clientDataJSON".utf8)))
        let assertion = try Passkey.assertion(
            pkcs8: pkcs8, credentialID: Base64URL.encode(Data([1, 2, 3])), userHandle: "dXNlcg",
            rpID: "example.com", clientDataHash: hash
        )
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: assertion.authenticatorData + hash))
        XCTAssertEqual(assertion.credentialID, Data([1, 2, 3]))
        XCTAssertEqual(assertion.userHandle, Data("user".utf8))

        let auth = assertion.authenticatorData
        XCTAssertEqual(auth.count, 37)
        XCTAssertEqual(auth.prefix(32), Data(SHA256.hash(data: Data("example.com".utf8))))
        // UP, UV, BE and BS; sign counter 0.
        XCTAssertEqual(auth[32], 0x1D)
        XCTAssertEqual(auth.suffix(4), Data([0, 0, 0, 0]))
    }

    func testAKeyThatIsNotP256IsRefused() {
        XCTAssertThrowsError(try Passkey.assertion(
            pkcs8: Base64URL.encode(Data("not a key".utf8)), credentialID: "AQ", userHandle: nil,
            rpID: "example.com", clientDataHash: Data(count: 32)
        ))
    }

    func testBase64URLRoundTripsWithoutPadding() {
        for count in 0..<8 {
            let data = Data((0..<count).map { UInt8(($0 * 37 + 250) & 0xff) })
            let text = Base64URL.encode(data)
            XCTAssertFalse(text.contains("=") || text.contains("+") || text.contains("/"))
            XCTAssertEqual(Base64URL.decode(text), data)
        }
        XCTAssertNil(Base64URL.decode("not base64!"))
    }
}

@MainActor
final class ListTests: XCTestCase {
    private func entry(_ title: String, user: String?, urls: [String] = [], rp: String? = nil) -> Entry {
        Entry(
            vault: VaultRecord(id: "v", label: "personal", generation: 1, itemCount: 1, expiresUnix: 0, importedUnix: 0),
            hit: ViewerHit(
                itemId: title, title: title, username: user, urls: urls, passkeyRpId: rp,
                passkeyCredentialId: nil, passkeyUserHandle: nil, hasPassword: rp == nil, hasTotp: false
            )
        )
    }

    func testSearchMatchesEveryWordAcrossTitleUserAndSites() {
        let github = entry("GitHub", user: "sam", urls: ["https://github.com/login"])
        XCTAssertTrue(github.matches(""))
        XCTAssertTrue(github.matches("git"))
        XCTAssertTrue(github.matches("SAM github"))
        XCTAssertTrue(github.matches("github.com"))
        XCTAssertFalse(github.matches("sam gitlab"))
        let passkey = entry("Example", user: nil, rp: "example.com")
        XCTAssertTrue(passkey.matches("example.com"))
        XCTAssertTrue(passkey.isPasskey)
    }

    func testCodesAreGroupedAsAuthenticatorsShowThem() {
        XCTAssertEqual(TotpRow.grouped("123456"), "123 456")
        XCTAssertEqual(TotpRow.grouped("12345678"), "1234 5678")
        XCTAssertEqual(TotpRow.grouped("1234567"), "1234567")
    }

    func testRecordIdentifiersReadBack() {
        let id = Identities.recordID(vault: "ab", item: "cd")
        XCTAssertEqual(Identities.parse(id)?.vault, "ab")
        XCTAssertEqual(Identities.parse(id)?.item, "cd")
        XCTAssertNil(Identities.parse("nocolon"))
        XCTAssertNil(Identities.parse(nil))
    }
}
