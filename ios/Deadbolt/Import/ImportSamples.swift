#if DEBUG
import AuthenticationServices
import CryptoKit
import Foundation

/// Demo routes only: small exports that exercise every part of the import
/// review (kinds, a duplicate of the demo vault's GitHub login, a valid and
/// an unsupported passkey, things left out). Keys are made fresh each run.
enum ImportSamples {
    static let applePasswordsCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    GitHub,https://github.com,ryan@example.com,vX9!qLm2#Tz7pRw4,,
    Linear,https://linear.app,ryan@example.com,cobalt-orbit-glider-42,,otpauth://totp/Linear:ryan@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Linear
    Figma,https://www.figma.com,ryan@example.com,"quote""d,comma",Team plan,
    Vercel,https://vercel.com,ryan,hunter2-hunter2,,
    ,,,,,
    """

    static func bitwardenJSON() -> Data {
        let key = ImportText.base64URL(P256.Signing.PrivateKey().derRepresentation)
        let json = """
        {
          "encrypted": false,
          "folders": [{ "id": "f1", "name": "Work" }],
          "items": [
            { "type": 1, "name": "GitHub", "favorite": true, "folderId": "f1",
              "login": { "username": "ryan@example.com", "password": "vX9!qLm2#Tz7pRw4",
                         "uris": [{ "uri": "https://github.com", "match": null }] } },
            { "type": 1, "name": "Linear", "folderId": "f1",
              "login": { "username": "ryan@example.com", "password": "cobalt-orbit-glider-42",
                         "totp": "otpauth://totp/Linear:ryan?secret=JBSWY3DPEHPK3PXP&issuer=Linear",
                         "uris": [{ "uri": "https://linear.app" }] },
              "fields": [{ "name": "Recovery email", "value": "backup@example.com", "type": 0 },
                         { "name": "Login", "value": null, "type": 3, "linkedId": 100 }] },
            { "type": 1, "name": "Stripe",
              "login": { "username": "ryan@example.com", "password": "orbit-zest-99",
                         "uris": [{ "uri": "https://dashboard.stripe.com" }],
                         "fido2Credentials": [
                           { "credentialId": "b64.c3RyaXBlLWNyZWRlbnRpYWw", "keyType": "public-key", "keyAlgorithm": "ECDSA",
                             "keyCurve": "P-256", "keyValue": "\(key)", "rpId": "stripe.com", "userHandle": "dXNlci0x",
                             "userName": "ryan@example.com", "creationDate": "2026-05-01T10:00:00.000Z" },
                           { "credentialId": "b64.b2xkLWtleQ", "keyType": "public-key", "keyAlgorithm": "EdDSA",
                             "keyCurve": "Ed25519", "keyValue": "AAAA", "rpId": "stripe.com", "userHandle": "dXNlci0x" }
                         ] } },
            { "type": 2, "name": "Door codes", "notes": "Front 4821\\nGarage 7730", "secureNote": { "type": 0 } },
            { "type": 3, "name": "Visa", "card": { "cardholderName": "Ryan Example", "brand": "Visa",
              "number": "4111 1111 1111 1111", "expMonth": "8", "expYear": "2030", "code": "123" } },
            { "type": 4, "name": "Work", "identity": { "firstName": "Ryan", "lastName": "Example",
              "email": "ryan@example.com", "company": "Anomaly", "city": "San Francisco" } },
            { "type": 1, "name": "Old forum", "deletedDate": "2026-01-01T00:00:00.000Z",
              "login": { "username": "ryan", "password": "letmein" } }
          ]
        }
        """
        return Data(json.utf8)
    }

    static func credentialExchange() -> ASExportedCredentialData {
        func field(_ value: String, _ type: ASImportableEditableField.FieldType = .string) -> ASImportableEditableField {
            ASImportableEditableField(id: nil, fieldType: type, value: value)
        }
        func id(_ text: String) -> Data { Data(text.utf8) }
        let key = P256.Signing.PrivateKey().derRepresentation
        let items = [
            ASImportableItem(
                id: id("github"), title: "GitHub", favorite: true,
                scope: ASImportableCredentialScope(urls: [URL(string: "https://github.com")!]),
                credentials: [
                    .basicAuthentication(.init(userName: field("ryan@example.com"), password: field("vX9!qLm2#Tz7pRw4", .concealedString))),
                ]
            ),
            ASImportableItem(
                id: id("notion"), title: "Notion",
                scope: ASImportableCredentialScope(urls: [URL(string: "https://www.notion.so")!]),
                credentials: [
                    .basicAuthentication(.init(userName: field("ryan@example.com"), password: field("paper-lantern-81", .concealedString))),
                    .totp(.init(secret: Data("12345678901234567890".utf8), period: 30, digits: 6,
                                userName: "ryan@example.com", algorithm: .sha1, issuer: "Notion")),
                    .note(.init(content: field("Workspace: anomaly"))),
                ]
            ),
            ASImportableItem(
                id: id("passkey"), title: "Figma",
                credentials: [
                    .passkey(.init(credentialID: Data("figma-credential".utf8), relyingPartyIdentifier: "figma.com",
                                   userName: "ryan@example.com", userDisplayName: "Ryan", userHandle: Data("user-7".utf8), key: key)),
                ]
            ),
            ASImportableItem(
                id: id("passkey-rsa"), title: "Old bank",
                credentials: [
                    .passkey(.init(credentialID: Data("bank".utf8), relyingPartyIdentifier: "bank.example",
                                   userName: "ryan", userDisplayName: "Ryan", userHandle: Data("u".utf8), key: Data([0x30, 0x00]))),
                ]
            ),
            ASImportableItem(
                id: id("wifi"), title: "Home Wi-Fi",
                credentials: [
                    .wifi(.init(ssid: field("Pinecone"), networkSecurityType: field("wpa3-personal", .wifiNetworkSecurityType),
                                passphrase: field("woodstove-42", .concealedString))),
                ]
            ),
            ASImportableItem(
                id: id("card"), title: "Amex",
                credentials: [
                    .creditCard(.init(number: field("378282246310005"), fullName: field("Ryan Example"), cardType: field("American Express"),
                                      verificationNumber: field("1234", .concealedString), pin: nil,
                                      expiryDate: field("2029-08", .yearMonth), validFrom: nil)),
                ]
            ),
            ASImportableItem(
                id: id("ssh"), title: "Deploy key",
                credentials: [
                    .sshKey(.init(keyType: "ecdsa-sha2-nistp256", privateKey: P256.Signing.PrivateKey().derRepresentation,
                                  keyComment: "deploy@ci", creationDate: nil, expiryDate: nil, keyGenerationSource: nil)),
                ]
            ),
            ASImportableItem(
                id: id("generated"), title: "apple.com",
                credentials: [.generatedPassword(.init(password: "abcd-efgh-ijkl"))]
            ),
        ]
        let account = ASImportableAccount(
            id: id("account"), userName: "ryan", email: "ryan@example.com",
            collections: [ASImportableCollection(
                id: id("work"), created: nil, lastModified: nil, title: "Work",
                items: [ASImportableLinkedItem(item: id("notion")), ASImportableLinkedItem(item: id("ssh"))]
            )],
            items: items
        )
        return ASExportedCredentialData(
            accounts: [account], formatVersion: .v1, exporterRelyingPartyIdentifier: "com.apple.Passwords",
            exporterDisplayName: "Passwords", timestamp: Date()
        )
    }
}
#endif