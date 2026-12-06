import CryptoKit
import Foundation

/// WebAuthn assertions for synced passkeys, by the rules the desktop signs
/// with (docs/autofill.md, "Passkeys"): ES256, sign counter 0, and the
/// `UP`, `UV`, `BE` and `BS` flags. `UV` is honest: the extension signs
/// only after a Face ID or Touch ID match.
enum Passkey {
    /// `UP | UV | BE | BS`.
    static let flags: UInt8 = 0x01 | 0x04 | 0x08 | 0x10

    struct Assertion {
        let authenticatorData: Data
        let signature: Data
        let credentialID: Data
        let userHandle: Data
    }

    enum Failure: LocalizedError {
        case notAPasskey
        case badKey

        var errorDescription: String? {
            switch self {
            case .notAPasskey: return "This item has no passkey."
            case .badKey: return "This passkey's key doesn't read as a P-256 key."
            }
        }
    }

    /// `SHA-256(rpId) || flags || counter 0`.
    static func authenticatorData(rpID: String) -> Data {
        var data = Data(SHA256.hash(data: Data(rpID.utf8)))
        data.append(flags)
        data.append(contentsOf: [0, 0, 0, 0])
        return data
    }

    /// Signs `authenticatorData || clientDataHash` with the item's key.
    static func assert(secret: ViewerSecret, rpID: String, clientDataHash: Data) throws -> Assertion {
        try assertion(
            pkcs8: secret.passkeyPrivateKey(),
            credentialID: secret.passkeyCredentialId(),
            userHandle: secret.passkeyUserHandle(),
            rpID: rpID,
            clientDataHash: clientDataHash
        )
    }

    /// The assertion from a passkey item's base64url fields.
    static func assertion(
        pkcs8: String?, credentialID: String?, userHandle: String?, rpID: String, clientDataHash: Data
    ) throws -> Assertion {
        guard let pkcs8 = pkcs8.flatMap(Base64URL.decode),
              let credentialID = credentialID.flatMap(Base64URL.decode)
        else { throw Failure.notAPasskey }
        let key: P256.Signing.PrivateKey
        do {
            key = try P256.Signing.PrivateKey(derRepresentation: pkcs8)
        } catch {
            throw Failure.badKey
        }
        let authData = authenticatorData(rpID: rpID)
        let signature = try key.signature(for: authData + clientDataHash)
        return Assertion(
            authenticatorData: authData,
            signature: signature.derRepresentation,
            credentialID: credentialID,
            userHandle: userHandle.flatMap(Base64URL.decode) ?? Data()
        )
    }
}

enum Base64URL {
    static func decode(_ text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 = base64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
