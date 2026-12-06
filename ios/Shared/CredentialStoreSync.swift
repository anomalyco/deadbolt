import AuthenticationServices
import Foundation

/// One secret-free AutoFill identity: what iOS shows in the QuickType bar
/// before the user picks it. Never a password, private key or code.
struct CredentialRecord: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case password(site: String, user: String)
        case passkey(rpId: String, userName: String, credentialId: Data, userHandle: Data)
        case oneTimeCode(site: String, label: String)
    }

    /// The item's 32-hex-digit id: the identity's record identifier.
    var itemId: String
    var kind: Kind
}

/// Publishes Deadbolt's identities to `ASCredentialIdentityStore` after each
/// repack, so iOS can suggest a login before the extension ever runs.
enum CredentialStoreSync {
    /// `https://github.com/login` → `github.com`; a bare host stays itself.
    static func serviceHost(_ site: String) -> String? {
        let trimmed = site.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard let host = URLComponents(string: candidate)?.host?.lowercased(), host.contains(".") else {
            return nil
        }
        return host
    }

    static func identities(for records: [CredentialRecord]) -> [any ASCredentialIdentity] {
        records.compactMap { record -> (any ASCredentialIdentity)? in
            switch record.kind {
            case let .password(site, user):
                guard let host = serviceHost(site), !user.isEmpty else { return nil }
                return ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                    user: user,
                    recordIdentifier: record.itemId
                )
            case let .passkey(rpId, userName, credentialId, userHandle):
                guard !rpId.isEmpty, !credentialId.isEmpty, !userHandle.isEmpty else { return nil }
                return ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId,
                    userName: userName,
                    credentialID: credentialId,
                    userHandle: userHandle,
                    recordIdentifier: record.itemId
                )
            case let .oneTimeCode(site, label):
                guard #available(iOS 18.0, *), let host = serviceHost(site) else { return nil }
                return ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                    label: label,
                    recordIdentifier: record.itemId
                )
            }
        }
    }

    /// Replaces every identity iOS holds for Deadbolt. A no-op until the user
    /// turns Deadbolt on in Settings › General › AutoFill & Passwords.
    static func publish(_ records: [CredentialRecord]) async throws {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        try await store.replaceCredentialIdentities(identities(for: records))
    }

    static func isEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }

    static func clear() async throws {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        try await store.removeAllCredentialIdentities()
    }
}

/// Base64url (no padding), as Deadbolt stores WebAuthn credential ids and
/// user handles.
enum Base64URL {
    static func decode(_ text: String) -> Data? {
        var base64 = text.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "=", with: "")
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        return Data(base64Encoded: base64)
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}