import AuthenticationServices
import CryptoKit
import Foundation
import os

/// One secret-free AutoFill identity: what iOS shows in the QuickType bar
/// before the user picks it. Never a password, private key or code.
struct CredentialRecord: Codable, Equatable, Sendable {
    enum Kind: Codable, Equatable, Sendable {
        /// \`host\` is a bare domain from Rust's \`login_domains\`.
        case password(host: String, user: String)
        case passkey(rpId: String, userName: String, credentialId: Data, userHandle: Data)
        case oneTimeCode(host: String, label: String)
    }

    /// The item's 32-hex-digit id: the identity's record identifier.
    var itemId: String
    var kind: Kind
}

/// Publishes Deadbolt's identities to \`ASCredentialIdentityStore\` after each
/// repack, so iOS can suggest a login before the extension ever runs.
enum CredentialStoreSync {
    static func identities(for records: [CredentialRecord]) -> [any ASCredentialIdentity] {
        records.compactMap { record -> (any ASCredentialIdentity)? in
            switch record.kind {
            case let .password(host, user):
                guard !host.isEmpty, !user.isEmpty else { return nil }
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
            case let .oneTimeCode(host, label):
                guard #available(iOS 18.0, *), !host.isEmpty else { return nil }
                return ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                    label: label,
                    recordIdentifier: record.itemId
                )
            }
        }
    }

    /// SHA-256 over the records, in order: equal digests, equal identity sets.
    static func digest(_ records: [CredentialRecord]) -> SHA256.Digest {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return SHA256.hash(data: (try? encoder.encode(records)) ?? Data())
    }

    /// The digest of what iOS last accepted in this launch, so an unchanged
    /// set skips the replace (the macOS app's \`syncIfNeeded\`, #382). Memory
    /// only: the first sync after a launch always republishes.
    private static let published = OSAllocatedUnfairLock<SHA256.Digest?>(initialState: nil)

    /// Replaces every identity iOS holds for Deadbolt when they changed. A
    /// no-op until the user turns Deadbolt on in Settings › General ›
    /// AutoFill & Passwords.
    static func publish(_ records: [CredentialRecord]) async throws {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else {
            // Turning AutoFill off clears iOS's copy; republish when it's back.
            published.withLock { $0 = nil }
            return
        }
        let digest = digest(records)
        guard published.withLock({ $0 }) != digest else { return }
        try await store.replaceCredentialIdentities(identities(for: records))
        published.withLock { $0 = digest }
    }

    static func isEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }
}