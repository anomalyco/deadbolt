import AuthenticationServices
import Foundation
import Observation

/// What iOS asked the extension for.
enum AutoFillRequest: Sendable {
    /// The user opened the list from the QuickType bar or a password field.
    case passwords(sites: [String])
    /// A WebAuthn sign-in: passkeys for `rpId` (and passwords for the site).
    case passkeys(rpId: String, clientDataHash: Data, allowed: [Data], sites: [String])
    case oneTimeCodes(sites: [String])
    /// The user picked one of Deadbolt's identities in the QuickType bar.
    case identity(itemId: String, kind: IdentityKind)
    /// A site wants to create a passkey.
    case registration(OutboxPasskeyRequest)

    enum IdentityKind: Sendable {
        case password
        case passkey(rpId: String, clientDataHash: Data)
        case oneTimeCode
    }
}

/// How the extension finishes.
enum AutoFillResult {
    case password(ASPasswordCredential)
    case assertion(ASPasskeyAssertionCredential)
    case registration(ASPasskeyRegistrationCredential)
    case oneTimeCode(String)
    case cancel(ASExtensionError.Code)
}

/// One login or passkey hit, in one vault.
struct AutoFillEntry: Identifiable, Hashable, Sendable {
    let vaultId: String
    let hit: ViewerHit
    var id: String { vaultId + "/" + hit.itemId }
    var isPasskey: Bool { hit.passkeyRpId != nil }
}

/// The extension's model. Every request starts locked: one fresh Face ID
/// check releases the vaults' `ViewerKeyBundle`s from the Keychain, and the core
/// does the rest (no KDF, no network, and passkey keys never reach Swift).
/// Every the core call runs off the main actor; `finish` completes the request
/// once, whichever call gets there first.
@MainActor
@Observable
final class AutoFillModel {
    enum Phase: Equatable {
        case locked, unlocking, ready, unavailable(String)
    }

    let request: AutoFillRequest
    let complete: (AutoFillResult) -> Void
    private(set) var phase = Phase.locked
    private(set) var isCompleting = false
    /// A fill or a passkey save is running in the background.
    private(set) var isWorking = false
    private(set) var suggested: [AutoFillEntry] = []
    private(set) var everything: [AutoFillEntry] = []
    private(set) var vaults: [VaultManifest.Entry] = []
    var query = ""
    var registrationVaultId: String?
    private var handles: [String: ViewerHandle] = [:]

    init(request: AutoFillRequest, complete: @escaping (AutoFillResult) -> Void) {
        self.request = request
        self.complete = complete
    }

    var results: [AutoFillEntry] {
        let terms = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !terms.isEmpty else { return everything }
        return everything.filter { entry in
            let haystack = ([entry.hit.title, entry.hit.username ?? "", entry.hit.passkeyRpId ?? ""] + entry.hit.urls)
                .joined(separator: " ").lowercased()
            return terms.allSatisfy { haystack.contains($0) }
        }
    }

    /// Saving a passkey writes to the vault's outbox: once it has started,
    /// Cancel waits for it, so the site never misses a passkey that was saved.
    var canCancel: Bool {
        guard case .registration = request else { return !isCompleting }
        return !isCompleting && !isWorking
    }

    func vaultName(_ id: String) -> String { vaults.first { $0.id == id }?.name ?? String(localized: "Vault") }

    // MARK: - Unlock

    func unlock() async {
        guard phase == .locked, !isCompleting else { return }
        phase = .unlocking
        let opened: OpenedAutoFillVaults
        do {
            opened = try await AutoFillVaultLoader.unlock(reason: reason)
        } catch {
            switch error {
            case .cancelled:
                phase = .locked
                finish(.cancel(.userCanceled))
            case .notInteractive:
                phase = .locked
            case .unavailable(let message):
                clearSensitiveState()
                phase = .unavailable(message)
            }
            return
        }
        guard !isCompleting else { return }
        vaults = opened.vaults
        handles = opened.handles
        registrationVaultId = opened.defaultVaultId
        let request = self.request
        do {
            let prepared = try await AutoFillVaultLoader.background { try Self.prepare(request, opened: opened) }
            guard !isCompleting else { return }
            switch prepared {
            case .excluded:
                return finish(.cancel(.matchedExcludedCredential))
            case let .lists(suggested, everything):
                self.suggested = suggested
                self.everything = everything
                phase = .ready
            case let .direct(entry):
                phase = .ready
                // A QuickType pick needs no list: fill that item as soon as Face ID passes.
                guard let entry else { return finish(.cancel(.credentialIdentityNotFound)) }
                fill(entry)
            }
        } catch {
            guard !isCompleting else { return }
            clearSensitiveState()
            phase = .unavailable(Self.describe(error))
        }
    }

    private var reason: String {
        switch request {
        case .registration(let req): String(localized: "Save a passkey for \(req.rpId)")
        case .passkeys(let rpId, _, _, _): String(localized: "Sign in to \(rpId)")
        default: String(localized: "Fill from Deadbolt")
        }
    }

    /// What the request needs once the packs are open, worked out off the
    /// main actor.
    private enum Prepared: Sendable {
        /// The site already has one of these passkeys: registering must stop.
        case excluded
        case lists(suggested: [AutoFillEntry], everything: [AutoFillEntry])
        /// A QuickType pick: its item, if it's still in a vault.
        case direct(AutoFillEntry?)
    }

    nonisolated private static func prepare(_ request: AutoFillRequest, opened: OpenedAutoFillVaults) throws -> Prepared {
        let handles = opened.handles
        func each(_ body: (ViewerHandle) throws -> [ViewerHit]) throws -> [AutoFillEntry] {
            try opened.vaults.flatMap { vault in
                try handles[vault.id].map { try body($0).map { AutoFillEntry(vaultId: vault.id, hit: $0) } } ?? []
            }
        }
        /// One site iOS names that the core won't look up (`http://` off
        /// localhost, not a URL) yields nothing rather than failing the list.
        func site(_ sites: [String]) throws -> [AutoFillEntry] {
            try each { handle in
                try sites.flatMap { site -> [ViewerHit] in
                    do {
                        return try handle.lookupSite(query: site)
                    } catch ViewerError.InvalidInput {
                        return []
                    }
                }
            }
        }
        func unique(_ entries: [AutoFillEntry]) -> [AutoFillEntry] {
            var seen = Set<String>()
            return entries.filter { seen.insert($0.id).inserted }
        }
        switch request {
        case .passwords(let sites):
            return .lists(
                suggested: unique(try site(sites).filter(\.hit.hasPassword)),
                everything: try each { try $0.list() }.filter(\.hit.hasPassword)
            )
        case let .passkeys(rpId, _, allowed, sites):
            let passkeys = try each { try $0.lookupRp(rpId: rpId) }.filter { entry in
                allowed.isEmpty || entry.hit.passkeyCredentialId.map(allowed.contains) == true
            }
            return .lists(
                suggested: unique(passkeys + (try site(sites).filter(\.hit.hasPassword))),
                everything: unique(passkeys + (try each { try $0.list() }.filter(\.hit.hasPassword)))
            )
        case .oneTimeCodes(let sites):
            return .lists(
                suggested: unique(try site(sites).filter(\.hit.hasTotp)),
                everything: try each { try $0.list() }.filter(\.hit.hasTotp)
            )
        case let .identity(itemId, _):
            for vault in opened.vaults {
                if let hit = try handles[vault.id]?.lookupItem(itemId: itemId) {
                    return .direct(AutoFillEntry(vaultId: vault.id, hit: hit))
                }
            }
            return .direct(nil)
        case .registration(let req):
            // WebAuthn's excludeCredentials: the site already has one of
            // these passkeys, in any vault, so registering another must stop.
            let excluded = Set(req.excludeCredentials)
            guard !excluded.isEmpty else { return .lists(suggested: [], everything: []) }
            for handle in handles.values {
                if try handle.lookupRp(rpId: req.rpId).contains(where: { $0.passkeyCredentialId.map(excluded.contains) == true }) {
                    return .excluded
                }
            }
            return .lists(suggested: [], everything: [])
        }
    }

    // MARK: - Fills

    func choose(_ entry: AutoFillEntry) {
        fill(entry)
    }

    /// What a fill hands back from the core: values only, made into the
    /// system's credential types on the main actor.
    private enum Filled: Sendable {
        case password(user: String, password: String)
        case assertion(ViewerPasskeyAssertion, rpId: String, clientDataHash: Data)
        case code(String)
    }

    private func fill(_ entry: AutoFillEntry) {
        guard !isCompleting, !isWorking, let handle = handles[entry.vaultId] else { return }
        let request = self.request
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let filled = try await AutoFillVaultLoader.background { try Self.fill(entry, request: request, handle: handle) }
                switch filled {
                case let .password(user, password):
                    finish(.password(ASPasswordCredential(user: user, password: password)))
                case let .assertion(assertion, rpId, hash):
                    finish(.assertion(ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle, relyingParty: rpId, signature: assertion.signature,
                        clientDataHash: hash, authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialId
                    )))
                case let .code(code):
                    finish(.oneTimeCode(code))
                }
            } catch {
                guard !isCompleting else { return }
                clearSensitiveState()
                phase = .unavailable(Self.describe(error))
            }
        }
    }

    nonisolated private static var nowMs: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    /// The password, the code, or a passkey signature, by what was asked.
    /// The core signs the client data hash with the passkey's private key; Swift
    /// only ever sees the signature and authenticator data. the core also queues
    /// the use (`TouchUsed`), which confirms the passkey when the app merges
    /// it: its `unconfirmed` and `rp-unknown` flags clear.
    nonisolated private static func fill(_ entry: AutoFillEntry, request: AutoFillRequest, handle: ViewerHandle) throws -> Filled {
        let wantsPasskey: (rpId: String, hash: Data)?
        let wantsCode: Bool
        switch request {
        case let .passkeys(rpId, hash, _, _) where entry.isPasskey:
            wantsPasskey = (rpId, hash)
            wantsCode = false
        case let .identity(_, .passkey(rpId, hash)):
            wantsPasskey = (rpId, hash)
            wantsCode = false
        case .oneTimeCodes, .identity(_, .oneTimeCode):
            wantsPasskey = nil
            wantsCode = true
        default:
            wantsPasskey = nil
            wantsCode = false
        }
        let itemId = entry.hit.itemId
        if let (rpId, hash) = wantsPasskey {
            let assertion = try handle.signPasskey(
                itemId: itemId, rpId: rpId, clientDataHash: hash, verified: true, nowMs: nowMs
            )
            return .assertion(assertion, rpId: rpId, clientDataHash: hash)
        }
        if wantsCode {
            guard let totp = try handle.totpCode(itemId: itemId, nowUnix: nowMs / 1000) else {
                throw ViewerError.InvalidInput(message: String(localized: "This item has no one-time code."))
            }
            return .code(totp.code)
        }
        guard let password = try handle.fillSecret(itemId: itemId).password() else {
            throw ViewerError.InvalidInput(message: String(localized: "This item has no password."))
        }
        _ = try? handle.touchUsed(itemId: itemId, usedUnix: nowMs / 1000, nowMs: nowMs)
        return .password(user: entry.hit.username ?? "", password: password)
    }

    /// The core makes the key pair, seals it into the vault's outbox for the app
    /// to merge, and returns only the credential id and attestation.
    func register() {
        guard !isCompleting, !isWorking,
              case let .registration(req) = request, let vaultId = registrationVaultId,
              let handle = handles[vaultId] else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let created = try await AutoFillVaultLoader.background {
                    try handle.createPasskey(req: req, verified: true, nowMs: Self.nowMs)
                }
                finish(.registration(ASPasskeyRegistrationCredential(
                    relyingParty: req.rpId, clientDataHash: req.clientDataHash,
                    credentialID: created.credentialId, attestationObject: created.attestationObject
                )))
            } catch {
                guard !isCompleting else { return }
                clearSensitiveState()
                phase = .unavailable(Self.describe(error))
            }
        }
    }

    func cancel() {
        guard canCancel else { return }
        finish(.cancel(.userCanceled))
    }

    private func finish(_ result: AutoFillResult) {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        complete(result)
    }

    private func clearSensitiveState() {
        handles.removeAll()
    }

    nonisolated static func describe(_ error: Error) -> String {
        switch error {
        case let error as ViewerError:
            switch error {
            case .Expired: String(localized: "AutoFill's keys expired. Open Deadbolt once to renew them.")
            case .PackNotFound: String(localized: "Deadbolt updated this vault. Open Deadbolt once to refresh AutoFill.")
            case .InvalidBundle, .WrongKey: String(localized: "AutoFill's keys don't match. Open Deadbolt to refresh them.")
            case .NotFound: String(localized: "That item is gone.")
            case let .InvalidInput(message), let .Corrupt(message), let .Io(message): message
            }
        // Biometrics.Failure and KeychainError are LocalizedErrors.
        default: error.localizedDescription
        }
    }
}
