import AuthenticationServices
import Foundation
import Observation

/// What iOS asked the extension for.
enum AutoFillRequest {
    /// The user opened the list from the QuickType bar or a password field.
    case passwords(sites: [String])
    /// A WebAuthn sign-in: passkeys for `rpId` (and passwords for the site).
    case passkeys(rpId: String, clientDataHash: Data, allowed: [Data], sites: [String])
    case oneTimeCodes(sites: [String])
    /// The user picked one of Deadbolt's identities in the QuickType bar.
    case identity(itemId: String, kind: IdentityKind)
    /// A site wants to create a passkey.
    case registration(OutboxPasskeyRequest)

    enum IdentityKind {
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
/// check releases the vaults' `ViewerKeyBundle`s from the Keychain, and Rust
/// does the rest (no KDF, no network, and passkey keys never reach Swift).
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

    func vaultName(_ id: String) -> String { vaults.first { $0.id == id }?.name ?? "Vault" }

    // MARK: - Unlock

    func unlock() async {
        guard phase == .locked, !isCompleting else { return }
        phase = .unlocking
        do {
            let context = try await Biometrics.verify(reason: reason)
            guard !isCompleting else { return }
            let dataDir = try AppGroup.dataDirectory()
            let manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: dataDir))
            let now = UInt64(Date().timeIntervalSince1970)
            var opened: [(VaultManifest.Entry, ViewerHandle)] = []
            var expired = false
            var firstError: Error?
            for entry in manifest.vaults {
                let bundleBox: ScrubbedData
                do {
                    guard let read = try KeychainStore.readScrubbed(
                        account: KeychainStore.Account.viewerBundle(entry.id),
                        scope: .shared,
                        context: context
                    ) else {
                        continue
                    }
                    bundleBox = read
                } catch {
                    if firstError == nil { firstError = error }
                    continue
                }
                defer { bundleBox.scrub() }
                guard bundleBox.withData({ viewerBundleUsable(bundle: $0, nowUnix: now) }) else {
                    expired = true
                    continue
                }
                let vaultPath = entry.directory(in: dataDir).path(percentEncoded: false)
                do {
                    let handle = try await Task.detached(priority: .userInitiated) {
                        defer { bundleBox.scrub() }
                        return try bundleBox.withData { data in
                            try ViewerHandle.open(vaultDir: vaultPath, bundle: data, nowUnix: now)
                        }
                    }.value
                    guard !isCompleting else { return }
                    opened.append((entry, handle))
                } catch ViewerError.Expired {
                    expired = true
                } catch {
                    if firstError == nil { firstError = error }
                }
            }
            vaults = opened.map(\.0)
            handles = Dictionary(uniqueKeysWithValues: opened.map { ($0.0.id, $0.1) })
            registrationVaultId = (vaults.first { $0.isDefault } ?? vaults.first)?.id
            guard !handles.isEmpty else {
                if let firstError {
                    phase = .unavailable(Self.describe(firstError))
                } else {
                    phase = .unavailable(expired
                        ? "AutoFill's keys expired. Open Deadbolt once to renew them."
                        : "No vaults yet. Open Deadbolt to add one.")
                }
                return
            }
            guard !isCompleting else { return }
            if try matchesExcludedCredential() {
                if #available(iOS 18.0, *) {
                    return finish(.cancel(.matchedExcludedCredential))
                }
                return finish(.cancel(.failed))
            }
            try load()
            phase = .ready
            try finishDirectRequest()
        } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            phase = .locked
            finish(.cancel(.userCanceled))
        } catch {
            clearSensitiveState()
            phase = .unavailable(Self.describe(error))
        }
    }

    private var reason: String {
        switch request {
        case .registration(let req): "Save a passkey for \(req.rpId)"
        case .passkeys(let rpId, _, _, _): "Sign in to \(rpId)"
        default: "Fill from Deadbolt"
        }
    }

    /// WebAuthn's excludeCredentials: the site already has one of these
    /// passkeys, in any vault, so registering another must stop.
    private func matchesExcludedCredential() throws -> Bool {
        guard case .registration(let req) = request, !req.excludeCredentials.isEmpty else { return false }
        let excluded = Set(req.excludeCredentials)
        for handle in handles.values {
            if try handle.lookupRp(rpId: req.rpId).contains(where: { $0.passkeyCredentialId.map(excluded.contains) == true }) {
                return true
            }
        }
        return false
    }

    // MARK: - Lists

    private func load() throws {
        func each(_ body: (ViewerHandle) throws -> [ViewerHit]) throws -> [AutoFillEntry] {
            try vaults.flatMap { vault in
                try handles[vault.id].map { try body($0).map { AutoFillEntry(vaultId: vault.id, hit: $0) } } ?? []
            }
        }
        /// One site iOS names that Rust won't look up (`http://` off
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
            suggested = unique(try site(sites).filter(\.hit.hasPassword))
            everything = try each { try $0.list() }.filter(\.hit.hasPassword)
        case let .passkeys(rpId, _, allowed, sites):
            let passkeys = try each { try $0.lookupRp(rpId: rpId) }.filter { entry in
                allowed.isEmpty || entry.hit.passkeyCredentialId.map(allowed.contains) == true
            }
            suggested = unique(passkeys + (try site(sites).filter(\.hit.hasPassword)))
            everything = unique(passkeys + (try each { try $0.list() }.filter(\.hit.hasPassword)))
        case .oneTimeCodes(let sites):
            suggested = unique(try site(sites).filter(\.hit.hasTotp))
            everything = try each { try $0.list() }.filter(\.hit.hasTotp)
        case .identity, .registration:
            break
        }
    }

    /// A QuickType pick needs no list: fill that item as soon as Face ID passes.
    private func finishDirectRequest() throws {
        guard case let .identity(itemId, kind) = request else { return }
        var found: AutoFillEntry?
        for vault in vaults where found == nil {
            if let hit = try handles[vault.id]?.lookupItem(itemId: itemId) {
                found = AutoFillEntry(vaultId: vault.id, hit: hit)
            }
        }
        guard let entry = found else { return finish(.cancel(.credentialIdentityNotFound)) }
        switch kind {
        case .password: try fillPassword(entry)
        case let .passkey(rpId, hash): try signPasskey(entry, rpId: rpId, clientDataHash: hash)
        case .oneTimeCode: try fillCode(entry)
        }
    }

    // MARK: - Fills

    func choose(_ entry: AutoFillEntry) {
        guard !isCompleting else { return }
        do {
            switch request {
            case let .passkeys(rpId, hash, _, _) where entry.isPasskey:
                try signPasskey(entry, rpId: rpId, clientDataHash: hash)
            case .oneTimeCodes:
                try fillCode(entry)
            default:
                try fillPassword(entry)
            }
        } catch {
            clearSensitiveState()
            phase = .unavailable(Self.describe(error))
        }
    }

    private func handle(_ entry: AutoFillEntry) throws -> ViewerHandle {
        guard let handle = handles[entry.vaultId] else { throw ViewerError.NotFound }
        return handle
    }

    private static var nowMs: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    private func fillPassword(_ entry: AutoFillEntry) throws {
        let handle = try handle(entry)
        guard let password = try handle.fillSecret(itemId: entry.hit.itemId).password() else {
            throw ViewerError.InvalidInput(message: "This item has no password.")
        }
        _ = try? handle.touchUsed(itemId: entry.hit.itemId, usedUnix: Self.nowMs / 1000, nowMs: Self.nowMs)
        finish(.password(ASPasswordCredential(user: entry.hit.username ?? "", password: password)))
    }

    private func fillCode(_ entry: AutoFillEntry) throws {
        guard let totp = try handle(entry).totpCode(itemId: entry.hit.itemId, nowUnix: Self.nowMs / 1000) else {
            throw ViewerError.InvalidInput(message: "This item has no one-time code.")
        }
        finish(.oneTimeCode(totp.code))
    }

    /// Rust signs the client data hash with the passkey's private key; Swift
    /// only ever sees the signature and authenticator data. Rust also queues
    /// the use (`TouchUsed`), which confirms the passkey when the app merges
    /// it: its `unconfirmed` and `rp-unknown` flags clear.
    private func signPasskey(_ entry: AutoFillEntry, rpId: String, clientDataHash: Data) throws {
        let assertion = try handle(entry).signPasskey(
            itemId: entry.hit.itemId, rpId: rpId, clientDataHash: clientDataHash, verified: true, nowMs: Self.nowMs
        )
        finish(.assertion(ASPasskeyAssertionCredential(
            userHandle: assertion.userHandle, relyingParty: rpId, signature: assertion.signature,
            clientDataHash: clientDataHash, authenticatorData: assertion.authenticatorData,
            credentialID: assertion.credentialId
        )))
    }

    /// Rust makes the key pair, seals it into the vault's outbox for the app
    /// to merge, and returns only the credential id and attestation.
    func register() {
        guard !isCompleting,
              case let .registration(req) = request, let vaultId = registrationVaultId,
              let handle = handles[vaultId] else { return }
        do {
            let created = try handle.createPasskey(req: req, verified: true, nowMs: Self.nowMs)
            finish(.registration(ASPasskeyRegistrationCredential(
                relyingParty: req.rpId, clientDataHash: req.clientDataHash,
                credentialID: created.credentialId, attestationObject: created.attestationObject
            )))
        } catch {
            clearSensitiveState()
            phase = .unavailable(Self.describe(error))
        }
    }

    func cancel() { finish(.cancel(.userCanceled)) }

    private func finish(_ result: AutoFillResult) {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        complete(result)
    }

    private func clearSensitiveState() {
        handles.removeAll()
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case let error as ViewerError:
            switch error {
            case .Expired: "AutoFill's keys expired. Open Deadbolt once to renew them."
            case .PackNotFound: "Deadbolt updated this vault. Open Deadbolt once to refresh AutoFill."
            case .InvalidBundle, .WrongKey: "AutoFill's keys don't match. Open Deadbolt to refresh them."
            case .NotFound: "That item is gone."
            case let .InvalidInput(message), let .Corrupt(message), let .Io(message): message
            }
        // Biometrics.Failure and KeychainError are LocalizedErrors.
        default: error.localizedDescription
        }
    }
}