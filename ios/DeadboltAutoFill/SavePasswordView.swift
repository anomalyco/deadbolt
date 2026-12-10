import AuthenticationServices
import CryptoKit
import Foundation
import Observation
import SwiftUI

/// Normalized site/app metadata extracted from an `ASSavePasswordRequest`.
@available(iOS 26.2, *)
struct SavePasswordTarget: Sendable {
    let url: String
    let defaultTitle: String
    let serviceLabel: String
    let isApp: Bool

    init(request: ASSavePasswordRequest) {
        let service = request.serviceIdentifier
        let rawId = service.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let display = Self.nonEmpty(service.displayName)
        let explicitTitle = Self.nonEmpty(request.title)

        switch service.type {
        case .app:
            // App identifiers (e.g. TEAMID.com.example.app) are not web URLs;
            // leave `url` empty so outbox drain creates a valid login without a
            // bogus https:// URL, and use the localized app name as the title.
            self.url = ""
            self.serviceLabel = display ?? rawId
            self.defaultTitle = explicitTitle ?? display ?? rawId
            self.isApp = true
        case .domain:
            self.url = rawId
            self.serviceLabel = display ?? rawId
            self.defaultTitle = explicitTitle ?? display ?? rawId
            self.isApp = false
        case .URL:
            let host = URL(string: rawId)?.host()
            self.url = rawId
            self.serviceLabel = display ?? host ?? rawId
            self.defaultTitle = explicitTitle ?? display ?? host ?? rawId
            self.isApp = false
        @unknown default:
            let hasScheme = URL(string: rawId)?.scheme != nil
            self.url = hasScheme ? rawId : ""
            self.serviceLabel = display ?? rawId
            self.defaultTitle = explicitTitle ?? display ?? rawId
            self.isApp = !hasScheme
        }
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

/// Short-lived deduplication cache for `ASSavePasswordRequest.sessionID`.
///
/// iOS can deliver `.generatedPasswordFilled` followed by `.formDidDisappear`
/// (or `.userInitiated`) for the same form `sessionID`. Stores only a SHA-256
/// digest of `(sessionID, serviceIdentifier, username)` — never passwords,
/// plaintext usernames, or `UserDefaults` — in the extension's private Caches
/// directory with complete file protection.
@available(iOS 26.2, *)
@MainActor
enum SavePasswordSessionCache {
    private struct Record: Codable {
        let digest: String
        let savedAtUnix: UInt64
    }

    private static let ttlSeconds: UInt64 = 3600
    private static let maxEntries = 32
    private static var memory: [Record] = []
    private static var loaded = false

    static func alreadySaved(request: ASSavePasswordRequest, nowUnix: UInt64 = AutoFillVaultLoader.nowUnix) -> Bool {
        guard let key = digest(for: request) else { return false }
        loadIfNeeded(nowUnix: nowUnix)
        return memory.contains { $0.digest == key }
    }

    static func recordSaved(request: ASSavePasswordRequest, nowUnix: UInt64 = AutoFillVaultLoader.nowUnix) {
        guard let key = digest(for: request) else { return }
        loadIfNeeded(nowUnix: nowUnix)
        memory.removeAll { $0.digest == key }
        memory.append(Record(digest: key, savedAtUnix: nowUnix))
        if memory.count > maxEntries {
            memory.removeFirst(memory.count - maxEntries)
        }
        persist()
    }

    private static func digest(for request: ASSavePasswordRequest) -> String? {
        let session = request.sessionID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !session.isEmpty else { return nil }
        let payload = "deadbolt-save-session-v1\0\(session)\0\(request.serviceIdentifier.identifier)\0\(request.credential.user)"
        let hash = SHA256.hash(data: Data(payload.utf8))
        return hash.map { String(format: "%02x", $0) }.joined()
    }

    private static func cacheURL() -> URL? {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
            .first?
            .appending(path: "save-sessions.json")
    }

    private static func loadIfNeeded(nowUnix: UInt64) {
        if !loaded {
            loaded = true
            if let url = cacheURL(),
               let data = try? Data(contentsOf: url),
               let decoded = try? JSONDecoder().decode([Record].self, from: data)
            {
                memory = decoded
            }
        }
        memory.removeAll { nowUnix >= $0.savedAtUnix && (nowUnix - $0.savedAtUnix) > ttlSeconds }
    }

    private static func persist() {
        guard let url = cacheURL(),
              let data = try? JSONEncoder().encode(memory)
        else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtection])
        AppGroup.protectItem(at: url)
    }
}

/// Model for iOS 26.2 system password-save requests (`ASSavePasswordRequest`).
/// Unlocks behind Face ID. Overwriting a matched login always requires confirmation.
@available(iOS 26.2, *)
@MainActor
@Observable
final class SavePasswordModel {
    enum Phase: Equatable {
        case locked, unlocking, saving, confirm, unavailable(String)
    }

    let request: ASSavePasswordRequest
    let target: SavePasswordTarget
    private let completeAction: @MainActor () -> Void
    private let cancelAction: @MainActor (ASExtensionError.Code) -> Void

    private struct SiteLogin {
        let hit: ViewerHit
        let site: String
    }

    private(set) var phase = Phase.locked
    private(set) var vaults: [VaultManifest.Entry] = []
    private var siteLogins: [String: [SiteLogin]] = [:]
    private var handles: [String: ViewerHandle] = [:]

    var selectedVaultId: String?
    var title: String
    var username: String

    init(
        request: ASSavePasswordRequest,
        complete: @escaping @MainActor () -> Void,
        cancel: @escaping @MainActor (ASExtensionError.Code) -> Void
    ) {
        self.request = request
        let target = SavePasswordTarget(request: request)
        self.target = target
        self.completeAction = complete
        self.cancelAction = cancel
        self.title = target.defaultTitle
        self.username = request.credential.user
    }

    var requiresConfirmation: Bool {
        switch request.event {
        case .generatedPasswordFilled, .userInitiated:
            false
        case .formDidDisappear:
            true
        @unknown default:
            true
        }
    }

    func unlock() async {
        guard phase == .locked else { return }
        guard !request.credential.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            cancelAction(.failed)
            return
        }
        phase = .unlocking
        do {
            let reasonTitle = target.defaultTitle.isEmpty ? "this account" : target.defaultTitle
            let opened = try await AutoFillVaultLoader.unlock(reason: "Save password for \(reasonTitle)")
            vaults = opened.vaults
            handles = opened.handles
            selectedVaultId = opened.defaultVaultId

            if !target.url.isEmpty, let requestHost = Self.normalizedHost(of: target.url) {
                siteLogins = handles.mapValues { handle in
                    let candidates = (try? handle.lookupSite(query: target.url))?.filter(\.hasPassword) ?? []
                    var validDomainCache: [String: Bool] = [:]
                    return candidates.compactMap { hit in
                        guard let site = Self.matchingSite(
                            for: hit,
                            requestHost: requestHost,
                            handle: handle,
                            validDomainCache: &validDomainCache
                        ) else {
                            return nil
                        }
                        return SiteLogin(hit: hit, site: site)
                    }
                }
                if existingMatch == nil,
                   let matchedVault = vaults.first(where: { matchedLogin(in: $0.id) != nil }) {
                    selectedVaultId = matchedVault.id
                }
            }

            if requiresConfirmation || existingMatch != nil {
                phase = .confirm
            } else {
                save()
            }
        } catch {
            switch error {
            case .cancelled:
                cancelAction(.userCanceled)
            case .unavailable(let message):
                phase = .unavailable(message)
            }
        }
    }

    func save() {
        guard let vaultId = selectedVaultId ?? vaults.first?.id,
              let handle = handles[vaultId]
        else {
            phase = .unavailable("No vault available to save this password.")
            return
        }
        let confirmedMatch = phase == .confirm ? existingMatch : nil
        phase = .saving
        let cleanTitle = (confirmedMatch?.title ?? title).trimmingCharacters(in: .whitespacesAndNewlines)
        let login = OutboxLogin(
            url: target.url,
            username: username,
            password: request.credential.password,
            title: cleanTitle.isEmpty ? nil : cleanTitle,
            targetItemId: confirmedMatch?.itemId
        )
        do {
            _ = try handle.queueLogin(login: login, nowMs: AutoFillVaultLoader.nowMs)
            SavePasswordSessionCache.recordSaved(request: request)
            completeAction()
        } catch {
            phase = .unavailable(AutoFillModel.describe(error))
        }
    }

    func cancel() {
        cancelAction(.userCanceled)
    }

    var existingMatch: ViewerHit? {
        matchedLogin?.hit
    }

    var existingMatchSite: String? {
        matchedLogin?.site
    }

    private var matchedLogin: SiteLogin? {
        selectedVaultId.flatMap { matchedLogin(in: $0) }
    }

    private func matchedLogin(in vaultId: String) -> SiteLogin? {
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !user.isEmpty else { return nil }
        return siteLogins[vaultId]?.first {
            $0.hit.username?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == user
        }
    }

    /// Returns the matching host from `hit.urls` only when the login belongs to
    /// the same site as `requestHost`, excluding shared-credential sibling sites
    /// (e.g. `twitter.com` when saving on `x.com`).
    private static func matchingSite(
        for hit: ViewerHit,
        requestHost: String,
        handle: ViewerHandle,
        validDomainCache: inout [String: Bool]
    ) -> String? {
        let hosts = hit.urls.compactMap(normalizedHost(of:))
        if hosts.contains(requestHost) {
            return requestHost
        }
        return hosts.first { hitHost in
            sameSite(
                hitHost: hitHost,
                requestHost: requestHost,
                handle: handle,
                validDomainCache: &validDomainCache
            )
        }
    }

    private static func sameSite(
        hitHost: String,
        requestHost: String,
        handle: ViewerHandle,
        validDomainCache: inout [String: Bool]
    ) -> Bool {
        if hitHost == requestHost { return true }
        guard let suffix = commonDomainSuffix(hitHost, requestHost) else { return false }
        if let cached = validDomainCache[suffix] { return cached }
        // `lookupSite` validates `suffix` against Rust's Public Suffix List and
        // throws `InvalidInput` for public suffixes like `com`, `co.uk`, or `com.br`.
        let valid: Bool
        do {
            _ = try handle.lookupSite(query: suffix)
            valid = true
        } catch {
            valid = false
        }
        validDomainCache[suffix] = valid
        return valid
    }

    private static func normalizedHost(of raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let rawHost = URL(string: candidate)?.host(percentEncoded: false)?.lowercased(),
              !rawHost.isEmpty
        else { return nil }
        let bare = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
        return bare.isEmpty ? nil : bare
    }

    private static func commonDomainSuffix(_ a: String, _ b: String) -> String? {
        guard !isIPAddress(a), !isIPAddress(b) else { return nil }
        let labelsA = a.split(separator: ".")
        let labelsB = b.split(separator: ".")
        var shared: [Substring] = []
        var i = labelsA.count - 1
        var j = labelsB.count - 1
        while i >= 0, j >= 0, labelsA[i] == labelsB[j] {
            shared.append(labelsA[i])
            i -= 1
            j -= 1
        }
        guard !shared.isEmpty else { return nil }
        return shared.reversed().joined(separator: ".")
    }

    private static func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") { return true }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && part.unicodeScalars.allSatisfy { $0.value >= 48 && $0.value <= 57 }
        }
    }
}

@available(iOS 26.2, *)
struct SavePasswordView: View {
    @Bindable var model: SavePasswordModel

    var body: some View {
        NavigationStack {
            Group {
                switch model.phase {
                case .locked, .unlocking:
                    locked
                case .saving:
                    ProgressView("Saving…")
                case .unavailable(let message):
                    unavailable(message)
                case .confirm:
                    confirmForm
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle("Save password")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { model.cancel() }
                }
            }
        }
        .task { await model.unlock() }
    }

    private var locked: some View {
        VStack(spacing: 20) {
            DeadboltMark(size: 56)
            Text("Unlock to save").font(.headline)
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Use Face ID", systemImage: "faceid")
            }
            .buttonStyle(.glassProminent)
            .disabled(model.phase == .unlocking)
            .padding(.horizontal, 24)
        }
    }

    private func unavailable(_ message: String) -> some View {
        ContentUnavailableView {
            Label("Couldn't save password", systemImage: "lock.trianglebadge.exclamationmark")
        } description: {
            Text(message)
        }
    }

    private var confirmForm: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    KindTile(
                        kind: "login",
                        title: model.title.isEmpty ? model.target.serviceLabel : model.title,
                        size: 40
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.target.serviceLabel)
                            .font(.headline)
                            .lineLimit(1)
                        Text(model.target.isApp ? "App" : "Website")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                if let match = model.existingMatch {
                    LabeledContent("Login") {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text(match.title)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            if let site = model.existingMatchSite {
                                Text(site)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                    }
                } else {
                    TextField("Title", text: $model.title)
                }
                TextField("Username", text: $model.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                LabeledContent("Password", value: "••••••••••••")
            }

            if model.vaults.count > 1 {
                Section {
                    Picker("Vault", selection: $model.selectedVaultId) {
                        ForEach(model.vaults) { vault in
                            Text(vault.name).tag(Optional(vault.id))
                        }
                    }
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            Button {
                model.save()
            } label: {
                Text(model.existingMatch == nil ? "Save password" : "Update password")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .controlSize(.large)
            .padding()
        }
    }
}