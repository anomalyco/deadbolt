import AuthenticationServices
import CryptoKit
import Foundation
import Observation
import Security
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
/// (or `.userInitiated`) for the same form `sessionID`. Dedupe digests include
/// the password via keyed HMAC-SHA256 using a random 256-bit key stored in the
/// extension's Keychain (this-device-only, non-synchronizable, no biometry,
/// with an in-memory fallback) so no unkeyed password hash is ever written to
/// disk. Also records the prior save's vault/item target by keyed session
/// digest so a changed password in the same form session updates the same item
/// when known.
@available(iOS 26.2, *)
enum SavePasswordSessionCache {
    struct PriorTarget: Equatable, Sendable {
        let vaultId: String
        let targetItemId: String?
    }

    /// Sendable snapshot of the fields needed to compute keyed session digests
    /// off the main actor without moving `ASSavePasswordRequest` across actors.
    struct RequestKey: Sendable {
        let session: String
        let serviceIdentifier: String
        let user: String
        let password: ScrubbedData?

        @MainActor
        init(request: ASSavePasswordRequest, includePassword: Bool = true) {
            self.session = request.sessionID.trimmingCharacters(in: .whitespacesAndNewlines)
            self.serviceIdentifier = request.serviceIdentifier.identifier
            self.user = request.credential.user
            self.password = includePassword ? ScrubbedData(Data(request.credential.password.utf8)) : nil
        }
    }

    private static let store = Store()

    static func alreadySaved(_ key: RequestKey, nowUnix: UInt64 = AutoFillVaultLoader.nowUnix) async -> Bool {
        defer { key.password?.scrub() }
        return await store.alreadySaved(key, nowUnix: nowUnix)
    }

    static func priorTarget(for key: RequestKey, nowUnix: UInt64 = AutoFillVaultLoader.nowUnix) async -> PriorTarget? {
        await store.priorTarget(for: key, nowUnix: nowUnix)
    }

    static func recordSaved(
        _ key: RequestKey,
        vaultId: String,
        targetItemId: String?,
        nowUnix: UInt64 = AutoFillVaultLoader.nowUnix
    ) async {
        defer { key.password?.scrub() }
        await store.recordSaved(key, vaultId: vaultId, targetItemId: targetItemId, nowUnix: nowUnix)
    }

    /// Off-main-actor store so Keychain HMAC key lookups and cache file I/O
    /// never block the main actor before the save sheet appears.
    private actor Store {
        private struct Record: Codable {
            let digest: String
            let sessionDigest: String
            let vaultId: String?
            let targetItemId: String?
            let savedAtUnix: UInt64
        }

        private static let ttlSeconds: UInt64 = 3600
        private static let maxEntries = 32
        private static let keyAccount = "save-session-hmac-key"

        private var memory: [Record] = []
        private var loaded = false
        private var cachedKey: SymmetricKey?

        func alreadySaved(_ request: RequestKey, nowUnix: UInt64) -> Bool {
            guard let key = fullDigest(for: request) else { return false }
            loadIfNeeded(nowUnix: nowUnix)
            return memory.contains { $0.digest == key }
        }

        func priorTarget(for request: RequestKey, nowUnix: UInt64) -> PriorTarget? {
            guard let sessionKey = sessionDigest(for: request) else { return nil }
            loadIfNeeded(nowUnix: nowUnix)
            guard let record = memory.last(where: { $0.sessionDigest == sessionKey }),
                  let vaultId = record.vaultId
            else { return nil }
            return PriorTarget(vaultId: vaultId, targetItemId: record.targetItemId)
        }

        func recordSaved(
            _ request: RequestKey,
            vaultId: String,
            targetItemId: String?,
            nowUnix: UInt64
        ) {
            guard let fullKey = fullDigest(for: request),
                  let sessionKey = sessionDigest(for: request)
            else { return }
            loadIfNeeded(nowUnix: nowUnix)
            memory.removeAll { $0.sessionDigest == sessionKey || $0.digest == fullKey }
            memory.append(Record(
                digest: fullKey,
                sessionDigest: sessionKey,
                vaultId: vaultId,
                targetItemId: targetItemId,
                savedAtUnix: nowUnix
            ))
            if memory.count > Self.maxEntries {
                memory.removeFirst(memory.count - Self.maxEntries)
            }
            persist()
        }

        private func fullDigest(for request: RequestKey) -> String? {
            guard !request.session.isEmpty, let password = request.password else { return nil }
            return keyedDigest(
                domain: "deadbolt-save-session-full-v2",
                fields: [
                    request.session,
                    request.serviceIdentifier,
                    request.user,
                ],
                secret: password,
                key: hmacKey()
            )
        }

        private func sessionDigest(for request: RequestKey) -> String? {
            guard !request.session.isEmpty else { return nil }
            return keyedDigest(
                domain: "deadbolt-save-session-id-v2",
                fields: [
                    request.session,
                    request.serviceIdentifier,
                    request.user,
                ],
                key: hmacKey()
            )
        }

        private func keyedDigest(
            domain: String,
            fields: [String],
            secret: ScrubbedData? = nil,
            key: SymmetricKey
        ) -> String {
            var hmac = HMAC<SHA256>(key: key)
            func feedBytes(_ bytes: UnsafeRawBufferPointer) {
                var len = UInt64(bytes.count).bigEndian
                withUnsafeBytes(of: &len) { hmac.update(data: $0) }
                hmac.update(data: bytes)
            }
            func feed(_ value: String) {
                var bytes = Array(value.utf8)
                defer {
                    bytes.withUnsafeMutableBytes { ScrubbedData.zeroize($0) }
                }
                bytes.withUnsafeBytes { feedBytes($0) }
            }
            feed(domain)
            for field in fields {
                feed(field)
            }
            if let secret {
                secret.withData { data in
                    data.withUnsafeBytes { feedBytes($0) }
                }
            }
            let code = hmac.finalize()
            return code.map { String(format: "%02x", $0) }.joined()
        }

        private func hmacKey() -> SymmetricKey {
            if let cachedKey { return cachedKey }
            if let loaded = readKeychainKey() {
                cachedKey = loaded
                return loaded
            }
            let generated = SymmetricKey(size: .bits256)
            let resolved = storeKeychainKey(generated) ?? generated
            cachedKey = resolved
            return resolved
        }

        private func keychainBaseQuery() -> [String: Any] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: KeychainStore.service,
                kSecAttrAccount as String: Self.keyAccount,
                kSecAttrSynchronizable as String: false,
            ]
            if let group = KeychainStore.accessGroup(for: .shared) {
                query[kSecAttrAccessGroup as String] = group
            }
            return query
        }

        private func readKeychainKey() -> SymmetricKey? {
            var query = keychainBaseQuery()
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            guard status == errSecSuccess, var data = result as? Data, data.count == 32 else {
                return nil
            }
            defer { data.resetBytes(in: 0..<data.count) }
            return SymmetricKey(data: data)
        }

        private func storeKeychainKey(_ key: SymmetricKey) -> SymmetricKey? {
            var raw = key.withUnsafeBytes { Data($0) }
            defer { raw.resetBytes(in: 0..<raw.count) }
            var query = keychainBaseQuery()
            query[kSecValueData as String] = raw
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let status = SecItemAdd(query as CFDictionary, nil)
            if status == errSecSuccess {
                return key
            }
            if status == errSecDuplicateItem {
                return readKeychainKey()
            }
            return nil
        }

        private func cacheURL() -> URL? {
            FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
                .first?
                .appending(path: "save-sessions.json")
        }

        private func loadIfNeeded(nowUnix: UInt64) {
            if !loaded {
                loaded = true
                if let url = cacheURL(),
                   let data = try? Data(contentsOf: url),
                   let decoded = try? JSONDecoder().decode([Record].self, from: data)
                {
                    memory = decoded
                }
            }
            memory.removeAll { nowUnix >= $0.savedAtUnix && (nowUnix - $0.savedAtUnix) > Self.ttlSeconds }
        }

        private func persist() {
            guard let url = cacheURL(),
                  let data = try? JSONEncoder().encode(memory)
            else { return }
            try? data.write(to: url, options: [.atomic, .completeFileProtection])
            AppGroup.protectItem(at: url)
        }
    }
}

/// Model for iOS 26.2 system password-save requests (`ASSavePasswordRequest`).
/// Unlocks behind Face ID. Overwriting a matched login always requires confirmation.
/// Rust runs off the main actor; the request completes once.
@available(iOS 26.2, *)
@MainActor
@Observable
final class SavePasswordModel {
    enum Phase: Equatable {
        case locked, unlocking, saving, confirm, unavailable(String)
    }

    private var request: ASSavePasswordRequest?
    let target: SavePasswordTarget
    let requiresConfirmation: Bool
    private let completeAction: @MainActor () -> Void
    private let cancelAction: @MainActor (ASExtensionError.Code) -> Void

    private struct SiteLogin: Sendable {
        let hit: ViewerHit
        let site: String
    }

    private(set) var phase = Phase.locked
    private(set) var isCompleting = false
    private(set) var vaults: [VaultManifest.Entry] = []
    private var siteLogins: [String: [SiteLogin]] = [:]
    private var handles: [String: ViewerHandle] = [:]
    private var priorTarget: SavePasswordSessionCache.PriorTarget?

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
        self.requiresConfirmation = switch request.event {
        case .generatedPasswordFilled, .userInitiated:
            false
        case .formDidDisappear:
            true
        @unknown default:
            true
        }
        self.completeAction = complete
        self.cancelAction = cancel
        self.title = target.defaultTitle
        self.username = request.credential.user
    }

    func unlock() async {
        guard phase == .locked, !isCompleting else { return }
        guard let request,
              !request.credential.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            finishCancelled(.failed)
            return
        }
        phase = .unlocking
        let priorKey = SavePasswordSessionCache.RequestKey(request: request, includePassword: false)
        let cachedPrior = await SavePasswordSessionCache.priorTarget(for: priorKey)
        guard !isCompleting else { return }
        do {
            let reasonTitle = target.defaultTitle.isEmpty ? String(localized: "this account") : target.defaultTitle
            let opened = try await AutoFillVaultLoader.unlock(reason: String(localized: "Save password for \(reasonTitle)"))
            guard !isCompleting else { return }
            vaults = opened.vaults
            handles = opened.handles
            selectedVaultId = opened.defaultVaultId
            priorTarget = cachedPrior.flatMap { handles[$0.vaultId] != nil ? $0 : nil }

            if !target.url.isEmpty, let requestHost = Self.normalizedHost(of: target.url) {
                let url = target.url, handles = opened.handles
                let found = try? await AutoFillVaultLoader.background {
                    handles.mapValues { handle in
                        let candidates = (try? handle.lookupSite(query: url))?.filter(\.hasPassword) ?? []
                        var validDomainCache: [String: Bool] = [:]
                        return candidates.compactMap { hit -> SiteLogin? in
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
                }
                guard !isCompleting else { return }
                siteLogins = found ?? [:]
                if let prior = priorTarget,
                   let priorItemId = prior.targetItemId,
                   let priorLogin = siteLogins[prior.vaultId]?.first(where: { $0.hit.itemId == priorItemId })
                {
                    selectedVaultId = prior.vaultId
                    if username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                       let priorUser = priorLogin.hit.username, !priorUser.isEmpty
                    {
                        username = priorUser
                    }
                } else if existingMatch == nil,
                          let matchedVault = vaults.first(where: { matchedLogin(in: $0.id) != nil })
                {
                    selectedVaultId = matchedVault.id
                } else if existingMatch == nil, let prior = priorTarget {
                    selectedVaultId = prior.vaultId
                }
            } else if let prior = priorTarget {
                selectedVaultId = prior.vaultId
            }

            if requiresConfirmation || existingMatch != nil {
                phase = .confirm
            } else {
                save()
            }
        } catch {
            switch error {
            case .cancelled:
                phase = .locked
                finishCancelled(.userCanceled)
            case .unavailable(let message):
                clearSensitiveState()
                phase = .unavailable(message)
            }
        }
    }

    func save() {
        guard !isCompleting, phase != .saving else { return }
        guard let request,
              let vaultId = selectedVaultId ?? vaults.first?.id,
              let handle = handles[vaultId]
        else {
            clearSensitiveState()
            phase = .unavailable(String(localized: "No vault available to save this password."))
            return
        }
        let confirmedMatch = phase == .confirm ? existingMatch : nil
        let sameSessionUser = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            == request.credential.user.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        // If an earlier save in this same form session created a login that hasn't
        // been drained into the pack yet, reuse its prospective item ID so a
        // changed password updates that login instead of creating a duplicate.
        let sessionTargetId: String? = if sameSessionUser, let prior = priorTarget, prior.vaultId == vaultId {
            prior.targetItemId
        } else {
            nil
        }
        let targetItemId = confirmedMatch?.itemId ?? sessionTargetId
        phase = .saving
        let cleanTitle = (confirmedMatch?.title ?? title).trimmingCharacters(in: .whitespacesAndNewlines)
        let login = OutboxLogin(
            url: target.url,
            username: username,
            password: request.credential.password,
            title: cleanTitle.isEmpty ? nil : cleanTitle,
            targetItemId: targetItemId
        )
        let cacheKey = SavePasswordSessionCache.RequestKey(request: request)
        Task {
            do {
                let queued = try await AutoFillVaultLoader.background {
                    try handle.queueLoginWithItemId(login: login, nowMs: AutoFillVaultLoader.nowMs)
                }
                await SavePasswordSessionCache.recordSaved(
                    cacheKey, vaultId: vaultId, targetItemId: targetItemId ?? queued.createdItemId
                )
                finishSaved()
            } catch {
                cacheKey.password?.scrub()
                guard !isCompleting else { return }
                clearSensitiveState()
                phase = .unavailable(AutoFillModel.describe(error))
            }
        }
    }

    func cancel() {
        guard phase != .saving else { return }
        finishCancelled(.userCanceled)
    }

    private func finishSaved() {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        completeAction()
    }

    private func finishCancelled(_ code: ASExtensionError.Code) {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        cancelAction(code)
    }

    private func clearSensitiveState() {
        request = nil
        handles.removeAll()
        siteLogins.removeAll()
        priorTarget = nil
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
        guard !user.isEmpty, let candidates = siteLogins[vaultId] else { return nil }
        if let priorTarget,
           priorTarget.vaultId == vaultId,
           let priorItemId = priorTarget.targetItemId,
           let priorMatch = candidates.first(where: {
               $0.hit.itemId == priorItemId
                   && $0.hit.username?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == user
           })
        {
            return priorMatch
        }
        return candidates.first {
            $0.hit.username?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == user
        }
    }

    /// Returns the matching host from `hit.urls` only when the login belongs to
    /// the same site as `requestHost`, excluding shared-credential sibling sites
    /// (e.g. `twitter.com` when saving on `x.com`).
    nonisolated private static func matchingSite(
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

    nonisolated private static func sameSite(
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

    nonisolated private static func normalizedHost(of raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let rawHost = URL(string: candidate)?.host(percentEncoded: false)?.lowercased(),
              !rawHost.isEmpty
        else { return nil }
        let bare = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
        return bare.isEmpty ? nil : bare
    }

    nonisolated private static func commonDomainSuffix(_ a: String, _ b: String) -> String? {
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

    nonisolated private static func isIPAddress(_ host: String) -> Bool {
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
                        .disabled(model.phase == .saving || model.isCompleting)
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
                Label("Use \(Biometrics.label)", systemImage: Biometrics.symbol)
            }
            .buttonStyle(.glassProminent)
            .disabled(model.phase == .unlocking || model.isCompleting)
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
            .disabled(model.phase == .saving || model.isCompleting)
            .padding()
        }
    }
}