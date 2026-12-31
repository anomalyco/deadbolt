import Foundation

/// An unlocked device: the core holds the device keyring and each opened vault behind
/// `handle`. `privateDir` holds the keyring and vaults; `sharedDir` (the App Group) holds
/// the AutoFill packs and outbox.
final class MobileSession: @unchecked Sendable {
    private let handle: String
    private let privateDir: String
    private let state = NSLock()
    private var locked = false

    private init(handle: String, privateDir: String) {
        self.handle = handle
        self.privateDir = privateDir
    }

    private struct Opened: Decodable { let session: String }

    private static func open(_ op: String, privateDir: String, _ args: [String: Any]) throws -> MobileSession {
        try mobileCore {
            var body = args
            body["private_dir"] = privateDir
            let opened = try Core.call(op, body, as: Opened.self)
            return MobileSession(handle: opened.session, privateDir: privateDir)
        }
    }

    static func setup(dataDir: String, passphrase: String, deviceName: String) throws -> MobileSession {
        try setupSplit(privateDir: dataDir, sharedDir: dataDir, passphrase: passphrase, deviceName: deviceName)
    }

    static func setupSplit(privateDir: String, sharedDir: String, passphrase: String, deviceName: String) throws -> MobileSession {
        try open("device_setup", privateDir: privateDir, [
            "shared_dir": sharedDir, "passphrase": passphrase, "device_name": deviceName,
        ])
    }

    static func unlockPassphrase(dataDir: String, passphrase: String) throws -> MobileSession {
        try unlockPassphraseSplit(privateDir: dataDir, sharedDir: dataDir, passphrase: passphrase)
    }

    static func unlockPassphraseSplit(privateDir: String, sharedDir: String, passphrase: String) throws -> MobileSession {
        try open("unlock", privateDir: privateDir, ["shared_dir": sharedDir, "passphrase": passphrase])
    }

    static func unlockBiometric(dataDir: String, wrappingKey: Data) throws -> MobileSession {
        try unlockBiometricSplit(privateDir: dataDir, sharedDir: dataDir, wrappingKey: wrappingKey)
    }

    static func unlockBiometricSplit(privateDir: String, sharedDir: String, wrappingKey: Data) throws -> MobileSession {
        try open("unlock", privateDir: privateDir, ["shared_dir": sharedDir, "wrapping_key": Core.hex(wrappingKey)])
    }

    private func call<T: Decodable>(_ op: String, _ args: [String: Any] = [:], as type: T.Type = T.self) throws -> T {
        try mobileCore {
            if isLocked() { throw MobileError.Locked }
            var body = args
            body["session"] = handle
            return try Core.call(op, body, as: type)
        }
    }

    private func optional<T: Decodable>(_ op: String, _ args: [String: Any] = [:], as type: T.Type = T.self) throws -> T? {
        try mobileCore {
            if isLocked() { throw MobileError.Locked }
            var body = args
            body["session"] = handle
            return try Core.optional(op, body, as: type)
        }
    }

    private func run(_ op: String, _ args: [String: Any] = [:]) throws {
        _ = try optional(op, args, as: Core.Nothing.self)
    }

    /// The vault id for `vault` (an id or a name), or the default vault when nil.
    private func vaultId(_ vault: String?) throws -> String {
        let vaults = try listVaults()
        if let vault {
            if let hit = vaults.first(where: { $0.id == vault }) ?? vaults.first(where: { $0.name == vault }) { return hit.id }
            throw MobileError.NotFound(message: "no vault named \(vault)")
        }
        guard let hit = vaults.first(where: \.isDefault) ?? vaults.first else {
            throw MobileError.NotFound(message: "no vault on this device")
        }
        return hit.id
    }

    private static func fieldsJSON(_ fields: [MobileFieldInput]) -> [[String: Any]] {
        fields.map { field in
            var out: [String: Any] = ["name": field.name, "value": field.value]
            if let kind = field.kind { out["kind"] = kind }
            return out
        }
    }

    func lock() {
        let wasLocked = state.withLock { () -> Bool in
            defer { locked = true }
            return locked
        }
        if !wasLocked { try? Core.run("lock", ["session": handle]) }
    }

    func isLocked() -> Bool { state.withLock { locked } }

    func deviceId() throws -> String { try deviceName() }

    func deviceName() throws -> String { try call("device_name", as: String.self) }

    func checkPassphrase(passphrase: String) throws -> Bool {
        do {
            _ = try MobileSession.unlockPassphraseSplit(privateDir: privateDir, sharedDir: privateDir, passphrase: passphrase).lock()
            return true
        } catch MobileError.WrongPassphrase {
            return false
        }
    }

    private struct Key: Decodable { let wrappingKey: String }

    /// Adds a biometric slot to the device keyring. The wrapping key goes to the
    /// Keychain behind Face ID; the slot is live at once, so commit is a no-op and
    /// rollback clears it.
    func enrollBiometric(token: Data) throws -> MobileBiometricEnrollment {
        let key = try call("biometric_enroll", as: Key.self)
        return MobileBiometricEnrollment(slotId: 1, wrappingKey: Core.unhex(key.wrappingKey), token: token)
    }

    func commitBiometric(slotId: UInt64) throws {}

    func rollbackBiometric(slotId: UInt64) throws -> Bool {
        try mobileClearBiometric(dataDir: privateDir)
    }

    func clearBiometric() throws -> Bool {
        try mobileClearBiometric(dataDir: privateDir)
    }

    func changePassphrase(passphrase: String) throws {
        try run("change_passphrase", ["passphrase": passphrase])
    }

    // Vaults

    func listVaults() throws -> [MobileVaultInfo] { try call("vaults", as: [MobileVaultInfo].self) }

    func createVault(name: String) throws -> MobileVaultCreated {
        try call("vault_create", ["name": name], as: MobileVaultCreated.self)
    }

    /// Rebuilds a vault from its recovery words. Remote stores are gone: the vault's
    /// items come back from the devices it syncs with.
    func recoverVault(vaultId: String, words: String, config: MobileRemoteConfig) throws -> MobileVaultInfo {
        try call("vault_recover", ["name": vaultId, "words": words], as: MobileVaultInfo.self)
    }

    private func vaultInfo(_ id: String) throws -> MobileVaultInfo {
        guard let hit = try listVaults().first(where: { $0.id == id }) else {
            throw MobileError.NotFound(message: "no vault named \(id)")
        }
        return hit
    }

    func renameVault(vault: String, newName: String) throws -> MobileVaultInfo {
        let id = try vaultId(vault)
        try run("vault_rename", ["vault": id, "name": newName])
        return try vaultInfo(id)
    }

    func setDefaultVault(vault: String) throws -> MobileVaultInfo {
        let id = try vaultId(vault)
        try run("vault_set_default", ["vault": id])
        return try vaultInfo(id)
    }

    func markRecoveryShown(vault: String) throws {
        try run("vault_recovery_shown", ["vault": try vaultId(vault)])
    }

    /// Removes the vault from this device (its other devices keep it).
    func leaveVault(vault: String?, force: Bool, delete: Bool) throws -> Bool {
        try run("vault_forget", ["vault": try vaultId(vault)])
        return true
    }

    func listDevices(vault: String?) throws -> [MobileDeviceInfo] {
        try call("devices", ["vault": try vaultId(vault)], as: [MobileDeviceInfo].self)
    }

    func removeDevice(vault: String?, device: String, stolen: Bool, sinceUnix: UInt64?) throws {
        throw MobileError.unsupported("Removing a device")
    }

    // Items

    func listItems(
        vault: String?, query: [String], kind: String?, tags: [String], favoritesOnly: Bool, deleted: Bool
    ) throws -> [MobileItemSummary] {
        let all = try call("items", ["vault": try vaultId(vault), "trash": deleted], as: [MobileItemSummary].self)
        let words = query.map { $0.lowercased() }.filter { !$0.isEmpty }
        return all.filter { item in
            if let kind, item.kind != kind { return false }
            if favoritesOnly && !item.favorite { return false }
            if !tags.allSatisfy(item.tags.contains) { return false }
            let haystack = ([item.label, item.detail ?? "", item.shortId] + item.tags).joined(separator: " ").lowercased()
            return words.allSatisfy(haystack.contains)
        }
    }

    func listTags(vault: String?) throws -> [MobileTagCount] {
        let items = try listItems(vault: vault, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: false)
        var counts: [String: UInt32] = [:]
        for item in items { for tag in item.tags { counts[tag, default: 0] += 1 } }
        return counts.map { MobileTagCount(tag: $0.key, count: $0.value) }.sorted { $0.tag < $1.tag }
    }

    func getItem(vault: String?, itemIdOrQuery: String, deleted: Bool) throws -> MobileItemDetail {
        try call("item_get", ["vault": try vaultId(vault), "id": itemIdOrQuery, "trash": deleted], as: MobileItemDetail.self)
    }

    func itemTotp(vault: String?, itemIdOrQuery: String, nowUnixMs: UInt64) throws -> MobileTotp {
        guard let totp = try optional(
            "item_totp", ["vault": try vaultId(vault), "id": itemIdOrQuery, "now_ms": nowUnixMs], as: MobileTotp.self
        ) else {
            throw MobileError.NotFound(message: "this item has no one-time code")
        }
        return totp
    }

    private struct Created: Decodable { let id: String }

    func createItem(
        vault: String?, kind: String, name: String?, fields: [MobileFieldInput], favorite: Bool, tags: [String]
    ) throws -> MobileItemDetail {
        let id = try vaultId(vault)
        let created = try call("item_create", [
            "vault": id, "kind": kind, "title": name ?? "", "fields": Self.fieldsJSON(fields),
            "tags": tags, "favorite": favorite,
        ], as: Created.self)
        return try getItem(vault: id, itemIdOrQuery: created.id, deleted: false)
    }

    func updateItem(
        vault: String?, itemId: String, name: String?, setFields: [MobileFieldInput], unsetFields: [String],
        favorite: Bool?, addTags: [String], removeTags: [String]
    ) throws -> MobileItemDetail {
        let id = try vaultId(vault)
        var body: [String: Any] = [
            "vault": id, "id": itemId, "set_fields": Self.fieldsJSON(setFields), "unset_fields": unsetFields,
        ]
        if let name { body["title"] = name }
        if let favorite { body["favorite"] = favorite }
        if !addTags.isEmpty || !removeTags.isEmpty {
            let current = try getItem(vault: id, itemIdOrQuery: itemId, deleted: false).tags
            var next = current.filter { !removeTags.contains($0) }
            for tag in addTags where !next.contains(tag) { next.append(tag) }
            body["tags"] = next
        }
        try run("item_update", body)
        return try getItem(vault: id, itemIdOrQuery: itemId, deleted: false)
    }

    /// Moves an item to the trash.
    func deleteItem(vault: String?, itemId: String) throws -> MobileItemSummary {
        let id = try vaultId(vault)
        let detail = try getItem(vault: id, itemIdOrQuery: itemId, deleted: false)
        try run("item_trash", ["vault": id, "id": detail.id])
        return MobileItemSummary(
            id: detail.id, shortId: detail.shortId, vaultId: detail.vaultId, kind: detail.kind, label: detail.label,
            detail: detail.detail, favorite: detail.favorite, tags: detail.tags,
            deletedAt: UInt64(Date().timeIntervalSince1970), hasTotp: detail.hasTotp, unconfirmed: false, rpUnknown: false
        )
    }

    func restoreItem(vault: String?, itemId: String) throws -> MobileItemDetail {
        let id = try vaultId(vault)
        try run("item_restore", ["vault": id, "id": itemId])
        return try getItem(vault: id, itemIdOrQuery: itemId, deleted: false)
    }

    func eraseItem(vault: String?, itemId: String) throws {
        try run("item_erase", ["vault": try vaultId(vault), "id": itemId])
    }

    func importPasskey(
        vault: String?, rpId: String, userName: String, userHandle: Data, credentialId: Data,
        privateKeyPkcs8: Data, displayName: String?, title: String?
    ) throws -> String {
        throw MobileError.unsupported("Passkeys")
    }

    func healthReport(vault: String?) throws -> MobileHealthReport {
        MobileHealthReport(vaultId: vault, counts: MobileHealthCounts(), items: [])
    }

    func ignoreHealthFinding(vault: String?, itemId: String, findingKind: String, ignored: Bool) throws -> MobileHealthReport {
        try healthReport(vault: vault)
    }

    // AutoFill

    private struct Repack: Decodable {
        let vaultId: String
        let vaultDir: String
        let generation: UInt64
        let itemCount: UInt64
        let expiresUnix: UInt64
        let drainedOutbox: UInt32
        let rejectedOutbox: UInt32
        let bundle: String
    }

    /// Drains the vault's AutoFill outbox into it, then writes a fresh viewer pack.
    func repackForAutofill(vault: String?, nowUnix: UInt64) throws -> MobileRepackResult {
        let r = try call("repack", ["vault": try vaultId(vault), "now": nowUnix], as: Repack.self)
        return MobileRepackResult(
            vaultId: r.vaultId, vaultDir: r.vaultDir, generation: r.generation, itemCount: r.itemCount,
            expiresUnix: r.expiresUnix, drainedOutbox: r.drainedOutbox, rejectedOutbox: r.rejectedOutbox,
            bundle: Core.unhex(r.bundle)
        )
    }

    func syncAndRepack(vault: String?, nowUnix: UInt64) throws -> MobileSyncReport {
        let id = try vaultId(vault)
        var anomalies: [String] = []
        do { _ = try call("sync", ["vault": id], as: String.self) } catch MobileError.Locked {
            throw MobileError.Locked
        } catch { anomalies.append(String(describing: error)) }
        let repack = try repackForAutofill(vault: id, nowUnix: nowUnix)
        return MobileSyncReport(
            vaultId: id, drainedOutbox: repack.drainedOutbox, rejectedOutbox: repack.rejectedOutbox, pulled: 0,
            pushed: 0, checkpoints: 0, collected: 0, selfRolledBack: false, anomalies: anomalies, repack: repack
        )
    }

    private struct Identity: Decodable {
        let vaultId: String
        let itemId: String
        let kind: String
        let title: String
        let username: String?
        let urls: [String]
        let hasTotp: Bool
        let hasPassword: Bool
        let domains: [String]
    }

    func listAutofillIdentities() throws -> [MobileAutofillIdentity] {
        try call("identities", as: [Identity].self).map {
            MobileAutofillIdentity(
                vaultId: $0.vaultId, itemId: $0.itemId, kind: $0.kind, title: $0.title, username: $0.username,
                urls: $0.urls, hasTotp: $0.hasTotp, rpId: nil, credentialId: nil, userHandle: nil,
                hasPassword: $0.hasPassword, domains: $0.domains
            )
        }
    }

    // Sync and pairing

    func networkStatus() throws -> MobileNetworkStatus {
        if isLocked() { throw MobileError.Locked }
        let peers = UInt32(try listVaults().reduce(0) { $0 + max(Int($1.members) - 1, 0) })
        return MobileNetworkStatus(
            running: false, endpointId: nil, relayUrl: nil, directAddrs: [], connectedPeers: 0, knownPeers: peers,
            pendingApprovals: 0, pendingReceived: 0, receivedSeq: 0
        )
    }

    func startNetwork() throws -> MobileNetworkStatus { try networkStatus() }

    func stopNetwork() {}

    /// One sync round per vault with its other devices over the relay.
    func syncPeers() throws -> [MobilePeerSyncResult] {
        try listVaults().filter { $0.members > 1 }.map { vault in
            do {
                _ = try call("sync", ["vault": vault.id], as: String.self)
                return MobilePeerSyncResult(deviceId: vault.id, deviceName: vault.name, sent: 0, received: 0, error: nil)
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch {
                return MobilePeerSyncResult(
                    deviceId: vault.id, deviceName: vault.name, sent: 0, received: 0, error: String(describing: error)
                )
            }
        }
    }

    func startIrohAdd(vault: String?) throws -> MobilePairingHandle {
        throw MobileError.unsupported("Adding a device from iPhone")
    }

    /// Joins the vault another device is offering under `code` (its four words), over the relay.
    func joinIroh(code: String) throws -> MobileVaultInfo {
        try call("vault_join", ["code": code, "name": ""], as: MobileVaultInfo.self)
    }

    func inspectQrInvite(qrPayload: String, nowUnix: UInt64) throws -> MobilePairPreview {
        throw MobileError.unsupported("Pairing by QR code")
    }

    func acceptQrInvite(qrPayload: String, selectedVaultIds: [String], nowUnix: UInt64) throws -> [MobileVaultInfo] {
        throw MobileError.unsupported("Pairing by QR code")
    }

    func getRemote(vault: String?) throws -> MobileRemoteInfo? { nil }

    func setRemote(vault: String?, config: MobileRemoteConfig) throws -> MobileRemoteInfo {
        throw MobileError.unsupported("Remote storage")
    }

    func removeRemote(vault: String?) throws {}

    func pendingApprovals(nowUnix: UInt64) throws -> [MobilePendingApproval] { [] }

    func pollPendingApprovals(nowUnix: UInt64) throws -> [MobilePendingApproval] { [] }

    func decideApproval(
        reqId: String, allow: Bool, allowSession: Bool, chosen: [MobileApprovalChoice], uvVerified: Bool, nowUnix: UInt64
    ) throws {
        throw MobileError.unsupported("Approving requests")
    }

    func setPushRegistration(vault: String, routingId: String, relayUrl: String) throws {
        throw MobileError.unsupported("Approval notifications")
    }

    func clearPushRegistration(vault: String) throws {}
}

/// Adding a device from this one. The core has no headless pairing host yet, so
/// `MobileSession.startIrohAdd` never returns one.
final class MobilePairingHandle: @unchecked Sendable {
    private init() {}
    func code() -> String { "" }
    func expiresUnix() -> UInt64 { 0 }
    func waitForDevice() throws -> MobileDeviceInfo { throw MobileError.unsupported("Adding a device from iPhone") }
    func cancel() {}
}

/// Joining an existing vault on first run. The core joins into an unlocked device
/// keyring, so the code is kept until `finishSplit` sets the device up, then pairs.
final class MobilePendingJoin: @unchecked Sendable {
    private let deviceName: String
    private let state = NSLock()
    private var code: String?

    init(deviceName: String) throws {
        self.deviceName = deviceName
    }

    func joinIroh(code: String) throws -> MobilePendingJoinInfo {
        let words = code.split(whereSeparator: \.isWhitespace)
        guard words.count == 4 else { throw MobileError.InvalidInput(message: "a code has 4 words") }
        state.withLock { self.code = words.joined(separator: " ") }
        return MobilePendingJoinInfo(vaults: ["vault"], inviterName: "")
    }

    func inspectQrInvite(qrPayload: String, nowUnix: UInt64) throws -> MobilePairPreview {
        throw MobileError.unsupported("Pairing by QR code")
    }

    func acceptQrInvite(qrPayload: String, selectedVaultIds: [String], nowUnix: UInt64) throws -> MobilePendingJoinInfo {
        throw MobileError.unsupported("Pairing by QR code")
    }

    func finish(dataDir: String, passphrase: String) throws -> MobileSession {
        try finishSplit(privateDir: dataDir, sharedDir: dataDir, passphrase: passphrase)
    }

    /// Sets the device up, then pairs. A failed pairing leaves the device set up with no
    /// vault; Join a vault in the app tries again.
    func finishSplit(privateDir: String, sharedDir: String, passphrase: String) throws -> MobileSession {
        guard let code = state.withLock({ code }) else { throw MobileError.InvalidInput(message: "enter the code first") }
        let session = try MobileSession.setupSplit(
            privateDir: privateDir, sharedDir: sharedDir, passphrase: passphrase, deviceName: deviceName
        )
        _ = try session.joinIroh(code: code)
        return session
    }

    func cancel() { state.withLock { code = nil } }
}

// MARK: - The old Deadbolt app

/// What the old app's store brought over (`legacy_setup` / `legacy_import`).
struct MobileLegacyImport: Decodable, Sendable {
    var vaults: [MobileVaultInfo]
    /// Old vaults this device had been removed from, brought over from what it last had.
    var removed: [String]
    /// Old vaults brought over before (skipped).
    var skipped: [String]
}

struct MobileLegacyListen: Decodable, Sendable {
    /// This device joined another device's copy of the same old vault; `vault` is now that one.
    var joined: Bool
    var vault: MobileVaultInfo
}

extension MobileSession {
    private struct LegacyOpened: Decodable {
        let session: String
        let vaults: [MobileVaultInfo]
        let removed: [String]
        let skipped: [String]
    }

    /// First run with the old app's store here: checks the old passphrase (`WrongPassphrase`
    /// leaves the device not set up), sets the device up under it and brings every old vault over.
    static func legacySetup(
        privateDir: String, sharedDir: String, legacyDir: String, legacySharedDir: String,
        passphrase: String, deviceName: String
    ) throws -> (MobileSession, MobileLegacyImport) {
        try mobileCore {
            let opened = try Core.call("legacy_setup", [
                "private_dir": privateDir, "shared_dir": sharedDir, "legacy_dir": legacyDir,
                "legacy_shared_dir": legacySharedDir, "passphrase": passphrase, "device_name": deviceName,
            ], as: LegacyOpened.self)
            let imported = MobileLegacyImport(vaults: opened.vaults, removed: opened.removed, skipped: opened.skipped)
            return (MobileSession(handle: opened.session, privateDir: privateDir), imported)
        }
    }

    /// Brings the old app's vaults into this set-up device, skipping ones brought over before.
    func legacyImport(legacyDir: String, legacySharedDir: String, passphrase: String) throws -> MobileLegacyImport {
        try call("legacy_import", [
            "legacy_dir": legacyDir, "legacy_shared_dir": legacySharedDir, "passphrase": passphrase,
        ], as: MobileLegacyImport.self)
    }

    /// Looks for other devices that brought over the same old vault and merges with them,
    /// blocking up to `timeoutMs`. Once joined, the vault's id is the other device's.
    func legacyListen(vault: String, timeoutMs: UInt64) throws -> MobileLegacyListen {
        try call("legacy_listen", ["vault": vault, "timeout_ms": timeoutMs], as: MobileLegacyListen.self)
    }
}

/// The old app's store is in `legacyDir`.
func mobileLegacyDetect(legacyDir: String) -> Bool {
    (try? Core.call("legacy_detect", ["legacy_dir": legacyDir], as: Bool.self)) ?? false
}

func mobileIsInitialized(dataDir: String) -> Bool {
    (try? Core.call("device_initialized", ["private_dir": dataDir], as: Bool.self)) ?? false
}

/// Non-nil while a biometric slot is enrolled.
func mobileBiometricToken(dataDir: String) throws -> Data? {
    try mobileCore { try Core.call("biometric_enrolled", ["private_dir": dataDir], as: Bool.self) } ? Data([1]) : nil
}

func mobileClearBiometric(dataDir: String) throws -> Bool {
    let had = try mobileBiometricToken(dataDir: dataDir) != nil
    try mobileCore { try Core.run("biometric_clear", ["private_dir": dataDir]) }
    return had
}

func mobileCommitBiometric(dataDir: String, slotId: UInt64) throws {}

func mobileRollbackBiometric(dataDir: String, slotId: UInt64) throws -> Bool {
    try mobileClearBiometric(dataDir: dataDir)
}

func mobileCheckPassphraseStrength(passphrase: String) -> MobilePassphraseCheck {
    (try? Core.call("passphrase_check", ["passphrase": passphrase], as: MobilePassphraseCheck.self))
        ?? MobilePassphraseCheck(valid: false, score: 0, summary: "")
}

func mobileGeneratePassword(length: UInt32, symbols: Bool, url: String?) throws -> String {
    try mobileCore { try Core.call("gen_password", ["length": length, "symbols": symbols], as: String.self) }
}

func mobileGeneratePassphrase(words: UInt32) throws -> String {
    try mobileCore { try Core.call("gen_password", ["words": words], as: String.self) }
}

func mobileItemSchemas() -> [MobileItemSchema] {
    (try? Core.call("schemas", as: [MobileItemSchema].self)) ?? []
}