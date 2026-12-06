import Foundation
import LocalAuthentication

/// A vault on this phone: the pack in the App Group container, its keys in
/// the Keychain, and this record (no secrets) beside the packs.
struct VaultRecord: Codable, Identifiable, Equatable, Sendable {
    /// 64 hex digits; the pack's directory under `vaults/`.
    var id: String
    /// The export's file name, which the desktop names after the vault.
    var label: String
    var generation: UInt64
    var itemCount: UInt64
    var expiresUnix: UInt64
    var importedUnix: UInt64

    var expires: Date { Date(timeIntervalSince1970: TimeInterval(expiresUnix)) }

    func isExpired(at now: Date = .now) -> Bool {
        UInt64(now.timeIntervalSince1970) >= expiresUnix
    }
}

/// An unlocked vault: its record and the viewer open on its pack.
struct OpenVault: Sendable {
    let record: VaultRecord
    let handle: ViewerHandle
}

/// Where the app and the AutoFill extension find vaults, and the one way
/// either opens them.
enum VaultLibrary {
    /// From Info.plist (`DeadboltAppGroup`, `group.$(DEADBOLT_BUNDLE_ID)`).
    static var appGroup: String {
        Bundle.main.object(forInfoDictionaryKey: "DeadboltAppGroup") as? String ?? "group.anomaly.deadbolt.ios"
    }

    /// The App Group container, which the extension shares; the app's own
    /// Application Support when the group isn't provisioned (a build signed
    /// without it), where the extension can't follow.
    static var root: URL {
        if let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            return group
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Deadbolt", isDirectory: true)
    }

    static var vaultsDir: URL { root.appendingPathComponent("vaults", isDirectory: true) }
    private static var recordsFile: URL { root.appendingPathComponent("vaults.json") }

    static func records() -> [VaultRecord] {
        guard let data = try? Data(contentsOf: recordsFile),
              let records = try? JSONDecoder().decode([VaultRecord].self, from: data)
        else { return [] }
        return records.sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
    }

    static func save(_ records: [VaultRecord]) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(records)
        try data.write(to: recordsFile, options: [.atomic, .completeFileProtection])
    }

    static var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    /// Opens a desktop export (`deadbolt mobile export --to <phone key>`)
    /// with this phone's key: installs the pack, keeps the bundle in the
    /// Keychain behind biometrics, and records the vault.
    static func importExport(_ data: Data, label: String) throws -> VaultRecord {
        guard let secret = try Keychain.phoneKey() else {
            throw LibraryError.noPhoneKey
        }
        try FileManager.default.createDirectory(at: vaultsDir, withIntermediateDirectories: true)
        let imported = try deadboltImport(
            vaultsDir: vaultsDir.path, export: data, phoneSecretBytes: secret, nowUnix: now
        )
        try Keychain.setBundle(imported.bundle, vault: imported.vaultId)
        let record = VaultRecord(
            id: imported.vaultId,
            label: label,
            generation: imported.generation,
            itemCount: imported.itemCount,
            expiresUnix: imported.expiresUnix,
            importedUnix: now
        )
        var all = records().filter { $0.id != record.id }
        all.append(record)
        try save(all)
        return record
    }

    static func remove(_ record: VaultRecord) throws {
        try Keychain.deleteBundle(vault: record.id)
        try? FileManager.default.removeItem(at: vaultsDir.appendingPathComponent(record.id))
        try save(records().filter { $0.id != record.id })
    }

    /// Asks for Face ID or Touch ID once, then opens every vault whose keys
    /// it releases. A vault that fails to open is reported, not fatal.
    static func unlock(reason: String) async throws -> (open: [OpenVault], failed: [(VaultRecord, Error)]) {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
            throw LibraryError.noBiometrics(policyError?.localizedDescription)
        }
        try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        var open: [OpenVault] = []
        var failed: [(VaultRecord, Error)] = []
        for record in records() {
            do {
                guard let bundle = try Keychain.bundle(vault: record.id, context: context) else {
                    throw LibraryError.keysMissing
                }
                let dir = vaultsDir.appendingPathComponent(record.id).path
                open.append(OpenVault(record: record, handle: try ViewerHandle.open(vaultDir: dir, bundle: bundle, nowUnix: now)))
            } catch {
                failed.append((record, error))
            }
        }
        context.invalidate()
        return (open, failed)
    }
}

/// The FFI's import, under a name that doesn't shadow the library's own.
private func deadboltImport(vaultsDir: String, export: Data, phoneSecretBytes: Data, nowUnix: UInt64) throws -> ImportedVault {
    try importExport(vaultsDir: vaultsDir, export: export, phoneSecretBytes: phoneSecretBytes, nowUnix: nowUnix)
}

enum LibraryError: LocalizedError {
    case noPhoneKey
    case noBiometrics(String?)
    case keysMissing

    var errorDescription: String? {
        switch self {
        case .noPhoneKey:
            return "This phone has no key yet. Open Deadbolt to make one."
        case let .noBiometrics(why):
            return "Deadbolt unlocks with Face ID or Touch ID. Set one up in Settings." + (why.map { " (\($0))" } ?? "")
        case .keysMissing:
            return "This vault's keys are gone from the Keychain. Export it from your computer again."
        }
    }
}

extension ViewerError {
    /// What to tell the person, in the app's words.
    var advice: String {
        switch self {
        case .Expired:
            return "These keys expired. Export the vault from your computer again."
        case .WrongKey:
            return "This export was sealed to another phone's key, or it was altered."
        case .PackNotFound:
            return "The vault's data is missing. Export it from your computer again."
        default:
            return localizedDescription
        }
    }
}
