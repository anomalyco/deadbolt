import Foundation

/// Deadbolt's on-disk containers:
/// - `privateDataDirectory()`: `Deadbolt.app`'s private
///   `Application Support/deadbolt2` holding `device/` (`local-*.sealed`,
///   `biometric-*.slot`) and full vault logs (`members.log`, `wal-*.log`,
///   `local-*.sealed`). Never accessible to `DeadboltAutoFill.appex`.
/// - `dataDirectory()`: the shared App Group `<container>/deadbolt2` holding
///   ONLY `vaults.json`, `v/<id>/gen-<n>.pack`, and `v/<id>/outbox/`.
///
/// Both directories are created with `FileProtectionType.complete` and
/// `isExcludedFromBackup = true`.
enum AppGroup {
    static let identifier = infoString("AppGroupIdentifier") ?? "group.anomaly.deadbolt.ios"

    enum Failure: Error, Equatable, CustomStringConvertible {
        case containerUnavailable(String)
        var description: String {
            switch self {
            case .containerUnavailable(let id):
                "The shared container \(id) is unavailable. Check the App Group entitlement."
            }
        }
    }

    /// `Deadbolt.app`-private `Application Support/deadbolt2`.
    static func privateDataDirectory(fileManager: FileManager = .default) throws -> URL {
        let support = try fileManager.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let dir = support.appending(path: "deadbolt2", directoryHint: .isDirectory)
        try createProtectedDirectory(at: dir, fileManager: fileManager)
        return dir
    }

    /// `<container>/deadbolt2`: shared App Group directory holding `vaults.json`,
    /// `v/<id>/gen-<n>.pack`, and `v/<id>/outbox/`.
    static func dataDirectory(fileManager: FileManager = .default) throws -> URL {
        let dir = try sharedRootDirectory(fileManager: fileManager)
        try createProtectedDirectory(at: dir, fileManager: fileManager)
        return dir
    }

    /// The old (Rust) Deadbolt app's private store, `Application Support/deadbolt`
    /// (`device/`, `v/<id>/` logs). Read only, never created or changed.
    static func legacyPrivateDirectory(fileManager: FileManager = .default) -> URL? {
        (try? fileManager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false))?
            .appending(path: "deadbolt", directoryHint: .isDirectory)
    }

    /// The old app's App Group store, `<container>/deadbolt` (`v/<id>/gen-<n>.pack`, outbox).
    static func legacySharedDirectory(fileManager: FileManager = .default) -> URL? {
        fileManager.containerURL(forSecurityApplicationGroupIdentifier: identifier)?
            .appending(path: "deadbolt", directoryHint: .isDirectory)
    }

    static func manifestURL(fileManager: FileManager = .default) throws -> URL {
        manifestURL(in: try dataDirectory(fileManager: fileManager))
    }

    static func manifestURL(in dataDir: URL) -> URL {
        dataDir.appending(path: "vaults.json")
    }

    /// Applies `NSFileProtectionComplete` and `isExcludedFromBackup = true` to a
    /// single non-symlink file or directory.
    static func protectItem(at url: URL, fileManager: FileManager = .default) {
        guard (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]))?.isSymbolicLink == false else { return }
        let path = url.path(percentEncoded: false)
        try? fileManager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: path)
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
    }

    /// Recursively applies `NSFileProtectionComplete` and
    /// `isExcludedFromBackup = true` to `dir` and every non-symlink entry inside.
    static func protectDirectoryRecursively(at dir: URL, fileManager: FileManager = .default) {
        guard fileManager.fileExists(atPath: dir.path(percentEncoded: false)) else { return }
        protectItem(at: dir, fileManager: fileManager)
        guard let enumerator = fileManager.enumerator(
            at: dir, includingPropertiesForKeys: [.isSymbolicLinkKey], options: []
        ) else { return }
        for case let item as URL in enumerator {
            protectItem(at: item, fileManager: fileManager)
        }
    }

    private static func createProtectedDirectory(at dir: URL, fileManager: FileManager) throws {
        try fileManager.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        protectItem(at: dir, fileManager: fileManager)
    }

    private static func sharedRootDirectory(fileManager: FileManager) throws -> URL {
        if let url = fileManager.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            return url.appending(path: "deadbolt2", directoryHint: .isDirectory)
        }
        #if targetEnvironment(simulator)
        // An unsigned Simulator build has no App Group: keep the app usable
        // on its own while keeping private and shared directories distinct.
        let support = try fileManager.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        return support.appending(path: "deadbolt2-shared", directoryHint: .isDirectory)
        #else
        throw Failure.containerUnavailable(identifier)
        #endif
    }

    static func infoString(_ key: String) -> String? {
        (Bundle.main.object(forInfoDictionaryKey: key) as? String).flatMap { $0.isEmpty ? nil : $0 }
    }
}

/// What the extension needs to open each vault's pack, minus the key: names,
/// directories and expiry. The key bundles live in the Keychain.
struct VaultManifest: Codable, Equatable, Sendable {
    struct Entry: Codable, Equatable, Sendable, Identifiable {
        var id: String
        var name: String
        /// The vault directory relative to the data directory (`v/<id>`).
        var path: String
        var generation: UInt64
        var itemCount: UInt64
        var expiresUnix: UInt64
        var isDefault: Bool

        func directory(in dataDir: URL) -> URL {
            path.hasPrefix("/") ? URL(filePath: path) : dataDir.appending(path: path, directoryHint: .isDirectory)
        }
    }

    var vaults: [Entry] = []
    var updatedUnix: UInt64 = 0

    static func load(from url: URL) throws -> VaultManifest {
        guard FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) else {
            return VaultManifest()
        }
        return try JSONDecoder().decode(VaultManifest.self, from: Data(contentsOf: url))
    }

    func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        try encoder.encode(self).write(to: url, options: [.atomic, .completeFileProtection])
        AppGroup.protectItem(at: url)
    }

    /// Inserts or replaces one vault's entry, keeping the list sorted by name.
    mutating func upsert(_ entry: Entry, now: UInt64) {
        vaults.removeAll { $0.id == entry.id }
        vaults.append(entry)
        vaults.sort { ($0.isDefault ? 0 : 1, $0.name.lowercased()) < ($1.isDefault ? 0 : 1, $1.name.lowercased()) }
        updatedUnix = now
    }

    /// Drops vaults this device no longer holds, returning their ids.
    @discardableResult
    mutating func retain(ids: Set<String>) -> Set<String> {
        let dropped = Set(vaults.map(\.id)).subtracting(ids)
        vaults.removeAll { dropped.contains($0.id) }
        return dropped
    }

    /// `vaultDir` relative to `dataDir` when it lies inside it.
    static func relativePath(of vaultDir: String, in dataDir: URL) -> String {
        let base = dataDir.standardizedFileURL.path(percentEncoded: false)
        let prefix = base.hasSuffix("/") ? base : base + "/"
        let dir = URL(filePath: vaultDir).standardizedFileURL.path(percentEncoded: false)
        return dir.hasPrefix(prefix) ? String(dir.dropFirst(prefix.count)) : vaultDir
    }
}