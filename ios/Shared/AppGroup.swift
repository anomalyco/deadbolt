import Foundation

/// The App Group container Deadbolt.app and DeadboltAutoFill.appex share:
/// the Rust data directory and a secret-free `vaults.json` manifest telling
/// the extension which vault packs exist.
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

    /// `<container>/deadbolt`: the `dataDir` every `mobile*` call takes.
    static func dataDirectory(fileManager: FileManager = .default) throws -> URL {
        let root = try containerURL(fileManager: fileManager)
        let dir = root.appending(path: "deadbolt", directoryHint: .isDirectory)
        try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func manifestURL(fileManager: FileManager = .default) throws -> URL {
        manifestURL(in: try dataDirectory(fileManager: fileManager))
    }

    static func manifestURL(in dataDir: URL) -> URL {
        dataDir.appending(path: "vaults.json")
    }

    private static func containerURL(fileManager: FileManager) throws -> URL {
        if let url = fileManager.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            return url
        }
        #if targetEnvironment(simulator)
        // An unsigned Simulator build has no App Group: keep the app usable
        // on its own (AutoFill then sees nothing, which is the honest result).
        return try fileManager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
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