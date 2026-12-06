import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers

/// One row of the list: an item and the vault it came from.
struct Entry: Identifiable, Hashable, Sendable {
    let vault: VaultRecord
    let hit: ViewerHit

    var id: String { Identities.recordID(vault: vault.id, item: hit.itemId) }
    var isPasskey: Bool { hit.passkeyRpId != nil }

    /// What the search field matches: title, username, sites, relying party.
    func matches(_ query: String) -> Bool {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !words.isEmpty else { return true }
        let text = ([hit.title, hit.username ?? "", hit.passkeyRpId ?? ""] + hit.urls)
            .joined(separator: " ").lowercased()
        return words.allSatisfy { text.contains($0) }
    }

    static func == (a: Entry, b: Entry) -> Bool { a.id == b.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

@MainActor
@Observable
final class AppModel {
    enum State: Equatable {
        /// No vault on this phone yet.
        case empty
        case locked
        case unlocked
    }

    private(set) var state: State = .empty
    private(set) var records: [VaultRecord] = []
    private(set) var entries: [Entry] = []
    private(set) var phoneKey: PhoneKey?
    private var open: [OpenVault] = []
    var message: String?
    var busy = false

    init() {
        reload()
    }

    func reload() {
        records = VaultLibrary.records()
        if records.isEmpty {
            lock()
            state = .empty
        } else if state == .empty {
            state = .locked
        }
        do {
            phoneKey = try Self.loadPhoneKey()
        } catch {
            message = error.localizedDescription
        }
    }

    /// This phone's key, made on first launch.
    private static func loadPhoneKey() throws -> PhoneKey {
        if let secret = try Keychain.phoneKey() {
            return try phoneKeyRestore(secret: secret)
        }
        let key = try phoneKeyNew()
        try Keychain.setPhoneKey(key.secret)
        return key
    }

    func handle(for entry: Entry) -> ViewerHandle? {
        open.first { $0.record.id == entry.vault.id }?.handle
    }

    func unlock() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let (open, failed) = try await VaultLibrary.unlock(reason: "Unlock your vaults")
            self.open = open
            entries = open.flatMap { vault in
                ((try? vault.handle.list()) ?? []).map { Entry(vault: vault.record, hit: $0) }
            }
            .sorted { $0.hit.title.localizedStandardCompare($1.hit.title) == .orderedAscending }
            state = .unlocked
            if let (record, error) = failed.first {
                message = "\(record.label): \(Self.describe(error))"
            }
            await Identities.publish(open)
        } catch {
            message = Self.describe(error)
        }
    }

    func lock() {
        open = []
        entries = []
        if state == .unlocked { state = .locked }
    }

    /// Imports a `.dbmobile` file the desktop wrote for this phone.
    func importFile(_ url: URL) async {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let label = url.deletingPathExtension().lastPathComponent
            let record = try VaultLibrary.importExport(data, label: label)
            // An export waiting in this app's Documents (or AirDrop's inbox
            // there) is done with: only this phone could open it anyway.
            if waitingExports().contains(url) { try? FileManager.default.removeItem(at: url) }
            message = "Added \(record.label). Unlock to see it."
            lock()
            state = .locked
            reload()
        } catch {
            message = Self.describe(error)
        }
    }

    /// Exports waiting in Documents (Files → On My iPhone → Deadbolt, or an
    /// AirDrop's inbox).
    func waitingExports() -> [URL] {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return [docs, docs.appendingPathComponent("Inbox")].flatMap { dir in
            ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
                .filter { $0.pathExtension == "dbmobile" }
        }
    }

    func remove(_ record: VaultRecord) async {
        do {
            try VaultLibrary.remove(record)
            await Identities.clear()
            lock()
            reload()
        } catch {
            message = Self.describe(error)
        }
    }

    static func describe(_ error: Error) -> String {
        if let error = error as? ViewerError { return error.advice }
        return error.localizedDescription
    }
}

extension UTType {
    /// A Deadbolt mobile export (`deadbolt mobile export`).
    static let deadboltExport = UTType(exportedAs: "anomaly.deadbolt.mobile-export")
}
