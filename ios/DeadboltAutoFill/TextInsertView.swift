import AuthenticationServices
import Foundation
import Observation
import SwiftUI

/// Model for the long-press AutoFill "Insert text" menu.
/// Runs Face ID before opening any vault pack and reads secrets only when the
/// user picks a field to insert. the core runs off the main actor; `finish`
/// completes the request once.
@MainActor
@Observable
final class TextInsertModel {
    enum Phase: Equatable {
        case locked, unlocking, ready, unavailable(String)
    }

    private let complete: @MainActor (String) -> Void
    private let cancelAction: @MainActor (ASExtensionError.Code) -> Void

    private(set) var phase = Phase.locked
    private(set) var isCompleting = false
    /// A password or code is being read in the background.
    private(set) var isWorking = false
    private(set) var entries: [AutoFillEntry] = []
    private(set) var vaults: [VaultManifest.Entry] = []
    private var handles: [String: ViewerHandle] = [:]
    var query = ""
    var navigationPath: [AutoFillEntry] = []

    init(
        complete: @escaping @MainActor (String) -> Void,
        cancel: @escaping @MainActor (ASExtensionError.Code) -> Void
    ) {
        self.complete = complete
        self.cancelAction = cancel
    }

    var results: [AutoFillEntry] {
        let terms = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !terms.isEmpty else { return entries }
        return entries.filter { entry in
            let haystack = ([entry.hit.title, entry.hit.username ?? "", entry.hit.passkeyRpId ?? ""] + entry.hit.urls)
                .joined(separator: " ")
                .lowercased()
            return terms.allSatisfy { haystack.contains($0) }
        }
    }

    func vaultName(_ id: String) -> String {
        vaults.first { $0.id == id }?.name ?? String(localized: "Vault")
    }

    func unlock() async {
        guard phase == .locked, !isCompleting else { return }
        phase = .unlocking
        do {
            let opened = try await AutoFillVaultLoader.unlock(reason: String(localized: "Insert from Deadbolt"))
            guard !isCompleting else { return }
            vaults = opened.vaults
            handles = opened.handles
            let loaded = try await AutoFillVaultLoader.background {
                try opened.vaults.flatMap { vault -> [AutoFillEntry] in
                    guard let handle = opened.handles[vault.id] else { return [] }
                    return try handle.list().filter(Self.hasInsertableValue).map { AutoFillEntry(vaultId: vault.id, hit: $0) }
                }
            }
            guard !isCompleting else { return }
            entries = loaded
            phase = .ready
        } catch AutoFillVaultLoadError.cancelled {
            phase = .locked
            finishCancelled(.userCanceled)
        } catch AutoFillVaultLoadError.notInteractive {
            phase = .locked
        } catch AutoFillVaultLoadError.unavailable(let message) {
            clearSensitiveState()
            phase = .unavailable(message)
        } catch {
            guard !isCompleting else { return }
            clearSensitiveState()
            phase = .unavailable(AutoFillModel.describe(error))
        }
    }

    func insertUsername(of entry: AutoFillEntry) {
        guard !isCompleting, let username = entry.hit.username, !username.isEmpty else { return }
        finish(with: username)
    }

    func insertPassword(of entry: AutoFillEntry) {
        insert(entry) { handle in
            let itemId = entry.hit.itemId
            guard let password = try handle.fillSecret(itemId: itemId).password(), !password.isEmpty else {
                throw ViewerError.InvalidInput(message: String(localized: "This item has no password."))
            }
            let nowMs = AutoFillVaultLoader.nowMs
            _ = try? handle.touchUsed(itemId: itemId, usedUnix: nowMs / 1000, nowMs: nowMs)
            return password
        }
    }

    func insertOneTimeCode(of entry: AutoFillEntry) {
        insert(entry) { handle in
            guard let totp = try handle.totpCode(itemId: entry.hit.itemId, nowUnix: AutoFillVaultLoader.nowUnix),
                  !totp.code.isEmpty
            else {
                throw ViewerError.InvalidInput(message: String(localized: "This item has no one-time code."))
            }
            return totp.code
        }
    }

    /// Reads one value off the main actor and inserts it, once.
    private func insert(_ entry: AutoFillEntry, read: @escaping @Sendable (ViewerHandle) throws -> String) {
        guard !isCompleting, !isWorking else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let handle = try handle(for: entry)
                let text = try await AutoFillVaultLoader.background { try read(handle) }
                finish(with: text)
            } catch {
                guard !isCompleting else { return }
                clearSensitiveState()
                phase = .unavailable(AutoFillModel.describe(error))
                navigationPath.removeAll()
            }
        }
    }

    func cancel() {
        finishCancelled(.userCanceled)
    }

    private func finish(with text: String) {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        complete(text)
    }

    private func finishCancelled(_ code: ASExtensionError.Code) {
        guard !isCompleting else { return }
        isCompleting = true
        clearSensitiveState()
        cancelAction(code)
    }

    private func clearSensitiveState() {
        handles.removeAll()
    }

    private func handle(for entry: AutoFillEntry) throws -> ViewerHandle {
        guard let handle = handles[entry.vaultId] else { throw ViewerError.NotFound }
        return handle
    }

    nonisolated private static func hasInsertableValue(_ hit: ViewerHit) -> Bool {
        let hasUsername = hit.username.map { !$0.isEmpty } ?? false
        return hasUsername || hit.hasPassword || hit.hasTotp
    }
}

/// Picker for the system AutoFill text-insertion flow: unlock with Face ID,
/// pick an item, then pick which value to insert (username, password, or code).
struct TextInsertView: View {
    @Bindable var model: TextInsertModel

    var body: some View {
        NavigationStack(path: $model.navigationPath) {
            Group {
                switch model.phase {
                case .locked, .unlocking:
                    locked
                case .unavailable(let message):
                    unavailable(message)
                case .ready:
                    list
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle("Insert text")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { model.cancel() }
                        .disabled(model.isCompleting)
                }
            }
            .navigationDestination(for: AutoFillEntry.self) { entry in
                TextInsertFieldsView(model: model, entry: entry)
            }
        }
    }

    private var locked: some View {
        VStack(spacing: 20) {
            DeadboltMark(size: 56)
            Text("Unlock to insert").font(.headline)
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Use \(Biometrics.label)", systemImage: Biometrics.symbol)
            }
            .prominentAction()
            .disabled(model.phase == .unlocking || model.isCompleting)
            .padding(.horizontal, 24)
        }
    }

    private func unavailable(_ message: String) -> some View {
        ContentUnavailableView {
            Label("AutoFill unavailable", systemImage: "lock.trianglebadge.exclamationmark")
        } description: {
            Text(message)
        }
    }

    private var list: some View {
        List {
            ForEach(model.results) { entry in
                NavigationLink(value: entry) {
                    HStack(spacing: 12) {
                        KindTile(kind: entry.isPasskey ? "passkey" : "login", title: entry.hit.title, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.hit.title)
                                .font(.body.weight(.medium))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            let subtitle = [
                                entry.hit.username.flatMap { $0.isEmpty ? nil : $0 },
                                model.vaults.count > 1 ? model.vaultName(entry.vaultId) : nil,
                            ]
                            .compactMap { $0 }
                            .joined(separator: " · ")
                            if !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                }
            }
            .disabled(model.isCompleting)
        }
        .listStyle(.insetGrouped)
        .searchable(text: $model.query, placement: .navigationBarDrawer(displayMode: .always))
        .overlay {
            if model.results.isEmpty {
                ContentUnavailableView.search(text: model.query)
            }
        }
    }
}

private struct TextInsertFieldsView: View {
    let model: TextInsertModel
    let entry: AutoFillEntry

    var body: some View {
        List {
            Section {
                if let username = entry.hit.username, !username.isEmpty {
                    Button {
                        model.insertUsername(of: entry)
                    } label: {
                        LabeledContent {
                            Image(systemName: "person")
                                .foregroundStyle(.secondary)
                        } label: {
                            Text("Username")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(username)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                        }
                    }
                }
                if entry.hit.hasPassword {
                    Button {
                        model.insertPassword(of: entry)
                    } label: {
                        LabeledContent {
                            Image(systemName: "key")
                                .foregroundStyle(.secondary)
                        } label: {
                            Text("Password")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("••••••••••••")
                                .foregroundStyle(.primary)
                        }
                    }
                }
                if entry.hit.hasTotp {
                    Button {
                        model.insertOneTimeCode(of: entry)
                    } label: {
                        LabeledContent {
                            Image(systemName: "number")
                                .foregroundStyle(.secondary)
                        } label: {
                            Text("One-time code")
                                .foregroundStyle(.primary)
                        }
                    }
                }
            }
            .disabled(model.isCompleting || model.isWorking || model.phase != .ready)
        }
        .listStyle(.insetGrouped)
        .navigationTitle(entry.hit.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { model.cancel() }
                    .disabled(model.isCompleting)
            }
        }
    }
}