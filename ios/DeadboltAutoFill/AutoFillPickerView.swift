import SwiftUI

/// The extension's sheet: Face ID first, then the matching logins, passkeys
/// or codes (or the passkey-save confirmation), and search over the rest.
struct AutoFillPickerView: View {
    @Bindable var model: AutoFillModel

    var body: some View {
        NavigationStack {
            Group {
                switch model.phase {
                case .locked, .unlocking:
                    locked
                case .unavailable(let message):
                    unavailable(message)
                case .ready:
                    if case .registration(let req) = model.request {
                        registration(req)
                    } else if case .identity = model.request {
                        ProgressView()
                    } else {
                        list
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.background)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.cancel() } }
            }
        }
        .tint(Theme.accent)
        .task { await model.unlock() }
    }

    private var title: String {
        switch model.request {
        case .passkeys(let rpId, _, _, _): rpId
        case .registration: "Save passkey"
        case .oneTimeCodes: "One-time codes"
        default: "Deadbolt"
        }
    }

    private var locked: some View {
        VStack(spacing: 20) {
            DeadboltMark(size: 56)
            Text("Unlock to fill").font(.headline)
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Use Face ID", systemImage: "faceid")
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.phase == .unlocking)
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
            if model.query.isEmpty, !model.suggested.isEmpty {
                Section("Suggested") {
                    ForEach(model.suggested) { row($0) }
                }
            }
            Section(model.query.isEmpty ? "All" : "Results") {
                ForEach(model.results) { row($0) }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .searchable(text: $model.query, placement: .navigationBarDrawer(displayMode: .always))
        .overlay {
            if model.results.isEmpty && model.suggested.isEmpty {
                ContentUnavailableView.search(text: model.query)
            }
        }
    }

    private func row(_ entry: AutoFillEntry) -> some View {
        Button {
            model.choose(entry)
        } label: {
            HStack(spacing: 12) {
                KindTile(kind: entry.isPasskey ? "passkey" : "login", title: entry.hit.title, size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.hit.title).font(.body.weight(.medium)).foregroundStyle(.primary).lineLimit(1)
                    Text([entry.hit.username, entry.isPasskey ? "Passkey" : nil, model.vaults.count > 1 ? model.vaultName(entry.vaultId) : nil]
                        .compactMap { $0 }.joined(separator: " · "))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
                if entry.isPasskey {
                    Image(systemName: "person.badge.key").foregroundStyle(Theme.accent)
                }
            }
        }
        .listRowBackground(Theme.surface)
        .accessibilityElement(children: .combine)
    }

    private func registration(_ req: OutboxPasskeyRequest) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(spacing: 14) {
                KindTile(kind: "passkey", title: req.rpId, size: 48)
                VStack(alignment: .leading, spacing: 3) {
                    Text(req.rpId).font(.title3.weight(.semibold))
                    Text(req.username).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            if model.vaults.count > 1 {
                Picker("Save to", selection: $model.registrationVaultId) {
                    ForEach(model.vaults) { Text($0.name).tag(Optional($0.id)) }
                }
                .pickerStyle(.menu)
            }
            Text("The passkey's private key is made and kept by Deadbolt. Open Deadbolt afterwards to sync it to your other devices.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            Spacer()
            Button {
                model.register()
            } label: {
                Text("Save passkey").font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(20)
    }
}