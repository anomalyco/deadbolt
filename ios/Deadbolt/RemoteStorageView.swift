import SwiftUI

/// A vault's storage: its S3, R2 or WebDAV remote, and its ID (which, with
/// the recovery kit and the remote, rebuilds it).
struct RemoteStorageView: View {
    @Environment(AppModel.self) private var model
    let vaultId: String
    @State private var remote: MobileRemoteInfo?
    @State private var editingRemote = false

    var body: some View {
        List {
            Section {
                if let remote {
                    LabeledContent("Storage", value: remote.kind.uppercased())
                    LabeledContent("Location") { Text(remote.bucket.map { "\(remote.url) › \($0)" } ?? remote.url).font(.footnote) }
                    if let last = remote.lastSync {
                        LabeledContent("Last sync") {
                            Text(Date(timeIntervalSince1970: TimeInterval(last)), format: .relative(presentation: .named))
                        }
                    }
                }
                Button(remote == nil ? "Set up storage" : "Change storage") { editingRemote = true }
                    .foregroundStyle(.primary)
                if remote != nil {
                    Button("Stop syncing", role: .destructive) { removeRemote() }
                }
            }
            Section("Vault ID") {
                Button {
                    model.copy(vaultId, label: "Vault ID", policy: .publicValue)
                } label: {
                    Text(vaultId).font(.code(.footnote)).foregroundStyle(.primary)
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("Storage")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .sheet(isPresented: $editingRemote) {
            RemoteSheet(vaultId: vaultId, existing: remote) { saved in remote = saved }
                .trackedSheet()
        }
    }

    private func load() async {
        let id = vaultId
        do {
            remote = try await model.run { try $0.getRemote(vault: id) }
        } catch {
            model.report(error)
        }
    }

    private func removeRemote() {
        let id = vaultId
        Task {
            do {
                try await model.mutate(vault: id) { try $0.removeRemote(vault: id) }
                remote = nil
                await model.reloadVaults()
            } catch { model.report(error) }
        }
    }
}

/// Sets a vault's S3, R2 or WebDAV storage. Secrets are typed fresh each time:
/// Deadbolt never shows a saved one back.
struct RemoteSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vaultId: String
    let onSave: (MobileRemoteInfo) -> Void
    @State private var draft: RemoteDraft
    @State private var busy = false
    @State private var error: String?

    init(vaultId: String, existing: MobileRemoteInfo?, onSave: @escaping (MobileRemoteInfo) -> Void) {
        self.vaultId = vaultId
        self.onSave = onSave
        _draft = State(initialValue: RemoteDraft(existing))
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    if let error { InlineError(message: error) }
                    RemoteFields(draft: $draft)
                }
                .padding(20)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(Theme.background)
            .navigationTitle("Storage")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if busy { ProgressView() } else {
                        Button("Save") { save() }.disabled(draft.config == nil)
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy)
    }

    private func save() {
        guard let config = draft.config else { return }
        let id = vaultId
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                let info = try await model.mutate(vault: id) { try $0.setRemote(vault: id, config: config) }
                onSave(info)
                await model.reloadVaults()
                await model.syncNow(quiet: true)
                dismiss()
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }
}