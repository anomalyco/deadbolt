import SwiftUI

/// Settings › Storage: the selected vault's S3, R2 or WebDAV remote, and its
/// ID (which, with the recovery kit and the remote, rebuilds it).
struct VaultStorageView: View {
    @Environment(AppModel.self) private var model
    let vaultId: String
    @State private var remote: MobileRemoteInfo?
    @State private var remoteLoaded = false
    @State private var editingRemote = false
    /// Opens the remote storage sheet once the screen has loaded.
    private let editsRemote: Bool
    @State private var confirmingRemoval = false
    @State private var busy = false

    init(vaultId: String, editsRemote: Bool = false) {
        self.vaultId = vaultId
        self.editsRemote = editsRemote
    }

    private var vault: MobileVaultInfo? { model.vaults.first { $0.id == vaultId } }

    var body: some View {
        Form {
            remoteSection
            Section {
                Button {
                    model.copy(vaultId, label: "Vault ID", policy: .publicValue)
                } label: {
                    LabeledContent("Vault ID") {
                        Text(vaultId)
                            .font(.code(.subheadline))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .foregroundStyle(.primary)
                .accessibilityHint("Copies the vault ID")
            }
        }
        .readableWidth(720)
        .navigationTitle("Storage")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { await load() }
        .task {
            guard editsRemote else { return }
            // After the push settles: UIKit drops a sheet presented mid-push.
            try? await Task.sleep(for: .milliseconds(700))
            editingRemote = true
        }
        .sheet(isPresented: $editingRemote) {
            RemoteStorageSheet(vaultId: vaultId, existing: remote) { saved in remote = saved }
                .environment(model)
        }
        .confirmationDialog(
            String(localized: "Stop syncing \(vault?.name ?? "")?"),
            isPresented: $confirmingRemoval,
            titleVisibility: .visible
        ) {
            Button("Stop syncing", role: .destructive) { removeRemote() }
        }
    }

    @ViewBuilder private var remoteSection: some View {
        Section {
            if let remote {
                LabeledContent("Storage", value: RemoteDraft(remote).kind.rawValue)
                LabeledContent("Location") {
                    Text(remote.bucket.map { "\(remote.url) › \($0)" } ?? remote.url)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
                if let last = remote.lastSync {
                    LabeledContent("Last sync") {
                        Text(Date(timeIntervalSince1970: TimeInterval(last)), format: .relative(presentation: .named))
                    }
                }
                Button("Change storage") { editingRemote = true }
                    .disabled(busy)
                Button("Stop syncing", role: .destructive) { confirmingRemoval = true }
                    .disabled(busy)
            } else if remoteLoaded {
                Button("Set up storage") { editingRemote = true }
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity)
            }
        }
    }

    // MARK: - Actions

    private func load() async {
        let id = vaultId
        do {
            remote = try await model.run { try $0.getRemote(vault: id) }
            remoteLoaded = true
        } catch MobileError.Locked {
        } catch {
            model.report(error)
        }
    }

    private func removeRemote() {
        let id = vaultId
        busy = true
        Task {
            defer { busy = false }
            do {
                try await model.mutate(vault: id) { try $0.removeRemote(vault: id) }
                remote = nil
                await model.reloadVaults()
            } catch {
                model.report(error)
            }
        }
    }
}

/// Sets a vault's S3, R2 or WebDAV storage. Secrets are typed fresh each
/// time: Deadbolt never shows a saved one back.
struct RemoteStorageSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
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
            Form {
                if let error {
                    Section { InlineError(message: error) }
                }
                RemoteFields(draft: $draft)
                    .disabled(busy)
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Storage")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                        .disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if busy {
                        ProgressView().accessibilityLabel("Saving")
                    } else {
                        Button(role: .confirm) { save() }
                            .disabled(draft.config == nil)
                            .accessibilityLabel("Save")
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .trackedSheet(busy: busy)
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { clearSecrets() }
        }
    }

    private func clearSecrets() {
        draft.secretAccessKey = ""
        draft.sessionToken = ""
        draft.password = ""
    }

    private func save() {
        guard let config = draft.config, !busy else { return }
        let id = vaultId
        busy = true
        error = nil
        Task {
            do {
                let info = try await model.mutate(vault: id) { try $0.setRemote(vault: id, config: config) }
                onSave(info)
                await model.reloadVaults()
                busy = false
                dismiss()
                // The first sync can take a while: it runs after the sheet closes.
                model.scheduleAutofillRefresh(syncRemote: true, vault: id)
            } catch {
                busy = false
                self.error = ErrorText.describe(error)
            }
        }
    }
}