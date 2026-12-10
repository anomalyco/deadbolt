import SwiftUI

/// One vault: its name, whether it's the default, the devices that hold it
/// and its remote storage.
struct VaultSettingsView: View {
    @Environment(AppModel.self) private var model
    let vaultId: String
    @State private var name = ""
    @State private var remote: MobileRemoteInfo?
    @State private var remoteLoaded = false
    @State private var devices: [MobileDeviceInfo] = []
    @State private var editingRemote = false
    /// Opens the remote storage sheet once the screen has loaded.
    private let editsRemote: Bool
    @State private var confirmingRemoval = false
    @State private var busy = false
    @FocusState private var nameFocused: Bool

    init(vaultId: String, editsRemote: Bool = false) {
        self.vaultId = vaultId
        self.editsRemote = editsRemote
    }

    private var vault: MobileVaultInfo? { model.vaults.first { $0.id == vaultId } }

    var body: some View {
        Form {
            if let error = vault?.error {
                Section { InlineError(message: error) }
            }
            if model.recoveryKitUnsaved(vaultId) {
                Section {
                    Label {
                        Text("Recovery kit not saved")
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                } footer: {
                    Text("Its 24 words can't be shown again. Add another device to this vault, or create a new vault while this one is still empty.")
                }
            }
            vaultSection
            devicesSection
            remoteSection
        }
        .readableWidth(720)
        .navigationTitle(vault?.name ?? "Vault")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { await load() }
        .task {
            guard editsRemote else { return }
            // After the push settles: UIKit drops a sheet presented mid-push.
            try? await Task.sleep(for: .milliseconds(700))
            editingRemote = true
        }
        .onAppear { name = vault?.name ?? "" }
        .onChange(of: vault?.name) { _, synced in
            if !nameFocused, let synced { name = synced }
        }
        .onChange(of: nameFocused) { _, focused in if !focused { rename() } }
        .sheet(isPresented: $editingRemote) {
            RemoteStorageSheet(vaultId: vaultId, existing: remote) { saved in remote = saved }
                .environment(model)
        }
        .confirmationDialog("Remove remote storage?", isPresented: $confirmingRemoval, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { removeRemote() }
        }
    }

    // MARK: - Sections

    private var vaultSection: some View {
        Section {
            LabeledContent("Name") {
                TextField("Name", text: $name, prompt: Text("Required"))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($nameFocused)
                    .onChange(of: name) { _, typed in
                        let normalized = VaultName.normalize(typed)
                        if normalized != typed { name = normalized }
                    }
                    .onSubmit { nameFocused = false }
                    .disabled(busy)
            }
            Toggle("Default vault", isOn: Binding(
                get: { vault?.isDefault ?? false },
                set: { if $0 { setDefault() } }
            ))
            .disabled(vault?.isDefault != false || busy)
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

    private var devicesSection: some View {
        Section("Devices") {
            ForEach(devices) { device in
                LabeledContent {
                    if device.isThisDevice {
                        Text("This \(UIDevice.current.model)")
                    } else if let seen = device.lastSeen {
                        Text(Date(timeIntervalSince1970: TimeInterval(seen)), format: .relative(presentation: .named))
                    }
                } label: {
                    Text(device.name.map { ApprovalDisplay.clean($0, limit: 80) } ?? String(device.id.prefix(8)))
                }
            }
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
                Button("Change remote storage") { editingRemote = true }
                    .disabled(busy)
                Button("Remove remote storage", role: .destructive) { confirmingRemoval = true }
                    .disabled(busy)
            } else if remoteLoaded {
                Button("Set up remote storage") { editingRemote = true }
            }
        } header: {
            Text("Remote storage")
        } footer: {
            Text("Only encrypted, signed data is stored there.")
        }
    }

    // MARK: - Actions

    private func load() async {
        let id = vaultId
        do {
            let (info, list) = try await model.run { session in
                (try session.getRemote(vault: id), try session.listDevices(vault: id))
            }
            remote = info
            remoteLoaded = true
            devices = list.sorted {
                ($0.isThisDevice ? 0 : 1, $0.name ?? "") < ($1.isThisDevice ? 0 : 1, $1.name ?? "")
            }
        } catch {
            model.report(error)
        }
    }

    /// Renames once editing ends, if the name is valid and new; anything
    /// else puts the current name back.
    private func rename() {
        let id = vaultId, newName = name
        guard let current = vault?.name else { return }
        guard !busy, VaultName.isValid(newName), newName != current else {
            name = current
            return
        }
        busy = true
        Task {
            defer { busy = false }
            do {
                _ = try await model.mutate(vault: id) { try $0.renameVault(vault: id, newName: newName) }
                await model.reloadVaults()
            } catch {
                name = vault?.name ?? current
                model.report(error)
            }
        }
    }

    private func setDefault() {
        let id = vaultId
        busy = true
        Task {
            defer { busy = false }
            do {
                _ = try await model.mutate { try $0.setDefaultVault(vault: id) }
                await model.reloadVaults()
            } catch {
                model.report(error)
            }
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
            .navigationTitle("Remote storage")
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