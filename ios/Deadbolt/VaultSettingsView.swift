import SwiftUI

/// One vault: name, default, remote storage and the devices that hold it.
struct VaultSettingsView: View {
    @Environment(AppModel.self) private var model
    let vaultId: String
    @State private var name = ""
    @State private var remote: MobileRemoteInfo?
    @State private var devices: [MobileDeviceInfo] = []
    @State private var editingRemote = false

    private var vault: MobileVaultInfo? { model.vaults.first { $0.id == vaultId } }

    var body: some View {
        List {
            Section("Name") {
                TextField("Vault name", text: $name)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: name) { _, typed in name = VaultName.normalize(typed) }
                    .onSubmit(rename)
                    .submitLabel(.done)
                if vault?.isDefault == false {
                    Button("Make default vault") { setDefault() }
                }
            }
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
                Button(remote == nil ? "Set up remote storage" : "Change remote storage") { editingRemote = true }
                if remote != nil {
                    Button("Stop syncing this vault", role: .destructive) { removeRemote() }
                }
            } header: {
                Text("Remote storage")
            } footer: {
                Text("Deadbolt stores only encrypted, signed frames there. The storage provider can't read your vault.")
            }
            Section("Devices") {
                ForEach(devices, id: \.id) { device in
                    HStack {
                        Image(systemName: device.isThisDevice ? "iphone" : "laptopcomputer")
                            .foregroundStyle(.secondary)
                            .frame(width: 24)
                        Text(device.name ?? String(device.id.prefix(8)))
                        if device.isThisDevice { Badge(text: "This iPhone", tint: Theme.accent) }
                    }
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
        .navigationTitle(vault?.name ?? "Vault")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .sheet(isPresented: $editingRemote) {
            RemoteSheet(vaultId: vaultId, existing: remote) { saved in remote = saved }
                .trackedSheet()
        }
    }

    private func load() async {
        name = vault?.name ?? ""
        let id = vaultId
        do {
            let (info, list) = try await model.run { session in
                (try session.getRemote(vault: id), try session.listDevices(vault: id))
            }
            remote = info
            devices = list.sorted { ($0.isThisDevice ? 0 : 1, $0.name ?? "") < ($1.isThisDevice ? 0 : 1, $1.name ?? "") }
        } catch {
            model.report(error)
        }
    }

    private func rename() {
        let id = vaultId, newName = name
        guard VaultName.isValid(newName), newName != vault?.name else { return }
        Task {
            do {
                _ = try await model.mutate(vault: id) { try $0.renameVault(vault: id, newName: newName) }
                await model.reloadVaults()
            } catch { model.report(error) }
        }
    }

    private func setDefault() {
        let id = vaultId
        Task {
            do {
                _ = try await model.mutate { try $0.setDefaultVault(vault: id) }
                await model.reloadVaults()
            } catch { model.report(error) }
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
            .navigationTitle("Remote storage")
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