import AuthenticationServices
import SwiftUI

/// Settings follows the vault switcher: the selected vault's group first
/// (its name, its storage, Leave or Delete), then this device's settings.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var autofillEnabled: Bool?
    @State private var deviceName = ""
    @State private var vaultName = ""
    @State private var leaving: MobileVaultInfo?
    /// Checked on load and on each return to the foreground, not per render.
    @State private var faceIDAvailable = false
    @State private var faceIDBusy = false
    @State private var faceIDError: String?
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        List {
            if let vault = model.selectedVault { vaultSection(vault) }
            securitySection
            syncSection
            autofillSection
            Section("This device") {
                LabeledContent("Name", value: deviceName)
                LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "–")
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("Settings")
        .toolbar { ToolbarItem(placement: .topBarLeading) { VaultSwitcher() } }
        .task(id: model.revision) { await load() }
        .onChange(of: model.selectedVault, initial: true) { _, vault in vaultName = vault?.name ?? "" }
        .onChange(of: scenePhase) { _, phase in if phase == .active { faceIDAvailable = Biometrics.available() } }
        .refreshable { await model.syncNow() }
        .sheet(item: $leaving) { vault in
            LeaveVaultSheet(vault: vault).trackedSheet()
        }
    }

    private func vaultSection(_ vault: MobileVaultInfo) -> some View {
        Section(vault.name) {
            LabeledContent("Name") {
                TextField("Name", text: $vaultName)
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: vaultName) { _, typed in vaultName = VaultName.normalize(typed) }
                    .onSubmit { rename(vault) }
                    .submitLabel(.done)
            }
            NavigationLink("Storage") { RemoteStorageView(vaultId: vault.id) }
            Button(vault.isAlone ? "Delete vault…" : "Leave vault…") { leaving = vault }
                .foregroundStyle(.primary)
        }
    }

    private var securitySection: some View {
        Section("Security") {
            Toggle(isOn: Binding(get: { model.biometricEnrolled }, set: { setFaceID($0) })) {
                Text("Unlock with \(Biometrics.label)")
            }
            .disabled(faceIDBusy || (!faceIDAvailable && !model.biometricEnrolled))
            if let faceIDError {
                InlineError(message: faceIDError)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
            }
            Picker("Auto-lock", selection: Binding(get: { model.autoLock }, set: { model.setAutoLock($0) })) {
                ForEach(AutoLockTimeout.allCases) { Text($0.title).tag($0) }
            }
            Button("Lock now") { model.lock() }
                .foregroundStyle(.primary)
        }
    }

    private func setFaceID(_ on: Bool) {
        guard !faceIDBusy else { return }
        faceIDBusy = true
        faceIDError = nil
        Task {
            if case let .failed(message) = await model.setFaceID(on) { faceIDError = message }
            faceIDBusy = false
        }
    }

    private var syncSection: some View {
        Section("Sync") {
            Button {
                Task { await model.syncNow() }
            } label: {
                HStack {
                    Text("Sync now").foregroundStyle(.primary)
                    Spacer()
                    if model.isSyncing {
                        ProgressView()
                    } else if let status = model.syncStatus {
                        Text(status.finishedAt, format: .relative(presentation: .named))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(model.isSyncing)
            ForEach((model.syncStatus?.failures ?? []) + (model.syncStatus?.anomalies ?? []), id: \.self) { problem in
                Text(problem)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var autofillSection: some View {
        Section("AutoFill") {
            LabeledContent("AutoFill") {
                switch autofillEnabled {
                case .some(true): Text("On")
                case .some(false): Text("Off")
                case .none: EmptyView()
                }
            }
            if autofillEnabled == false {
                Button("Open AutoFill settings") { ASSettingsHelper.openCredentialProviderAppSettings { _ in } }
                    .foregroundStyle(.primary)
            }
        }
    }

    private func rename(_ vault: MobileVaultInfo) {
        let id = vault.id, newName = vaultName
        guard VaultName.isValid(newName), newName != vault.name else {
            vaultName = vault.name
            return
        }
        Task {
            do {
                _ = try await model.mutate(vault: id) { try $0.renameVault(vault: id, newName: newName) }
                await model.reloadVaults()
            } catch {
                vaultName = vault.name
                model.report(error)
            }
        }
    }

    private func load() async {
        faceIDAvailable = Biometrics.available()
        autofillEnabled = await CredentialStoreSync.isEnabled()
        do {
            deviceName = try await model.run { try $0.deviceName() }
        } catch {
            model.report(error)
        }
    }
}

/// Leave vault… (or Delete vault… for a vault this device alone is in, with
/// its name typed to be sure). Leaving hands this device's removal to
/// another member first; with none reachable, it offers to delete here anyway.
struct LeaveVaultSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vault: MobileVaultInfo
    @State private var typed = ""
    @State private var busy = false
    @State private var unreachable = false
    @State private var problem: String?

    private var deleting: Bool { vault.isAlone }
    private var ready: Bool { !deleting || typed.trimmingCharacters(in: .whitespaces) == vault.name }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(deleting ? "Delete \(vault.name)?" : "Leave \(vault.name)?")
                .font(.title3.weight(.semibold))
            Text(LeaveText.body(deleting: deleting, unreachable: unreachable))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if deleting {
                TextField(vault.name, text: $typed)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit(confirm)
                    .disabled(busy)
                    .padding(.horizontal, 14)
                    .frame(minHeight: 46)
                    .cardSurface()
                    .accessibilityLabel("Type the vault's name")
            }
            if let problem { InlineError(message: problem) }
            Spacer(minLength: 0)
            Button(role: .destructive, action: confirm) {
                BusyLabel(LeaveText.action(deleting: deleting, unreachable: unreachable), busy: busy,
                          busyAccessibilityLabel: deleting || unreachable ? "Deleting" : "Leaving")
            }
            .buttonStyle(DestructiveButtonStyle())
            .disabled(busy || !ready)
            Button("Cancel") { dismiss() }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(busy)
        }
        .padding(24)
        .background(Theme.background)
        .presentationDetents([.medium])
        .interactiveDismissDisabled(busy)
    }

    private func confirm() {
        guard ready, !busy else { return }
        let id = vault.id, force = unreachable, delete = deleting
        busy = true
        problem = nil
        Task {
            defer { busy = false }
            do {
                _ = try await model.run { try $0.leaveVault(vault: id, force: force, delete: delete) }
                await model.vaultLeft(id)
                dismiss()
            } catch MobileError.Network {
                unreachable = true
            } catch MobileError.Locked {
            } catch {
                problem = ErrorText.describe(error)
            }
        }
    }
}

/// The Leave and Delete confirms' words, as the desktop's.
enum LeaveText {
    static func body(deleting: Bool, unreachable: Bool) -> String {
        if deleting { return "Its items are gone, unless synced to a store." }
        return unreachable ? "No other device is reachable." : "Its items stay on your other devices."
    }

    static func action(deleting: Bool, unreachable: Bool) -> String {
        if deleting { return "Delete" }
        return unreachable ? "Delete here anyway" : "Leave"
    }
}
