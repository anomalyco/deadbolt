import AuthenticationServices
import SwiftUI
import UIKit

/// The Settings tab follows the vault switcher: the selected vault's group
/// first (its name, its storage, Leave or Delete vault…), then this
/// device's, read like the system's Settings: what's used most (password
/// health, locking, AutoFill), then the pages visited rarely (sync details,
/// notifications, import, this device).
///
/// Demo routes: `storage`, `remote`, `leave-vault` (`:leave`, `:unreachable`),
/// `security`, `sync`, `safari-extension`, `notifications`, `this-device`.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var health: MobileHealthCounts?
    @State private var deviceName = ""
    @State private var vaultName = ""
    @FocusState private var nameFocused: Bool
    @State private var renaming = false
    /// Leave vault…'s confirmation, and Delete vault…'s, with the name typed.
    @State private var leaving: MobileVaultInfo?
    @State private var deleting: MobileVaultInfo?
    @State private var typedName = ""
    /// No other device took the removal: offer to delete it here anyway.
    @State private var unreachable: MobileVaultInfo?
    /// The vault being left or deleted.
    @State private var departing: String?
    /// Checked on load and on each return to the foreground, not per render.
    @State private var faceIDAvailable = false
    /// The toggle's position while a Face ID change runs, so it doesn't
    /// snap back under the Face ID prompt.
    @State private var faceIDPending: Bool?
    @State private var faceIDError: String?
    @State private var autofill: Bool?
    @State private var autofillBusy = false
    /// iOS declined (or rate-limited) the in-app prompt: offer Settings instead.
    @State private var autofillAsked = false
    #if DEBUG
    @State private var demoVault: DemoVault?
    @State private var demoPage: DemoPage?

    private enum DemoPage: Hashable {
        case security, sync, safari, notifications, device
    }

    private struct DemoVault: Hashable {
        let id: String
        let remote: Bool
    }
    #endif

    var body: some View {
        Form {
            if let vault = model.selectedVault { vaultSection(vault) }
            securitySection
            lockingSection
            autofillSection
            moreSection
            deviceSection
        }
        .navigationTitle("Settings")
        .toolbar { ToolbarItem(placement: .topBarLeading) { VaultMenu() } }
        .task(id: model.revision) { await load() }
        .onChange(of: model.selectedVault?.name, initial: true) { _, name in
            if !nameFocused { vaultName = name ?? "" }
        }
        .onChange(of: nameFocused) { _, focused in if !focused { rename() } }
        .alert(
            deleting.map { String(localized: "Delete \($0.name)?") } ?? "",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            presenting: deleting
        ) { vault in
            TextField(vault.name, text: $typedName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel("Type the vault's name")
            Button(LeaveText.action(deleting: true, unreachable: false), role: .destructive) { delete(vault) }
                .disabled(typedName.trimmingCharacters(in: .whitespaces) != vault.name)
            Button("Cancel", role: .cancel) {}
        } message: { vault in
            Text("\(LeaveText.body(deleting: true, unreachable: false)) Type \(vault.name) to delete it.")
        }
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            faceIDAvailable = Biometrics.available()
            faceIDError = nil
            Task { autofill = await CredentialStoreSync.isEnabled() }
        }
        .refreshable { await model.syncNow() }
        #if DEBUG
        .onChange(of: model.selectedVault?.id, initial: true) { _, id in
            guard let id else { return }
            if Demo.takes("storage") { demoVault = DemoVault(id: id, remote: false) }
            if Demo.takes("remote") { demoVault = DemoVault(id: id, remote: true) }
            // `leave-vault` asks as this vault would (Delete, for the demo's
            // vault alone here); `:leave` and `:unreachable` show the others.
            if Demo.takes("leave-vault"), let vault = model.selectedVault {
                switch Demo.routeArgument {
                case "leave": leaving = vault
                case "unreachable": unreachable = vault
                default: confirmDeparture(vault)
                }
            }
            if Demo.takes("security") { demoPage = .security }
            if Demo.takes("sync") { demoPage = .sync }
            if Demo.takes("safari-extension") { demoPage = .safari }
            // NotificationsSection takes the route itself, to start drafting.
            if Demo.route == "notifications" || Demo.route == "push-rotate" { demoPage = .notifications }
            if Demo.takes("this-device") { demoPage = .device }
            if Demo.takes("approval-fuzzy"), let vault = model.selectedVault {
                model.demoSetApprovals([Self.demoFuzzyApproval(vault: vault)])
            }
        }
        .navigationDestination(item: $demoVault) { VaultStorageView(vaultId: $0.id, editsRemote: $0.remote) }
        .navigationDestination(item: $demoPage) { page in
            switch page {
            case .security: SecurityView()
            case .sync: SyncSettingsView()
            case .safari: SafariExtensionView()
            case .notifications: NotificationsSettingsView()
            case .device: ThisDeviceView()
            }
        }
        #endif
    }

    #if DEBUG
    /// `-demoRoute approval-fuzzy` (with `-demoTab settings`): a `--match`
    /// request with three ranked candidates, one to pick.
    private static func demoFuzzyApproval(vault: MobileVaultInfo) -> MobilePendingApproval {
        let now = UInt64(Date().timeIntervalSince1970)
        let candidates = ["Cloudflare", "Cloudflare API token", "Cloudflare (old)"].map {
            MobileApprovalCandidate(
                vaultId: vault.id, vaultName: vault.name, itemId: UUID().uuidString,
                field: $0.contains("API") ? "credential" : "password", title: $0, query: "cloudflare"
            )
        }
        return MobilePendingApproval(
            reqId: "00000000000000000000000000000002", vaultId: vault.id, vaultName: vault.name,
            originDeviceId: String(repeating: "cd", count: 32), originDeviceName: "build-server",
            caller: "deadbolt run", destination: "", carried: "Environment variable CF_API_TOKEN",
            command: "npm run deploy", purpose: "", isFuzzy: true,
            candidates: candidates, exactItems: [], issuedUnix: now, expiresUnix: now + 240, viaP2p: true
        )
    }
    #endif

    // MARK: - The selected vault

    private func vaultSection(_ vault: MobileVaultInfo) -> some View {
        let kitUnsaved = model.recoveryKitUnsaved(vault.id)
        return Section {
            if let error = vault.error {
                InlineError(message: error)
            }
            if kitUnsaved {
                Label {
                    Text("Recovery kit not saved")
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            }
            LabeledContent("Name") {
                TextField("Name", text: $vaultName, prompt: Text("Required"))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($nameFocused)
                    .onChange(of: vaultName) { _, typed in
                        let normalized = VaultName.normalize(typed)
                        if normalized != typed { vaultName = normalized }
                    }
                    .onSubmit { nameFocused = false }
                    .disabled(renaming || departing != nil)
            }
            NavigationLink { VaultStorageView(vaultId: vault.id) } label: {
                LabeledContent("Storage", value: vault.hasRemote ? String(localized: "On") : String(localized: "Off"))
            }
            Button(role: .destructive) {
                confirmDeparture(vault)
            } label: {
                BusyLabel(
                    vault.isAlone ? "Delete vault…" : "Leave vault…", busy: departing == vault.id,
                    busyAccessibilityLabel: vault.isAlone ? "Deleting" : "Leaving"
                )
            }
            .disabled(departing != nil)
            .confirmationDialog(
                leaving.map { String(localized: "Leave \($0.name)?") } ?? "",
                isPresented: Binding(get: { leaving != nil }, set: { if !$0 { leaving = nil } }),
                titleVisibility: .visible,
                presenting: leaving
            ) { vault in
                Button(LeaveText.action(deleting: false, unreachable: false), role: .destructive) { leave(vault, force: false) }
            } message: { _ in
                Text(LeaveText.body(deleting: false, unreachable: false))
            }
            .confirmationDialog(
                unreachable.map { String(localized: "Leave \($0.name)?") } ?? "",
                isPresented: Binding(get: { unreachable != nil }, set: { if !$0 { unreachable = nil } }),
                titleVisibility: .visible,
                presenting: unreachable
            ) { vault in
                Button(LeaveText.action(deleting: false, unreachable: true), role: .destructive) { leave(vault, force: true) }
            } message: { _ in
                Text(LeaveText.body(deleting: false, unreachable: true))
            }
        } header: {
            Text(vault.name)
        } footer: {
            if kitUnsaved {
                Text("Its 24 words can't be shown again. Add another device to this vault, or create a new vault while this one is still empty.")
            }
        }
    }

    /// Leave vault… asks first; Delete vault… (this device alone is in it)
    /// asks for its name.
    private func confirmDeparture(_ vault: MobileVaultInfo) {
        if vault.isAlone {
            typedName = ""
            deleting = vault
        } else {
            leaving = vault
        }
    }

    /// Hands this device's removal to another member, then deletes the vault
    /// here; `force` deletes it here without that, when nobody was reachable.
    private func leave(_ vault: MobileVaultInfo, force: Bool) {
        depart(vault, force: force, delete: false)
    }

    private func delete(_ vault: MobileVaultInfo) {
        guard typedName.trimmingCharacters(in: .whitespaces) == vault.name else { return }
        typedName = ""
        depart(vault, force: false, delete: true)
    }

    private func depart(_ vault: MobileVaultInfo, force: Bool, delete: Bool) {
        guard departing == nil else { return }
        let id = vault.id, name = vault.name
        departing = id
        Task {
            defer { departing = nil }
            do {
                _ = try await model.run { try $0.leaveVault(vault: id, force: force, delete: delete) }
                await model.vaultLeft(id)
                if delete || force { model.show("Deleted \(name)") } else { model.show("Left \(name)") }
            } catch MobileError.Network {
                unreachable = vault
            } catch MobileError.Locked {
            } catch {
                model.report(error)
            }
        }
    }

    /// Renames once editing ends, if the name is valid and new; anything
    /// else puts the current name back.
    private func rename() {
        guard let vault = model.selectedVault else { return }
        let id = vault.id, newName = vaultName
        guard !renaming, VaultName.isValid(newName), newName != vault.name else {
            vaultName = vault.name
            return
        }
        renaming = true
        Task {
            defer { renaming = false }
            do {
                _ = try await model.mutate(vault: id) { try $0.renameVault(vault: id, newName: newName) }
                await model.reloadVaults()
            } catch {
                vaultName = model.selectedVault?.name ?? vault.name
                model.report(error)
            }
        }
    }

    // MARK: - Locking

    private var lockingSection: some View {
        Section {
            Toggle(
                "Unlock with \(Biometrics.label)",
                isOn: Binding(get: { faceIDPending ?? model.biometricEnrolled }, set: { setFaceID($0) })
            )
            .disabled(faceIDPending != nil || (!faceIDAvailable && !model.biometricEnrolled))
            if let faceIDError {
                InlineError(message: faceIDError)
            }
            Picker("Auto-lock", selection: Binding(get: { model.autoLock }, set: { model.setAutoLock($0) })) {
                ForEach(AutoLockTimeout.allCases) { Text($0.title).tag($0) }
            }
            Button("Lock now") { model.lock() }
        } header: {
            Text("Locking")
        }
    }

    private func setFaceID(_ on: Bool) {
        guard faceIDPending == nil else { return }
        faceIDPending = on
        faceIDError = nil
        Task {
            if case let .failed(message) = await model.setFaceID(on) { faceIDError = message }
            faceIDPending = nil
        }
    }

    // MARK: - AutoFill

    @ViewBuilder private var autofillSection: some View {
        Section {
            switch autofill {
            case .some(true):
                LabeledContent("AutoFill") { Text("On") }
            case .some(false):
                Button(action: turnOnAutofill) {
                    BusyLabel(autofillAsked ? "Open AutoFill settings" : "Turn on AutoFill", busy: autofillBusy)
                }
                .disabled(autofillBusy)
            case .none:
                LabeledContent("AutoFill") { ProgressView() }
            }
            Button("Set up codes in Deadbolt") { VerificationCodeSettings.open() }
            NavigationLink("Safari extension") { SafariExtensionView() }
        }
    }

    /// The system's own prompt first; once that came back off (declined,
    /// or asked again too soon), the AutoFill page in Settings.
    private func turnOnAutofill() {
        if autofillAsked {
            ASSettingsHelper.openCredentialProviderAppSettings { _ in }
            return
        }
        autofillBusy = true
        Task {
            let enabled = await ASSettingsHelper.requestToTurnOnCredentialProviderExtension()
            autofillBusy = false
            autofillAsked = !enabled
            autofill = await CredentialStoreSync.isEnabled()
            if autofill == true { model.scheduleAutofillRefresh() }
        }
    }

    // MARK: - Security

    private var securitySection: some View {
        Section {
            NavigationLink { SecurityView() } label: {
                LabeledContent {
                    if let health, health.riskItems > 0 { Text("\(health.riskItems)") }
                } label: {
                    Text("Security")
                    if let health { Text(Self.healthSummary(health)) }
                }
            }
        }
    }

    /// "2 reused · 3 weak", or "No risks". Upgrades (2FA, passkeys) stay
    /// inside the Security screen, the way the desktop keeps them calm.
    static func healthSummary(_ counts: MobileHealthCounts) -> String {
        let breached = counts.breached + counts.siteBreach
        let parts = [
            breached > 0 ? String(localized: "\(breached) breached") : nil,
            counts.reused > 0 ? String(localized: "\(counts.reused) reused") : nil,
            counts.weak > 0 ? String(localized: "\(counts.weak) weak") : nil,
        ].compactMap { $0 }
        return parts.isEmpty ? String(localized: "No risks") : parts.joined(separator: " · ")
    }

    // MARK: - Less used

    private var moreSection: some View {
        Section {
            NavigationLink { SyncSettingsView() } label: {
                LabeledContent("Sync") { SyncSummary() }
            }
            NavigationLink { NotificationsSettingsView() } label: {
                LabeledContent("Notifications") { Text(PushRegistrar.shared.isEnabled ? "On" : "Off") }
            }
            NavigationLink("Import") { ImportView() }
            if model.legacyStoreFound {
                NavigationLink("Bring over old Deadbolt vault") { LegacyImportView(firstRun: false) }
            }
        }
    }

    // MARK: - This device

    private var deviceSection: some View {
        Section {
            NavigationLink { ThisDeviceView() } label: {
                LabeledContent("This \(ThisDevice.kind)", value: deviceName)
            }
        }
    }

    // MARK: - Loading

    private func load() async {
        faceIDAvailable = Biometrics.available()
        faceIDError = nil
        autofill = await CredentialStoreSync.isEnabled()
        do {
            let (name, report) = try await model.run { session in
                (try session.deviceName(), try? session.healthReport(vault: "*"))
            }
            deviceName = name
            health = report?.counts
        } catch {
            model.report(error)
        }
    }
}
