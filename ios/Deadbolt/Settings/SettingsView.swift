import AuthenticationServices
import SwiftUI
import UIKit

/// The Settings tab, read like the system's Settings: vaults first, then
/// what's used most (password health, locking, AutoFill), then the pages
/// visited rarely (sync details, notifications, import, this device).
///
/// Demo routes: `vault-settings`, `remote`, `security`, `sync`,
/// `safari-extension`, `notifications`, `this-device`.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var health: MobileHealthCounts?
    @State private var deviceName = ""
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
            vaultsSection
            securitySection
            lockingSection
            autofillSection
            moreSection
            deviceSection
        }
        .navigationTitle("Settings")
        .task(id: model.revision) { await load() }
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
            if Demo.takes("vault-settings") { demoVault = DemoVault(id: id, remote: false) }
            if Demo.takes("remote") { demoVault = DemoVault(id: id, remote: true) }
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
        .navigationDestination(item: $demoVault) { VaultSettingsView(vaultId: $0.id, editsRemote: $0.remote) }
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

    // MARK: - Vaults

    private var vaultsSection: some View {
        Section("Vaults") {
            ForEach(model.vaults) { vault in
                NavigationLink { VaultSettingsView(vaultId: vault.id) } label: {
                    VaultRow(vault: vault, kitUnsaved: model.recoveryKitUnsaved(vault.id))
                }
            }
            NavigationLink("Add a vault") { AddVaultView() }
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
        } footer: {
            Text(model.autoLock.footer(device: ThisDevice.kind))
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
        } footer: {
            Text("Every fill asks for \(Biometrics.label).")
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

/// A vault in Settings: its name, how many devices hold it, and whether it
/// has remote storage; its error, in red, or a recovery kit lost before it
/// was stored, when it has one.
private struct VaultRow: View {
    let vault: MobileVaultInfo
    let kitUnsaved: Bool

    var body: some View {
        LabeledContent {
            if vault.isDefault { Text("Default") }
        } label: {
            Text(vault.name)
            if let error = vault.error {
                Text(error).foregroundStyle(.red)
            } else if kitUnsaved {
                Text("\(Text(Image(systemName: "exclamationmark.triangle.fill")).foregroundStyle(.orange)) Recovery kit not saved")
            } else {
                Text(summary)
            }
        }
    }

    private var summary: String {
        vault.hasRemote
            ? String(localized: "\(vault.members) devices · Remote storage")
            : String(localized: "\(vault.members) devices")
    }
}