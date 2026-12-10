import AuthenticationServices
import SwiftUI
import UIKit

/// The Settings tab: the desktop's Settings cards as a native form. Vaults,
/// locking, AutoFill, password health, sync and this device.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var health: MobileHealthCounts?
    @State private var deviceName = ""
    @State private var deviceId = ""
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
    @State private var demoSecurity = false

    private struct DemoVault: Hashable {
        let id: String
        let remote: Bool
    }
    #endif

    var body: some View {
        Form {
            vaultsSection
            lockingSection
            NotificationsSection()
            autofillSection
            securitySection
            syncSection
            deviceSection
        }
        .navigationTitle("Settings")
        .task(id: model.revision) { await load() }
        .task { await watchNetwork() }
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
            if Demo.takes("security") { demoSecurity = true }
            if Demo.takes("approval-fuzzy"), let vault = model.selectedVault {
                model.demoSetApprovals([Self.demoFuzzyApproval(vault: vault)])
            }
        }
        .navigationDestination(item: $demoVault) { VaultSettingsView(vaultId: $0.id, editsRemote: $0.remote) }
        .navigationDestination(isPresented: $demoSecurity) { SecurityView() }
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
                NavigationLink { VaultSettingsView(vaultId: vault.id) } label: { VaultRow(vault: vault) }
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
                LabeledContent("AutoFill", value: "On")
            case .some(false):
                Button(action: turnOnAutofill) {
                    BusyLabel(autofillAsked ? "Open AutoFill settings" : "Turn on AutoFill", busy: autofillBusy)
                }
                .disabled(autofillBusy)
            case .none:
                LabeledContent("AutoFill") { ProgressView() }
            }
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
        let parts = [
            (counts.breached + counts.siteBreach, "breached"),
            (counts.reused, "reused"),
            (counts.weak, "weak"),
        ]
        .filter { $0.0 > 0 }
        .map { "\($0.0) \($0.1)" }
        return parts.isEmpty ? "No risks" : parts.joined(separator: " · ")
    }

    // MARK: - Sync

    private var syncSection: some View {
        Section("Sync") {
            Button {
                Task { await model.syncNow() }
            } label: {
                LabeledContent {
                    if model.isSyncing { ProgressView() }
                } label: {
                    Text("Sync now").foregroundStyle(.tint)
                }
            }
            .disabled(model.isSyncing)
            if let status = model.syncStatus {
                LabeledContent("Last sync") {
                    Text(status.finishedAt, format: .relative(presentation: .named))
                }
                LabeledContent("Received · sent", value: "\(status.pulled) · \(status.pushed)")
                if status.drained > 0 || status.rejected > 0 {
                    LabeledContent(
                        "AutoFill saves merged",
                        value: "\(status.drained)" + (status.rejected > 0 ? " · \(status.rejected) rejected" : "")
                    )
                }
                if let expiry = status.packExpiry {
                    LabeledContent("AutoFill keys expire") { Text(expiry, format: .dateTime.month().day()) }
                }
            }
            ForEach(problems, id: \.self) { problem in
                Label {
                    Text(problem).font(.subheadline)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            }
            LabeledContent {
                Text(model.network?.running == true ? "On" : "Off")
            } label: {
                Text("Direct sync")
                if let network = model.network, network.running {
                    Text(Self.peersSummary(network))
                }
            }
            ForEach(model.peerSync, id: \.deviceId) { peer in
                LabeledContent(
                    peer.deviceName.map { ApprovalDisplay.clean($0, limit: 80) } ?? String(peer.deviceId.prefix(8)),
                    value: peer.error == nil ? "Synced" : "Not reachable"
                )
            }
        }
    }

    private var problems: [String] {
        var list = (model.syncStatus?.failures ?? []) + (model.syncStatus?.anomalies ?? [])
        if let error = model.approvalsError { list.append("Couldn't check for requests: \(error)") }
        return list
    }

    static func peersSummary(_ network: MobileNetworkStatus) -> String {
        let known = network.knownPeers
        guard known > 0 else { return "No other devices yet" }
        let word = known == 1 ? "device" : "devices"
        return "\(network.connectedPeers) of \(known) \(word) connected"
    }

    /// The direct network's status changes on its own (peers come and go):
    /// re-read it every few seconds while Settings is on screen.
    private func watchNetwork() async {
        while !Task.isCancelled {
            await model.refreshNetworkStatus()
            try? await Task.sleep(for: .seconds(5))
        }
    }

    // MARK: - This device

    private var deviceSection: some View {
        Section("This \(UIDevice.current.model)") {
            LabeledContent("Name", value: deviceName)
            Button {
                model.copy(deviceId, label: "Device ID", policy: .publicValue)
            } label: {
                LabeledContent("Device ID") {
                    Text(deviceId)
                        .font(.code(.subheadline))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .foregroundStyle(.primary)
            .accessibilityHint("Copies the device ID")
            LabeledContent("Version", value: Self.version)
        }
    }

    private static var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "–"
        guard let build = info?["CFBundleVersion"] as? String, build != short else { return short }
        return "\(short) (\(build))"
    }

    // MARK: - Loading

    private func load() async {
        faceIDAvailable = Biometrics.available()
        faceIDError = nil
        autofill = await CredentialStoreSync.isEnabled()
        do {
            let (name, id, report) = try await model.run { session in
                (try session.deviceName(), try session.deviceId(), try? session.healthReport(vault: "*"))
            }
            deviceName = name
            deviceId = id
            health = report?.counts
        } catch {
            model.report(error)
        }
    }
}

/// A vault in Settings: its name, how many devices hold it, and whether it
/// has remote storage; its error, in red, when it has one.
private struct VaultRow: View {
    let vault: MobileVaultInfo

    var body: some View {
        LabeledContent {
            if vault.isDefault { Text("Default") }
        } label: {
            Text(vault.name)
            if let error = vault.error {
                Text(error).foregroundStyle(.red)
            } else {
                Text(summary)
            }
        }
    }

    private var summary: String {
        let devices = "\(vault.members) \(vault.members == 1 ? "device" : "devices")"
        return vault.hasRemote ? "\(devices) · Remote storage" : devices
    }
}