import AuthenticationServices
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var health: MobileHealthCounts?
    @State private var autofillEnabled: Bool?
    @State private var deviceName = ""
    @State private var deviceId = ""
    /// Checked on load and on each return to the foreground, not per render.
    @State private var faceIDAvailable = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        List {
            Section("Vaults") {
                ForEach(model.vaults) { vault in
                    NavigationLink { VaultSettingsView(vaultId: vault.id) } label: { vaultRow(vault) }
                }
                NavigationLink { AddVaultView() } label: {
                    Label("Add a vault", systemImage: "plus")
                }
            }
            syncSection
            if let health { Section("Password health") { HealthSummary(counts: health) } }
            Section {
                Toggle(isOn: Binding(get: { model.biometricEnrolled }, set: { on in Task { await model.setFaceID(on) } })) {
                    Label("Unlock with Face ID", systemImage: "faceid")
                }
                .disabled(!faceIDAvailable && !model.biometricEnrolled)
                Button(role: .destructive) { model.lock() } label: {
                    Label("Lock now", systemImage: "lock")
                }
            } header: {
                Text("Security")
            } footer: {
                Text("Deadbolt locks whenever it leaves the screen. Approving a request always asks for Face ID.")
            }
            autofillSection
            Section("This iPhone") {
                LabeledContent("Name", value: deviceName)
                Button {
                    model.copy(deviceId, label: "Device ID", policy: .publicValue)
                } label: {
                    LabeledContent("Device ID") {
                        Text(deviceId.count > 16 ? String(deviceId.prefix(16)) + "…" : deviceId).font(.code(.footnote))
                    }
                }
                .foregroundStyle(.primary)
                LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "–")
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("Settings")
        .task(id: model.revision) { await load() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { faceIDAvailable = Biometrics.available() } }
        .refreshable { await model.syncNow() }
    }

    private func vaultRow(_ vault: MobileVaultInfo) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(vault.name).font(.body.weight(.medium))
                if vault.isDefault { Badge(text: "Default", tint: Theme.accent) }
            }
            Text([
                "\(vault.members) device\(vault.members == 1 ? "" : "s")",
                vault.hasRemote ? "Synced" : "This iPhone only",
                vault.error.map { "Error: \($0)" },
            ].compactMap { $0 }.joined(separator: " · "))
            .font(.subheadline)
            .foregroundStyle(vault.error == nil ? Color.secondary : Theme.red)
        }
    }

    private var syncSection: some View {
        Section {
            Button {
                Task { await model.syncNow() }
            } label: {
                HStack {
                    Label("Sync now", systemImage: "arrow.triangle.2.circlepath")
                    Spacer()
                    if model.isSyncing { ProgressView() }
                }
            }
            .disabled(model.isSyncing)
            if let status = model.syncStatus {
                LabeledContent("Last sync") { Text(status.finishedAt, format: .relative(presentation: .named)) }
                LabeledContent("Pulled · pushed", value: "\(status.pulled) · \(status.pushed)")
                LabeledContent("AutoFill saves merged", value: "\(status.drained)" + (status.rejected > 0 ? " (\(status.rejected) rejected)" : ""))
                if let expiry = status.packExpiry {
                    LabeledContent("AutoFill keys expire") { Text(expiry, format: .dateTime.month().day()) }
                }
                ForEach(status.failures + status.anomalies, id: \.self) { problem in
                    Label(problem, systemImage: "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(Theme.warning)
                }
            }
        } header: {
            Text("Sync")
        } footer: {
            Text("Each sync merges what AutoFill saved, refreshes its read-only copy, and renews its keys for 30 days.")
        }
    }

    private var autofillSection: some View {
        Section {
            HStack {
                Label("Deadbolt AutoFill", systemImage: "key.viewfinder")
                Spacer()
                switch autofillEnabled {
                case .some(true): Badge(text: "On", tint: Theme.accent)
                case .some(false): Badge(text: "Off", tint: Theme.warning)
                case .none: EmptyView()
                }
            }
            if autofillEnabled != true {
                Button("Open AutoFill settings") { ASSettingsHelper.openCredentialProviderAppSettings { _ in } }
            }
        } header: {
            Text("AutoFill")
        } footer: {
            Text("Turn on Deadbolt in Settings › General › AutoFill & Passwords. Every fill asks for Face ID; AutoFill can read your vaults but never sync or change them.")
        }
    }

    private func load() async {
        faceIDAvailable = Biometrics.available()
        autofillEnabled = await CredentialStoreSync.isEnabled()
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

/// Password health in one card: what needs attention, at a glance.
struct HealthSummary: View {
    let counts: MobileHealthCounts

    var body: some View {
        let rows: [(String, UInt32, String)] = [
            ("Breached", counts.breached, "exclamationmark.octagon"),
            ("Reused", counts.reused, "arrow.2.squarepath"),
            ("Weak", counts.weak, "lock.open"),
            ("No two-factor", counts.missingTwoFactor, "number.square"),
            ("Passkey available", counts.passkeysAvailable, "person.badge.key"),
        ]
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text("\(counts.riskItems)").font(.system(.largeTitle, design: .rounded).weight(.semibold).monospacedDigit())
                Text(counts.riskItems == 1 ? "item at risk" : "items at risk").foregroundStyle(.secondary)
            }
            ForEach(rows, id: \.0) { title, count, symbol in
                HStack {
                    Label(title, systemImage: symbol).font(.subheadline)
                    Spacer()
                    Text("\(count)")
                        .font(.subheadline.monospacedDigit().weight(.medium))
                        .foregroundStyle(count > 0 ? Theme.warning : .secondary)
                }
            }
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }
}