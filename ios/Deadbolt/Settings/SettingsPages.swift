import SwiftUI
import UIKit

// The pages one level down from the Settings tab: what's looked at rarely.

/// Settings › Sync: sync now, the last sync's numbers and problems, and the
/// direct network to this device's other devices.
struct SyncSettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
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
                    LabeledContent("Received · sent") { Text("\(status.pulled) · \(status.pushed)") }
                    if status.drained > 0 || status.rejected > 0 {
                        LabeledContent("AutoFill saves merged") {
                            Text(status.rejected > 0 ? "\(status.drained) · \(status.rejected) rejected" : "\(status.drained)")
                        }
                    }
                    if let expiry = status.packExpiry {
                        LabeledContent("AutoFill keys expire") { Text(expiry, format: .dateTime.month().day()) }
                    }
                }
            }
            let problems = Self.problems(model)
            if !problems.isEmpty {
                Section {
                    ForEach(problems, id: \.self) { problem in
                        Label {
                            Text(problem).font(.subheadline)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        }
                    }
                }
            }
            Section {
                LabeledContent {
                    Text(model.network?.running == true ? "On" : "Off")
                } label: {
                    Text("Direct sync")
                    if let network = model.network, network.running {
                        Text(Self.peersSummary(network))
                    }
                }
                ForEach(model.peerSync, id: \.deviceId) { peer in
                    LabeledContent {
                        Text(peer.error == nil ? "Synced" : "Not reachable")
                    } label: {
                        Text(peer.deviceName.map { ApprovalDisplay.clean($0, limit: 80) } ?? String(peer.deviceId.prefix(8)))
                        // Why: a timeout, a refused dial or no address yet.
                        if let error = peer.error { Text(error).lineLimit(2) }
                    }
                }
            }
        }
        .readableWidth(720)
        .navigationTitle("Sync")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await model.syncNow() }
        .task { await watchNetwork() }
    }

    /// The last sync's failures and anomalies, and a request check that failed.
    static func problems(_ model: AppModel) -> [String] {
        var list = (model.syncStatus?.failures ?? []) + (model.syncStatus?.anomalies ?? [])
        if let error = model.approvalsError { list.append(String(localized: "Couldn't check for requests: \(error)")) }
        return list
    }

    static func peersSummary(_ network: MobileNetworkStatus) -> String {
        let known = network.knownPeers
        guard known > 0 else { return String(localized: "No other devices yet") }
        return String(localized: "\(network.connectedPeers) of \(known) connected")
    }

    /// The direct network's status changes on its own (peers come and go):
    /// re-read it every few seconds while this page is on screen.
    private func watchNetwork() async {
        while !Task.isCancelled {
            await model.refreshNetworkStatus()
            try? await Task.sleep(for: .seconds(5))
        }
    }
}

/// The Sync row's value in Settings: syncing, a problem, or when it last ran.
struct SyncSummary: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.isSyncing {
            ProgressView()
        } else if !SyncSettingsView.problems(model).isEmpty {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .accessibilityLabel("Problems")
        } else if let status = model.syncStatus {
            Text(status.finishedAt, format: .relative(presentation: .named))
        }
    }
}

/// Settings › Notifications (prototype): the approval wake-ups.
struct NotificationsSettingsView: View {
    var body: some View {
        Form { NotificationsSection() }
            .readableWidth(720)
            .navigationTitle("Notifications")
            .navigationBarTitleDisplayMode(.inline)
    }
}

/// Settings › This iPhone: its name in every vault, its ID and the app's version.
struct ThisDeviceView: View {
    @Environment(AppModel.self) private var model
    @State private var deviceName = ""
    @State private var deviceId = ""

    var body: some View {
        Form {
            Section {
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
        .readableWidth(720)
        .navigationTitle("This \(ThisDevice.kind)")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { await load() }
    }

    private static var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "–"
        guard let build = info?["CFBundleVersion"] as? String, build != short else { return short }
        return "\(short) (\(build))"
    }

    private func load() async {
        do {
            (deviceName, deviceId) = try await model.run { session in
                (try session.deviceName(), try session.deviceId())
            }
        } catch {
            model.report(error)
        }
    }
}

/// Settings › Safari extension: how to turn it on. iOS doesn't say whether
/// it's on, so the page only shows the way there.
struct SafariExtensionView: View {
    var body: some View {
        Form {
            Section {
                Label("In Settings, go to Apps › Safari › Extensions.", systemImage: "1.circle")
                Label("Choose Deadbolt and turn on Allow Extension.", systemImage: "2.circle")
            }
            Section {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
            }
        }
        .readableWidth(720)
        .navigationTitle("Safari extension")
        .navigationBarTitleDisplayMode(.inline)
    }
}
