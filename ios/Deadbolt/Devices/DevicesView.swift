import SwiftUI

/// Devices, the desktop's section: the selected vault's devices (this one,
/// online at the last direct sync, or when last seen), Add device, Join a
/// vault and New vault. Any device but this one can be removed, after
/// "Remove <name>?". Pull down, or Sync now, to sync with them.
///
/// Demo routes: `add-device` (`add-device:joined` shows a device that
/// joined), `join[:code]`, `pairing`, `new-vault`, `recover`.
struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var devices: [MobileDeviceInfo]?
    /// The vault `devices` belongs to.
    @State private var listed: String?
    @State private var loadError: String?
    @State private var adding = false
    @State private var removing: MobileDeviceInfo?
    @State private var reloads = 0
    @State private var pushed: VaultFlow?

    private var vault: MobileVaultInfo? { model.selectedVault }

    private struct LoadKey: Hashable {
        var vault: String?
        var revision: Int
        var synced: Date?
        var reloads: Int
    }

    var body: some View {
        List {
            Section {
                if let devices, listed == vault?.id {
                    ForEach(devices) { row($0) }
                } else if loadError == nil {
                    ProgressView()
                        .frame(maxWidth: .infinity)
                }
                Button {
                    adding = true
                } label: {
                    Label("Add device", systemImage: "plus")
                }
                .disabled(vault == nil)
            } footer: {
                if let loadError {
                    InlineError(message: loadError)
                } else if let devices, let summary = DeviceReach.summary(devices, results: model.peerSync) {
                    Text(summary)
                }
            }
            Section {
                NavigationLink { JoinVaultView() } label: {
                    Label("Join a vault", systemImage: "laptopcomputer.and.iphone")
                }
                NavigationLink { NewVaultView() } label: {
                    Label("New vault", systemImage: "plus.rectangle.on.folder")
                }
            }
        }
        .navigationTitle("Devices")
        .navigationSubtitle(model.vaults.count > 1 ? (vault?.name ?? "") : "")
        .toolbar { toolbar }
        .refreshable { await model.syncNow() }
        .task(id: LoadKey(vault: vault?.id, revision: model.revision, synced: model.syncStatus?.finishedAt, reloads: reloads)) {
            await load()
        }
        .navigationDestination(item: $pushed) { $0.screen }
        .sheet(isPresented: $adding, onDismiss: { reloads += 1 }) {
            AddDeviceSheet(vaultId: vault?.id) { reloads += 1 }
                .trackedSheet()
                .environment(model)
        }
        .confirmationDialog(
            removing.map { "Remove \(DeviceLabel.name($0))?" } ?? "",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible,
            presenting: removing
        ) { device in
            Button("Remove", role: .destructive) { remove(device, stolen: false) }
            Button("It was stolen", role: .destructive) { remove(device, stolen: true) }
        } message: { _ in
            Text("Change passwords it could see. “It was stolen” also undoes the devices it added or removed.")
        }
        #if DEBUG
        .task {
            // After the tab switch settles: a push made during it is dropped.
            try? await Task.sleep(for: .milliseconds(400))
            if Demo.takes("add-device") {
                await presentDemoSheet()
            } else if pushed == nil, let route = VaultFlow.demoRoute() {
                pushed = route
            }
        }
        #endif
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if model.vaults.count > 1 {
            ToolbarItem(placement: .topBarLeading) { VaultMenu() }
        }
        ToolbarItem(placement: .topBarTrailing) {
            Button {
                Task { await model.syncNow() }
            } label: {
                Label("Sync now", systemImage: "arrow.triangle.2.circlepath")
            }
            .symbolEffect(.rotate, options: .repeat(.continuous), isActive: model.isSyncing && !reduceMotion)
            .disabled(model.isSyncing)
        }
    }

    private func row(_ device: MobileDeviceInfo) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(DeviceLabel.name(device))
                status(device)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: DeviceLabel.symbol(device))
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .swipeActions {
            if !device.isThisDevice {
                Button("Remove") { removing = device }
                    .tint(.red)
            }
        }
        .contextMenu {
            if !device.isThisDevice {
                Button("Remove…", systemImage: "minus.circle", role: .destructive) { removing = device }
            }
        }
    }

    @ViewBuilder private func status(_ device: MobileDeviceInfo) -> some View {
        if device.isThisDevice {
            Text("This \(ThisDevice.kind)")
        } else if DeviceReach.reached(device, in: model.peerSync) {
            Text("Online")
        } else if let seen = device.lastSeen {
            Text("Seen \(Date(timeIntervalSince1970: TimeInterval(seen)), format: .relative(presentation: .named))")
        } else {
            Text("Never seen")
        }
    }

    private func load() async {
        guard let id = vault?.id else {
            devices = nil
            listed = nil
            return
        }
        if listed != id { loadError = nil }
        do {
            var list = try await model.run { try $0.listDevices(vault: id) }
            guard id == vault?.id else { return }
            #if DEBUG
            if Demo.route == "devices" { list += Self.demoDevices }
            #endif
            devices = list
            listed = id
            loadError = nil
        } catch MobileError.Locked {
        } catch {
            guard id == vault?.id else { return }
            loadError = Sentence.of(error)
        }
    }

    #if DEBUG
    /// UIKit drops a sheet asked for while the tab bar is still switching
    /// tabs (longer on iPad's floating bar than the iPhone's): ask again
    /// until it's up. The sheet counts itself in `openSheets`.
    private func presentDemoSheet() async {
        for _ in 0..<8 {
            adding = true
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled, model.openSheets == 0 else { return }
            adding = false
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    /// Demo route `devices`: two made-up devices beside this one, to see
    /// every row. Removing one fails, since the vault never had it.
    private static var demoDevices: [MobileDeviceInfo] {
        let now = UInt64(Date().timeIntervalSince1970)
        return [
            MobileDeviceInfo(id: String(repeating: "ab", count: 32), name: "Ryan's MacBook Pro", isThisDevice: false, lastSeen: now - 3 * 3600),
            MobileDeviceInfo(id: String(repeating: "cd", count: 32), name: "Mac Studio", isThisDevice: false, lastSeen: nil),
        ]
    }
    #endif

    /// `stolen` takes it out as of before the theft (`remove_stolen`):
    /// membership changes only it made are undone; its data all stays.
    private func remove(_ device: MobileDeviceInfo, stolen: Bool) {
        guard let vaultId = vault?.id else { return }
        let id = device.id
        let name = DeviceLabel.name(device)
        Task {
            do {
                try await model.mutate(vault: vaultId) {
                    try $0.removeDevice(vault: vaultId, device: id, stolen: stolen, sinceUnix: nil)
                }
                // Tell the vault's other devices and its remote storage now.
                model.scheduleAutofillRefresh(syncRemote: true, vault: vaultId)
                model.show("Removed \(name)")
                // It may know the vault's notification route: give the vault a new one.
                await PushRegistrar.shared.rotate(vault: vaultId, model: model)
            } catch {
                model.report(error)
            }
        }
    }
}