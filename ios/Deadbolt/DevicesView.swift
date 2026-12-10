import SwiftUI

/// Devices: the selected vault's devices, this one first, each online or how
/// long since it was seen. Add device shows a code for a new device; any
/// other device can be removed. Nobody removes themselves here: that's
/// Leave vault, in Settings.
struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var devices: [MobileDeviceInfo] = []
    @State private var loaded = false
    @State private var adding = false
    @State private var removing: MobileDeviceInfo?

    private var vault: MobileVaultInfo? { model.selectedVault }

    private var loadKey: String { "\(vault?.id ?? "")|\(model.revision)|\(model.devicesRevision)" }

    var body: some View {
        List {
            Section {
                ForEach(devices, id: \.id) { device in
                    DeviceRow(device: device)
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            if !device.isThisDevice {
                                Button("Remove") { removing = device }.tint(Theme.red)
                            }
                        }
                        .contextMenu {
                            if !device.isThisDevice {
                                Button("Remove…", role: .destructive) { removing = device }
                            }
                        }
                }
                .listRowBackground(Theme.surface)
            }
            Section {
                Button {
                    adding = true
                } label: {
                    Label("Add device", systemImage: "plus")
                }
                .disabled(vault?.isMember != true)
                .listRowBackground(Theme.surface)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("Devices")
        .toolbar { ToolbarItem(placement: .topBarLeading) { VaultSwitcher() } }
        .refreshable { await model.syncNow(quiet: true) }
        .task(id: loadKey) { await load() }
        .sheet(isPresented: $adding) {
            if let vault {
                AddDeviceView(vault: vault).trackedSheet()
            }
        }
        .confirmationDialog(
            "Remove \(removing.map(DeviceSeen.name) ?? "")?",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible,
            presenting: removing
        ) { device in
            Button("Remove", role: .destructive) { remove(device) }
        } message: { _ in
            Text("Change passwords it could see.")
        }
    }

    private func load() async {
        guard let id = vault?.id else { return }
        do {
            devices = try await model.run { try $0.listDevices(vault: id) }
            loaded = true
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }

    private func remove(_ device: MobileDeviceInfo) {
        guard let id = vault?.id else { return }
        let target = device.id
        Task {
            do {
                try await model.mutate(vault: id) {
                    try $0.removeDevice(vault: id, device: target, stolen: false, sinceUnix: nil)
                }
                model.devicesChanged()
                await model.reloadVaults()
            } catch {
                model.report(error)
            }
        }
    }
}

struct DeviceRow: View {
    let device: MobileDeviceInfo

    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = UInt64(context.date.timeIntervalSince1970)
            HStack(spacing: 12) {
                Image(systemName: DeviceGlyph.symbol(for: device))
                    .font(.system(size: 17))
                    .foregroundStyle(.secondary)
                    .frame(width: 28)
                    .overlay(alignment: .bottomTrailing) {
                        if DeviceSeen.online(device, now: now) {
                            Circle().fill(Color.green).frame(width: 7, height: 7).offset(x: 2, y: 2)
                        }
                    }
                Text(DeviceSeen.name(device)).lineLimit(1)
                if device.isThisDevice {
                    Text("This device").font(.footnote).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if let seen = DeviceSeen.label(device, now: now) {
                    Text(seen).font(.footnote.monospacedDigit()).foregroundStyle(.tertiary)
                }
            }
            .accessibilityElement(children: .combine)
        }
    }
}

/// A device's glyph, guessed from its name as the desktop does.
enum DeviceGlyph {
    static func symbol(for device: MobileDeviceInfo) -> String {
        let name = (device.name ?? "").lowercased()
        if device.isThisDevice || ["iphone", "android", "pixel", "galaxy", "phone"].contains(where: name.contains) {
            return "iphone"
        }
        if ["ipad", "tablet"].contains(where: name.contains) { return "ipad" }
        if ["mini", "studio", "desktop", "imac"].contains(where: name.contains) { return "desktopcomputer" }
        return "laptopcomputer"
    }
}
