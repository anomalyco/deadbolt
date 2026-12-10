import SwiftUI

/// Items, Devices, Approvals and Settings. The vault switcher on each
/// vault's tab selects what they show.
struct MainTabView: View {
    @Environment(AppModel.self) private var model
    @State private var tab = Tab.items

    enum Tab: Hashable { case items, devices, approvals, settings }

    var body: some View {
        TabView(selection: $tab) {
            NavigationStack { VaultListView() }
                .tabItem { Label("Items", systemImage: "lock.rectangle.stack") }
                .tag(Tab.items)
            NavigationStack { DevicesView() }
                .tabItem { Label("Devices", systemImage: "laptopcomputer.and.iphone") }
                .tag(Tab.devices)
            NavigationStack { ApprovalInboxView() }
                .tabItem { Label("Approvals", systemImage: "checkmark.shield") }
                .badge(model.approvals.count)
                .tag(Tab.approvals)
            NavigationStack { SettingsView() }
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(Tab.settings)
        }
        .onChange(of: model.approvals.count) { old, new in
            if new > old { UINotificationFeedbackGenerator().notificationOccurred(.warning) }
        }
        .sheet(item: Binding(get: { model.vaultSheet }, set: { model.vaultSheet = $0 })) { sheet in
            NavigationStack {
                switch sheet {
                case .create: CreateVaultView(inSheet: true)
                case .join: JoinVaultView()
                }
            }
            .trackedSheet()
            .environment(model)
        }
    }
}
