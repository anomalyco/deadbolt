import SwiftUI

struct MainTabView: View {
    @Environment(AppModel.self) private var model
    @State private var tab = Tab.vault

    enum Tab: Hashable { case vault, approvals, settings }

    var body: some View {
        TabView(selection: $tab) {
            NavigationStack { VaultListView() }
                .tabItem { Label("Vault", systemImage: "lock.rectangle.stack") }
                .tag(Tab.vault)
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
    }
}