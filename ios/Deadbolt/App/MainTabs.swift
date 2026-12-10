import SwiftUI

/// Unlocked: the desktop's sections as a Liquid Glass tab bar. Items,
/// Devices and Settings, with search as its own tab the way the system's
/// apps do it: apart from the others, turning into the search field when
/// chosen. A pending request from another device rides above the tab bar
/// until it's answered. On iPad the bar floats at the top and opens into a
/// sidebar; Items and Search show the list beside the open item.
struct MainTabs: View {
    @Environment(AppModel.self) private var model
    @State private var tab = AppTab.items
    @State private var openApproval: MobilePendingApproval?
    /// Bumped by New Item (`⌘N`): the Items tab opens its editor.
    @State private var newItemRequests = 0

    var body: some View {
        TabView(selection: $tab) {
            Tab("Items", systemImage: "key.horizontal", value: AppTab.items) {
                ItemsView(newItemRequests: newItemRequests)
                    .toastHost()
            }
            Tab("Devices", systemImage: "laptopcomputer.and.iphone", value: AppTab.devices) {
                NavigationStack { DevicesView().readableWidth(720) }
                    .toastHost()
            }
            Tab("Settings", systemImage: "gearshape", value: AppTab.settings) {
                NavigationStack { SettingsView().readableWidth(720) }
                    .toastHost()
            }
            // The tab's root is `.searchable` itself: that's what lets the bar
            // set it apart and morph it into the field.
            Tab(value: AppTab.search, role: .search) {
                ItemSearchView()
                    .toastHost()
            }
        }
        .tabViewSearchActivation(.searchTabSelection)
        .tabViewStyle(.sidebarAdaptable)
        .tabBarMinimizeBehavior(.onScrollDown)
        .tabViewBottomAccessory(isEnabled: !model.approvals.isEmpty) {
            if let approval = model.approvals.first {
                ApprovalBanner(approval: approval, more: model.approvals.count - 1) {
                    openApproval = approval
                }
            }
        }
        .sheet(item: $openApproval) { approval in
            // The sheet tracks itself, so it can stay up while a decision is in flight.
            ApprovalSheetView(approval: approval)
                .environment(model)
        }
        .sensoryFeedback(.warning, trigger: model.approvals.count) { old, new in new > old }
        // A new request opens by itself when nothing else is on screen; the
        // banner above the tab bar brings it back after "Not now".
        .onChange(of: model.approvals.first?.reqId, initial: true) { _, newest in
            guard newest != nil, openApproval == nil, model.openSheets == 0 else { return }
            openApproval = model.approvals.first
        }
        .focusedSceneValue(\.mainActions, MainActions(
            newItem: {
                tab = .items
                newItemRequests += 1
            },
            find: { tab = .search },
            settings: { tab = .settings },
            sync: { Task { await model.syncNow() } },
            lock: { model.lock() },
            canCreate: model.selectedVault != nil,
            syncing: model.isSyncing
        ))
        #if DEBUG
        .onAppear { if let start = Demo.tab { tab = start } }
        #endif
    }
}

enum AppTab: Hashable {
    case items, devices, settings, search
}
