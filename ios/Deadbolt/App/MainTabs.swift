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
            ApprovalBanner(approvals: model.approvals) { model.requestApproval($0.reqId) }
        }
        // Both sheets here open by themselves, one at a time, once the
        // screen is clear (`AppModel.updatePresentations`).
        .sheet(item: Binding(
            get: { model.presentedApproval },
            set: { if $0 == nil, let shown = model.presentedApproval { model.endAutoSheet(.approval(shown)) } }
        )) { approval in
            // The sheet tracks itself, so it can stay up while a decision is in flight.
            ApprovalSheetView(approval: approval)
                .environment(model)
        }
        .sensoryFeedback(.warning, trigger: model.approvals.count) { old, new in new > old }
        // A new request opens by itself once nothing else is on screen; the
        // banner above the tab bar brings it back after "Not now".
        .onChange(of: model.approvals.first?.reqId, initial: true) { _, newest in
            if let newest { model.requestApproval(newest) }
        }
        .focusedSceneValue(\.mainActions, MainActions(
            newItem: {
                guard model.screenIsClear else { return }
                tab = .items
                newItemRequests += 1
            },
            find: { if model.screenIsClear { tab = .search } },
            settings: { if model.screenIsClear { tab = .settings } },
            sync: { Task { await model.syncNow() } },
            lock: { model.lock() },
            canCreate: model.selectedVault != nil,
            clear: model.screenIsClear,
            syncing: model.isSyncing
        ))
        .sheet(item: Binding(
            get: { model.presentedMainSheet },
            set: { if $0 == nil, let shown = model.presentedMainSheet { model.endAutoSheet(.main(shown)) } }
        )) { sheet in
            switch sheet {
            case .generator:
                GeneratorSheet()
                    .trackedSheet(opensItself: true)
                    .environment(model)
            case .scanCode:
                // A scanned link waits for the sheet to close, then opens Add verification code.
                CodeScanSheet { model.receiveOtpLink($0.uri) }
                    .trackedSheet(opensItself: true)
                    .environment(model)
            case .autofillOffer:
                Group {
                    #if DEBUG
                    AutoFillOfferSheet(enabled: Demo.route == "autofill-offer:on")
                    #else
                    AutoFillOfferSheet()
                    #endif
                }
                .trackedSheet(opensItself: true)
                .environment(model)
            }
        }
        // New vault… and Join a vault…, from the vault switcher. A link
        // waits for it to close: a new vault's kit must never be swept away.
        .sheet(item: Binding(get: { model.vaultSheet }, set: { model.vaultSheet = $0 })) { sheet in
            NavigationStack {
                switch sheet {
                case .create: NewVaultView(inSheet: true)
                case .join: JoinVaultView(inSheet: true)
                }
            }
            .trackedSheet(yieldsToLinks: false)
            .environment(model)
        }
        // What a Shortcut asked for, once nothing else is on screen.
        .onChange(of: model.pendingAction, initial: true) { takeAction() }
        .onChange(of: model.screenIsClear) { takeAction() }
        .task(id: model.vaults.isEmpty) { await checkAutoFillOffer() }
        #if DEBUG
        .onAppear { if let start = Demo.tab { tab = start } }
        #endif
    }

    private func takeAction() {
        guard model.pendingAction != nil, model.screenIsClear, let action = model.takePendingAction() else { return }
        switch action {
        case .search:
            tab = .search
        case .scanCode:
            model.requestSheet(.scanCode)
        case .newItem:
            // The Items tab owns the editor (and opens the saved item).
            tab = .items
            newItemRequests += 1
        case .generator:
            model.requestSheet(.generator)
        case .reviewApprovals:
            Task {
                await model.pollApprovals()
                if let newest = model.approvals.first { model.requestApproval(newest.reqId) }
            }
        case .lock:
            break
        }
    }

    /// After the first vault, once: AutoFill, when it's off. It comes after
    /// a request, a link or an action (`AppModel.updatePresentations`).
    private func checkAutoFillOffer() async {
        guard !model.vaults.isEmpty, !model.preferences.autofillOffered else { return }
        // After the tab bar has settled in.
        try? await Task.sleep(for: .seconds(1))
        guard !Task.isCancelled else { return }
        if await CredentialStoreSync.isEnabled() {
            model.preferences.autofillOffered = true
            return
        }
        model.requestSheet(.autofillOffer)
    }
}

enum AppTab: Hashable {
    case items, devices, settings, search
}
