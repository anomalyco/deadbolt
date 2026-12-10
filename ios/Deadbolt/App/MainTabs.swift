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
    /// A request picked while another sheet or the alert was up: it opens
    /// once they've closed (UIKit can't stack its sheet on them).
    @State private var queuedApproval: String?
    /// Bumped by New Item (`⌘N`): the Items tab opens its editor.
    @State private var newItemRequests = 0
    /// A sheet a Shortcut, quick action or control asked for, or the
    /// first-run AutoFill offer.
    @State private var actionSheet: ActionSheet?
    @State private var autofillOfferDue = false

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
            ApprovalBanner(approvals: model.approvals) { openRequest($0) }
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
            guard newest != nil, openApproval == nil, model.openSheets == 0, model.alert == nil else { return }
            openApproval = model.approvals.first
        }
        .onChange(of: model.openSheets == 0 && model.alert == nil) { _, clear in
            guard clear, let id = queuedApproval else { return }
            queuedApproval = nil
            if openApproval == nil, let approval = model.approvals.first(where: { $0.reqId == id }) {
                openApproval = approval
            }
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
        .sheet(item: $actionSheet) { sheet in
            switch sheet {
            case .generator:
                GeneratorSheet()
                    .trackedSheet()
                    .environment(model)
            case .scanCode:
                // A scanned link waits for the sheet to close, then opens Add verification code.
                CodeScanSheet { model.receiveOtpLink($0.uri) }
                    .trackedSheet()
                    .environment(model)
            case .autofillOffer:
                Group {
                    #if DEBUG
                    AutoFillOfferSheet(enabled: Demo.route == "autofill-offer:on")
                    #else
                    AutoFillOfferSheet()
                    #endif
                }
                .trackedSheet()
                .environment(model)
            }
        }
        // Once nothing else is on screen.
        .onChange(of: model.pendingAction, initial: true) { takeAction() }
        .onChange(of: model.openSheets) {
            takeAction()
            offerAutoFill()
        }
        .task(id: model.vaults.isEmpty) { await checkAutoFillOffer() }
        .task(id: model.vaults.map(\.id)) { await PushRegistrar.shared.publish(to: model) }
        #if DEBUG
        .onAppear { if let start = Demo.tab { tab = start } }
        #endif
    }

    private func takeAction() {
        guard model.pendingAction != nil, model.openSheets == 0, openApproval == nil, actionSheet == nil,
              let action = model.takePendingAction()
        else { return }
        switch action {
        case .search:
            tab = .search
        case .scanCode:
            actionSheet = .scanCode
        case .newItem:
            // The Items tab owns the editor (and opens the saved item).
            tab = .items
            newItemRequests += 1
        case .generator:
            actionSheet = .generator
        case .reviewApprovals:
            Task {
                await model.pollApprovals()
                guard openApproval == nil, model.openSheets == 0, let newest = model.approvals.first else { return }
                openApproval = newest
            }
        case .lock:
            break
        }
    }

    /// After the first vault, once: AutoFill, when it's off. It waits for a
    /// clear screen, so a request, a link or an action comes first.
    private func checkAutoFillOffer() async {
        guard !model.vaults.isEmpty, !model.preferences.autofillOffered else { return }
        // After the tab bar has settled in.
        try? await Task.sleep(for: .seconds(1))
        guard !Task.isCancelled else { return }
        if await CredentialStoreSync.isEnabled() {
            model.preferences.autofillOffered = true
            return
        }
        autofillOfferDue = true
        offerAutoFill()
    }

    private func offerAutoFill() {
        guard autofillOfferDue, !model.preferences.autofillOffered, model.phase == .unlocked,
              model.openSheets == 0, model.alert == nil, openApproval == nil, actionSheet == nil,
              model.pendingAction == nil, model.pairingLink == nil, model.otpLink == nil, model.credentialImport == nil
        else { return }
        autofillOfferDue = false
        actionSheet = .autofillOffer
    }

    private func openRequest(_ approval: MobilePendingApproval) {
        guard openApproval == nil, model.openSheets == 0, model.alert == nil else {
            queuedApproval = approval.reqId
            return
        }
        openApproval = approval
    }
}

private enum ActionSheet: String, Identifiable {
    case generator, scanCode, autofillOffer

    var id: String { rawValue }
}

enum AppTab: Hashable {
    case items, devices, settings, search
}
