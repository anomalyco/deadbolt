import SwiftUI
import UIKit

@main
struct DeadboltApp: App {
    /// Quick actions, the APNs token and notification taps.
    @UIApplicationDelegateAdaptor(DeadboltAppDelegate.self) private var appDelegate
    @State private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase

    init() {
        PrivacyCurtain.shared.install()
        #if DEBUG
        let model = Demo.model() ?? AppModel()
        #else
        let model = AppModel()
        #endif
        _model = State(initialValue: model)
        PushRegistrar.shared.attach(model)
        SystemActionInbox.handler = { [weak model] action in model?.perform(action) }
        #if DEBUG
        // `-demoRoute action:<search|new-item|generator|scan-code|review-approvals|lock>`:
        // as if a Shortcut, quick action or control asked, once the demo device is ready.
        if Demo.route?.hasPrefix("action:") == true, let action = Demo.routeArgument.flatMap(SystemAction.init(rawValue:)) {
            Task {
                try? await Task.sleep(for: .seconds(3))
                SystemActionInbox.deliver(action)
            }
        }
        #endif
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .onOpenURL { model.handleIncomingURL($0) }
        }
        .onChange(of: scenePhase) { _, phase in
            model.scenePhaseChanged(active: phase == .active, background: phase == .background)
        }
        .commands { DeadboltCommands() }
    }
}