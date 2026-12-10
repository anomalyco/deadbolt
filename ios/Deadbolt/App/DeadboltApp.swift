import SwiftUI
import UIKit

@main
struct DeadboltApp: App {
    @State private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase

    init() {
        PrivacyCurtain.shared.install()
        #if DEBUG
        _model = State(initialValue: Demo.model() ?? AppModel())
        #else
        _model = State(initialValue: AppModel())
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