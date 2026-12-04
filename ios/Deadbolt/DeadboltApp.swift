import SwiftUI

@main
struct DeadboltApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .onOpenURL { url in
                    Task { await model.importFile(url) }
                }
        }
        .onChange(of: phase) { _, phase in
            // Secrets never outlive the app on screen: leaving it locks.
            if phase == .background { model.lock() }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            switch model.state {
            case .empty: SetupView()
            case .locked: LockedView()
            case .unlocked: ItemListView()
            }
        }
        .alert(
            "Deadbolt",
            isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } }),
            presenting: model.message
        ) { _ in
            Button("OK") { model.message = nil }
        } message: { Text($0) }
    }
}

/// Copies to the pasteboard for this device only (never Universal
/// Clipboard), cleared after 90 seconds when it holds a secret.
enum Clipboard {
    static func copy(_ value: String, secret: Bool) {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if secret { options[.expirationDate] = Date().addingTimeInterval(90) }
        UIPasteboard.general.setItems([["public.utf8-plain-text": value]], options: options)
    }
}
