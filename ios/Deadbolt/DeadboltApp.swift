import SwiftUI

@main
struct DeadboltApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .tint(Theme.accent)
                // M3: the curtain goes up the moment the scene stops being
                // active, before iOS snapshots the window for the app switcher.
                .overlay {
                    if scenePhase != .active { PrivacyCurtainView().ignoresSafeArea() }
                }
        }
        .onChange(of: scenePhase) { _, phase in
            model.scenePhaseChanged(active: phase == .active, background: phase == .background)
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            switch model.phase {
            case .starting:
                EmptyView()
            case .welcome:
                OnboardingView()
            case .locked:
                UnlockView()
            case .unlocked:
                if model.vaultsLoaded && model.vaults.isEmpty {
                    NavigationStack { AddVaultView(isFirstVault: true) }
                } else {
                    MainTabView()
                }
            }
        }
        .animation(.smooth(duration: 0.25), value: model.phase)
        .overlay(alignment: .top) {
            if let toast = model.toast {
                ToastView(toast: toast)
                    .padding(.top, 8)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.snappy, value: model.toast)
        .alert(
            "Deadbolt",
            isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } }),
            presenting: model.alert
        ) { _ in
            Button("OK", role: .cancel) {}
        } message: { message in
            Text(message)
        }
    }
}

struct ToastView: View {
    let toast: Toast
    var body: some View {
        Label(toast.message, systemImage: toast.symbol)
            .font(.subheadline.weight(.medium))
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.thickMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(Theme.hairline, lineWidth: 1))
            .accessibilityAddTraits(.updatesFrequently)
    }
}