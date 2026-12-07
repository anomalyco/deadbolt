import SwiftUI
import UIKit

@main
struct DeadboltApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        PrivacyCurtain.shared.install()
        // AccentColor is monochrome white in dark mode; keep switches readable against white thumbs across sheets.
        UISwitch.appearance().onTintColor = .systemGreen
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .toggleStyle(SwitchToggleStyle(tint: Color(uiColor: .systemGreen)))
                .onOpenURL { model.handleIncomingURL($0) }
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
        // A `dbjoin1:` link opens the pairing check once unlocked, including
        // right after first-run setup. Swiping it away forgets that link.
        .sheet(item: Binding(
            get: { model.presentedPairing },
            set: { if $0 == nil, let shown = model.presentedPairing { model.endPairing(shown.id) } }
        )) { link in
            NavigationStack { PairingView(linkId: link.id) }
                .trackedSheet(yieldsToLinks: false)
                .environment(model)
        }
        // Waits for open sheets to close: UIKit can't stack it on them.
        .alert(
            "Deadbolt",
            isPresented: Binding(get: { model.alert != nil && model.openSheets == 0 }, set: { if !$0 { model.alert = nil } }),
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