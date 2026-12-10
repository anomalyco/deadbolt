import SwiftUI

/// The app's four states: starting, first run, locked and unlocked. Owns
/// what floats above every screen: the toast (each tab hosts its own, above
/// the tab bar), Join a vault for a `dbjoin1:` link, the alert for errors
/// outside a sheet, and the haptics for both.
struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            switch model.phase {
            case .starting:
                Color.clear
            case .welcome:
                WelcomeView().toastHost()
            case .locked:
                UnlockView().toastHost()
            case .unlocked:
                if model.firstRunKit, model.unconfirmedKit != nil {
                    // First run's create: the recovery kit, then the vault.
                    NavigationStack { NewVaultView() }
                        .toastHost()
                } else if model.vaultsLoaded && model.vaults.isEmpty {
                    NavigationStack { AddVaultView(isFirstVault: true) }
                        .toastHost()
                } else {
                    MainTabs()
                }
            }
        }
        .animation(.smooth(duration: 0.25), value: model.phase)
        .sensoryFeedback(trigger: model.toast) { _, toast in toast?.feedback }
        .sensoryFeedback(.error, trigger: model.alert) { _, alert in alert != nil }
        // A `dbjoin1:` link opens Join a vault once unlocked, including right
        // after first-run setup. Swiping it away forgets that link.
        .sheet(item: Binding(
            get: { model.presentedPairing },
            set: { if $0 == nil, let shown = model.presentedPairing { model.endPairing(shown.id) } }
        )) { link in
            NavigationStack { JoinVaultView(linkId: link.id) }
                .trackedSheet(yieldsToLinks: false, opensItself: true)
                .environment(model)
        }
        // Verification-code links and Credential Exchange imports, after Join a vault.
        .incomingSheets()
        // Each vault's notification route follows the vault list, down to
        // none: removing the last vault retires its route too.
        .task(id: model.phase == .unlocked && model.vaultsLoaded ? model.vaults.map(\.id) : nil) {
            await PushRegistrar.shared.publish(to: model)
        }
        // Waits for open sheets (and one on its way up) to close: UIKit can't stack it on them.
        .alert(
            "Deadbolt",
            isPresented: Binding(
                get: { model.alert != nil && model.openSheets == 0 && model.autoSheet == nil },
                set: { if !$0 { model.alert = nil } }
            ),
            presenting: model.alert
        ) { _ in
            Button("OK", role: .cancel) {}
        } message: { message in
            Text(message)
        }
    }
}
