import SwiftUI

/// The app's four states: starting, first run, locked and unlocked. Owns
/// what floats above every screen: the toast, the pairing check a `dbjoin1:`
/// link opens, and the alert for errors outside a sheet.
struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            switch model.phase {
            case .starting:
                Color.clear
            case .welcome:
                WelcomeView()
            case .locked:
                UnlockView()
            case .unlocked:
                if model.vaultsLoaded && model.vaults.isEmpty {
                    NavigationStack { AddVaultView(isFirstVault: true) }
                } else {
                    MainTabs()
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
        // Verification-code links and Credential Exchange imports, after the pairing check.
        .incomingSheets()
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