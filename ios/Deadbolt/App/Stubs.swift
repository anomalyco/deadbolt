import SwiftUI

// Placeholders: each screen's real file replaces its struct here.

struct WelcomeView: View { var body: some View { Text("Welcome") } }
struct UnlockView: View { var body: some View { Text("Locked") } }
struct AddVaultView: View {
    var isFirstVault = false
    var body: some View { Text("Add vault") }
}
struct PairingView: View {
    let linkId: UUID?
    var body: some View { Text("Pairing") }
}
struct ItemsView: View { var body: some View { Text("Items").navigationTitle("Items") } }
struct ItemSearchView: View { var body: some View { Text("Search") } }
struct DevicesView: View { var body: some View { Text("Devices").navigationTitle("Devices") } }
struct SettingsView: View { var body: some View { Text("Settings").navigationTitle("Settings") } }
struct ApprovalBanner: View {
    let approval: MobilePendingApproval
    var more = 0
    let action: () -> Void
    var body: some View { Button("Approval", action: action) }
}
struct ApprovalSheetView: View {
    let approval: MobilePendingApproval
    var body: some View { Text("Approval") }
}