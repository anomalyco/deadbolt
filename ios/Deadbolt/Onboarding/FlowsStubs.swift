import SwiftUI

// Placeholders until the onboarding, pairing and devices screens land. Delete this file with them.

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
struct DevicesView: View { var body: some View { Text("Devices").navigationTitle("Devices") } }
