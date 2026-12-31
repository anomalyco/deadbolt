import SwiftUI

/// The old Deadbolt app's vaults, still in this app's container (the new app
/// kept its bundle id). Their passphrase brings every one over. On first run
/// it also becomes this device's passphrase, with Start fresh for a new
/// device instead; from Settings they join the vaults already here. Other
/// devices that brought over the same old vault merge with it later, while
/// the app is open.
struct LegacyImportView: View {
    let firstRun: Bool
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var busy = false
    @State private var wrong = false
    @State private var faceIDAvailable = false
    @State private var enableFaceID = true

    var body: some View {
        Form {
            Section {
                SecretField(title: "Old passphrase", text: $passphrase) { submit() }
            } header: {
                Text("Found your Deadbolt vault. Enter your old passphrase to bring it over.")
                    .textCase(nil)
            } footer: {
                if wrong {
                    Text("That isn’t your old passphrase.")
                        .foregroundStyle(.red)
                } else if firstRun {
                    Text("It unlocks Deadbolt on this \(ThisDevice.kind) from now on.")
                }
            }
            if firstRun, faceIDAvailable {
                Section {
                    Toggle(isOn: $enableFaceID) {
                        Label("Unlock with \(Biometrics.label)", systemImage: Biometrics.symbol)
                    }
                }
            }
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Bring over your vault")
        .scrollDismissesKeyboard(.interactively)
        .navigationBarBackButtonHidden(busy)
        .stepActions {
            Button {
                submit()
            } label: {
                BusyLabel("Import", busy: busy, busyAccessibilityLabel: "Bringing your vault over")
            }
            .primaryAction()
            .disabled(passphrase.isEmpty || busy)
            if firstRun {
                FallbackButton("Start fresh") { model.startFresh() }
                    .disabled(busy)
            }
        }
        .onChange(of: passphrase) { wrong = false }
        .onAppear { faceIDAvailable = Biometrics.available() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { passphrase = "" }
        }
        .onDisappear { passphrase = "" }
    }

    private func submit() {
        guard !passphrase.isEmpty, !busy else { return }
        let entered = passphrase
        let deviceName = UIDevice.current.name
        // Not offered (no biometrics here): nil, so nothing is opted out.
        let faceID: Bool? = firstRun && faceIDAvailable ? enableFaceID : nil
        busy = true
        Task {
            do {
                let done = firstRun
                    ? try await model.setupFromLegacy(passphrase: entered, deviceName: deviceName, enableFaceID: faceID)
                    : try await model.importLegacy(passphrase: entered)
                if done {
                    passphrase = ""
                    if !firstRun { dismiss() }
                }
            } catch {
                wrong = true
            }
            busy = false
        }
    }
}
