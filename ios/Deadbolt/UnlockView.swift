import SwiftUI

/// Locked: Face ID when it's enrolled (tried once each time the app comes to
/// the foreground, never from the background), the device passphrase
/// otherwise or as the fallback. A passphrase unlock offers to turn on Face
/// ID, checked until the user turns it off or unchecks the offer.
struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var passphrase = ""
    @State private var busy = false
    @State private var usePassphrase = false
    @State private var triedFaceID = false
    /// Checked when the view appears and on each return to the foreground.
    @State private var faceIDAvailable = false
    @State private var offerFaceID = false

    private var showsOffer: Bool {
        FaceIDOffer.shows(available: faceIDAvailable, enrolled: model.biometricEnrolled)
    }

    var body: some View {
        VStack(spacing: 28) {
            Spacer()
            DeadboltMark(size: 72)
            VStack(spacing: 6) {
                Text("Deadbolt is locked").font(.title2.weight(.semibold))
                Text("Your vaults are encrypted on this iPhone.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if model.pairingLink != nil {
                PendingPairingNote(message: "Unlock to check the pairing code from your Mac.", onDismiss: { model.endPairing() })
            }
            VStack(spacing: 12) {
                if model.biometricEnrolled && !usePassphrase {
                    Button {
                        faceID()
                    } label: {
                        Label("Unlock with \(Biometrics.label)", systemImage: Biometrics.symbol)
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(busy)
                    Button("Use passphrase") { usePassphrase = true }
                        .font(.subheadline.weight(.medium))
                        .padding(.top, 4)
                } else {
                    SecretField(title: "Device passphrase", text: $passphrase) { submit() }
                    if showsOffer {
                        CheckboxRow(title: "Turn on \(Biometrics.label)", isOn: $offerFaceID)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 2)
                            .disabled(busy)
                    }
                    Button {
                        submit()
                    } label: {
                        BusyLabel("Unlock", busy: busy, busyAccessibilityLabel: "Unlocking")
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(passphrase.isEmpty || busy)
                    if model.biometricEnrolled {
                        Button("Use \(Biometrics.label)") { usePassphrase = false; faceID() }
                            .font(.subheadline.weight(.medium))
                            .padding(.top, 4)
                    }
                }
            }
        }
        .padding(24)
        .onAppear {
            faceIDAvailable = Biometrics.available()
            refreshOffer()
        }
        // Face ID forgotten (biometry changed) or turned off: offer it afresh.
        .onChange(of: model.biometricEnrolled) { refreshOffer() }
        .task(id: scenePhase) {
            guard scenePhase == .active, model.biometricEnrolled, !usePassphrase, !triedFaceID else { return }
            triedFaceID = true
            faceID()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                // Only a newly shown offer resets the box, so an explicit
                // uncheck survives a trip through Control Center.
                let wasShown = showsOffer
                faceIDAvailable = Biometrics.available()
                if !wasShown, showsOffer { refreshOffer() }
            }
            guard phase == .background else { return }
            passphrase = ""
            triedFaceID = false
        }
        .onDisappear { passphrase = "" }
    }

    private func refreshOffer() {
        offerFaceID = FaceIDOffer.defaultOffer(
            available: faceIDAvailable, enrolled: model.biometricEnrolled, optedOut: model.preferences.faceIDOptedOut
        )
    }

    private func faceID() {
        guard !busy else { return }
        busy = true
        Task {
            await model.unlockWithFaceID()
            busy = false
        }
    }

    private func submit() {
        guard !passphrase.isEmpty, !busy else { return }
        busy = true
        Task {
            if await model.unlock(passphrase: passphrase, offerFaceID: showsOffer ? offerFaceID : nil) { passphrase = "" }
            busy = false
        }
    }
}