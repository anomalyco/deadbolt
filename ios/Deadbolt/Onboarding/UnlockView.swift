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
    /// The room the form has and what its content takes, to center it.
    @State private var room = Room()

    private struct Room: Equatable {
        var visible: CGFloat = 0
        var content: CGFloat = 0
        var topMargin: CGFloat { max(0, ((visible - content) / 2 - 24).rounded()) }
    }

    private var showsOffer: Bool {
        FaceIDOffer.shows(available: faceIDAvailable, enrolled: model.biometricEnrolled)
    }

    private var faceIDFirst: Bool { model.biometricEnrolled && !usePassphrase }

    var body: some View {
        Form {
            Section {
                if !faceIDFirst {
                    SecretField(title: "Device passphrase", text: $passphrase) { submit() }
                    if showsOffer {
                        Toggle(isOn: $offerFaceID) {
                            Label("Turn on \(Biometrics.label)", systemImage: Biometrics.symbol)
                        }
                        .disabled(busy)
                    }
                }
            } header: {
                VStack(spacing: 16) {
                    DeadboltMark(size: 72)
                    Text("Deadbolt is locked")
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(Color.primary)
                        .accessibilityAddTraits(.isHeader)
                }
                .textCase(nil)
                .frame(maxWidth: .infinity)
                .padding(.bottom, 24)
            }
        }
        // Centered in the space above the actions, the keyboard's too.
        .contentMargins(.top, room.topMargin, for: .scrollContent)
        .onScrollGeometryChange(for: Room.self) { [margin = room.topMargin] geometry in
            // Above the actions and the keyboard, below the status bar. The
            // content's size includes the margin set here: take it out, or
            // each reading moves the margin and the margin moves the reading.
            Room(
                visible: geometry.containerSize.height - geometry.contentInsets.bottom - 60,
                content: geometry.contentSize.height - margin
            )
        } action: { _, new in
            // Whole points only: sub-point changes kept it relaying out forever.
            if abs(new.topMargin - room.topMargin) >= 1 { room = new }
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .readableWidth(480)
        .stepActions {
            if model.pairingLink != nil {
                PendingPairingNote(message: "Unlock to check the pairing code.")
            }
            if faceIDFirst {
                Button {
                    faceID()
                } label: {
                    Label("Unlock with \(Biometrics.label)", systemImage: Biometrics.symbol)
                }
                .primaryAction()
                .disabled(busy)
                FallbackButton("Use passphrase") { usePassphrase = true }
            } else {
                Button {
                    submit()
                } label: {
                    BusyLabel("Unlock", busy: busy, busyAccessibilityLabel: "Unlocking")
                }
                .primaryAction()
                .disabled(passphrase.isEmpty || busy)
                if model.biometricEnrolled {
                    FallbackButton("Use \(Biometrics.label)") {
                        usePassphrase = false
                        faceID()
                    }
                    .disabled(busy)
                }
            }
        }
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
                // Only a newly shown offer resets the toggle, so an explicit
                // "off" survives a trip through Control Center.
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