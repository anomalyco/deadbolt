import SwiftUI

/// First run: the mark, what Deadbolt is, and the way in: this device's
/// passphrase. A `dbjoin1:` link that opened the app waits, said quietly.
struct WelcomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Spacer()
                DeadboltMark(size: 88)
                VStack(spacing: 8) {
                    Text("Deadbolt")
                        .font(.largeTitle.weight(.bold))
                    Text("Passwords, passkeys and codes that stay on your own devices.")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
                Spacer()
                Spacer()
            }
            .padding(.horizontal, 32)
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
            .stepActions {
                if model.pairingLink != nil {
                    PendingPairingNote(message: "Pairing code received. Set up this \(ThisDevice.kind) first, then check it.")
                }
                NavigationLink("Set up this \(ThisDevice.kind)") { DevicePassphraseView() }
                    .primaryAction()
            }
        }
    }
}

/// The device passphrase: Argon2id wraps this device's keys with it. Face
/// ID can stand in for it (offered here, checked), but it is the root.
struct DevicePassphraseView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var deviceName = UIDevice.current.name
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var busy = false
    @State private var faceIDAvailable = false
    @State private var enableFaceID = true
    /// Rust's strength check, run once per edit rather than on every render.
    @State private var check: MobilePassphraseCheck?

    private var name: String { deviceName.trimmingCharacters(in: .whitespaces) }
    private var mismatch: Bool { !confirm.isEmpty && confirm != passphrase }
    private var ready: Bool { (check?.valid ?? false) && passphrase == confirm && !name.isEmpty }

    var body: some View {
        Form {
            Section("Name") {
                TextField(ThisDevice.kind, text: $deviceName)
                    .autocorrectionDisabled()
                    .submitLabel(.next)
            }
            Section {
                SecretField(title: "Passphrase", text: $passphrase, purpose: .newPassphrase)
                SecretField(title: "Confirm passphrase", text: $confirm, purpose: .newPassphrase) { submit() }
            } header: {
                Text("Passphrase")
            } footer: {
                VStack(alignment: .leading, spacing: 8) {
                    strength
                    Text("It unlocks Deadbolt on this \(ThisDevice.kind). Nobody can reset it, Deadbolt included, so pick one you'll remember.")
                }
            }
            if faceIDAvailable {
                Section {
                    Toggle(isOn: $enableFaceID) {
                        Label("Unlock with \(Biometrics.label)", systemImage: Biometrics.symbol)
                    }
                }
            }
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Device passphrase")
        .scrollDismissesKeyboard(.interactively)
        .navigationBarBackButtonHidden(busy)
        .stepActions {
            Button {
                submit()
            } label: {
                BusyLabel("Continue", busy: busy, busyAccessibilityLabel: "Deriving your key")
            }
            .primaryAction()
            .disabled(!ready || busy)
        }
        .onChange(of: passphrase) { _, typed in
            check = typed.isEmpty ? nil : mobileCheckPassphraseStrength(passphrase: typed)
        }
        .onAppear { faceIDAvailable = Biometrics.available() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                faceIDAvailable = Biometrics.available()
            } else if phase == .background {
                clearSecrets()
            }
        }
        .onDisappear { clearSecrets() }
    }

    /// Rust's score as four bars and its summary, or the mismatch.
    @ViewBuilder private var strength: some View {
        if let check {
            HStack(spacing: 8) {
                HStack(spacing: 3) {
                    ForEach(0..<4, id: \.self) { index in
                        Capsule()
                            .fill(index < Int(check.score) ? (check.valid ? AnyShapeStyle(.green) : AnyShapeStyle(.orange)) : AnyShapeStyle(.quaternary))
                            .frame(width: 20, height: 4)
                    }
                }
                .accessibilityHidden(true)
                Text(mismatch ? "Passphrases don't match" : check.summary)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private func clearSecrets() {
        passphrase = ""
        confirm = ""
        check = nil
    }

    private func submit() {
        guard ready, !busy else { return }
        let entered = passphrase
        let deviceName = name
        // Not offered (no biometrics here): nil, so nothing is opted out.
        let faceID: Bool? = faceIDAvailable ? enableFaceID : nil
        busy = true
        Task {
            if await model.createDevice(passphrase: entered, deviceName: deviceName, enableFaceID: faceID) {
                clearSecrets()
            }
            busy = false
        }
    }
}