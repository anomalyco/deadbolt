import SwiftUI

/// First run's steps after Welcome, as the desktop app's.
enum FirstRunStep: Hashable {
    case create, join, recover
}

/// First run, as the desktop app's: the mark and two ways in, Create a
/// vault or Join from another device, with Recover a vault as a quiet last
/// resort. Nothing is asked before the choice. A `dbjoin1:` link that
/// opened the app waits, said quietly, and Join takes it.
struct WelcomeView: View {
    @Environment(AppModel.self) private var model
    @State private var path: [FirstRunStep] = []

    var body: some View {
        NavigationStack(path: $path) {
            // Centered a little above the middle when it fits; at large
            // text sizes it scrolls instead, under the pinned actions.
            ViewThatFits(in: .vertical) {
                VStack(spacing: 20) {
                    Spacer()
                    intro
                    Spacer()
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                ScrollView {
                    intro
                        .padding(.vertical, 24)
                        .frame(maxWidth: .infinity)
                }
            }
            .stepActions {
                if model.pairingLink != nil {
                    PendingPairingNote(message: "Code received.")
                }
                NavigationLink("Create a vault", value: FirstRunStep.create)
                    .primaryAction()
                NavigationLink("Join from another device", value: FirstRunStep.join)
                    .secondaryAction()
                FallbackButton("Recover a vault") { path.append(.recover) }
            }
            .navigationDestination(for: FirstRunStep.self) { step in
                switch step {
                case .create: FirstPassphraseView(purpose: .create)
                case .recover: FirstPassphraseView(purpose: .recover)
                case .join: FirstJoinView()
                }
            }
        }
        // Leaving Join (Back) ends its pairing and drops what arrived.
        .onChange(of: path) { _, steps in
            if !steps.contains(.join) { model.cancelFirstJoin() }
        }
        .onAppear {
            #if DEBUG
            // `-demo welcome -demoRoute welcome-create | welcome-join[:code] | welcome-recover`.
            if path.isEmpty {
                if Demo.takes("welcome-create") { path = [.create] }
                if Demo.takes("welcome-join") { path = [.join] }
                if Demo.takes("welcome-recover") { path = [.recover] }
            }
            #endif
        }
    }

    private var intro: some View {
        VStack(spacing: 20) {
            DeadboltMark(size: 88)
            Text("Deadbolt")
                .font(.largeTitle.weight(.bold))
                .accessibilityAddTraits(.isHeader)
        }
        .padding(.horizontal, 32)
        .frame(maxWidth: 560)
    }
}

/// The passphrase this device is protected by, as the desktop's: twice,
/// each with an eye, under a three-bar meter. Argon2id wraps this device's
/// keys with it. Face ID can stand in for it (offered here), but it is the
/// root. Create makes the first vault and shows its recovery kit; a join
/// stores the vault that waits in memory; Recover sets the device up, then
/// asks for the 24 words.
struct FirstPassphraseView: View {
    enum Purpose { case create, join, recover }

    let purpose: Purpose
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var deviceName = UIDevice.current.name
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var busy = false
    @State private var faceIDAvailable = false
    @State private var enableFaceID = true
    /// Rust's strength check, run off the main actor once typing pauses.
    @State private var check: MobilePassphraseCheck?
    /// `check` is for an earlier passphrase: the button waits for the new one.
    @State private var checking = false

    private var name: String { deviceName.trimmingCharacters(in: .whitespaces) }
    private var mismatch: Bool { !confirm.isEmpty && confirm != passphrase }
    private var ready: Bool { !checking && (check?.valid ?? false) && passphrase == confirm && !name.isEmpty }

    private var submitTitle: LocalizedStringKey {
        switch purpose {
        case .create: "Create vault"
        case .join: "Open vault"
        case .recover: "Continue"
        }
    }

    var body: some View {
        Form {
            if purpose != .join {
                // A join's name went to the inviter with the pairing.
                Section("Name") {
                    TextField(ThisDevice.kind, text: $deviceName)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                }
            }
            Section {
                SecretField(title: "Passphrase", text: $passphrase, purpose: .newPassphrase)
                SecretField(title: "Repeat passphrase", text: $confirm, purpose: .newPassphrase) { submit() }
            } header: {
                Text("It unlocks Deadbolt on this \(ThisDevice.kind). There’s no reset.")
                    .textCase(nil)
            } footer: {
                strength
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
        .navigationTitle("Create a passphrase")
        .scrollDismissesKeyboard(.interactively)
        .navigationBarBackButtonHidden(busy || purpose == .join)
        .toolbar {
            if purpose == .join {
                // Back to the code, its words kept; the vault that arrived is dropped.
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { model.cancelFirstJoin() }
                        .disabled(busy)
                }
            }
        }
        .stepActions {
            Button {
                submit()
            } label: {
                BusyLabel(submitTitle, busy: busy, busyAccessibilityLabel: "Protecting your passphrase")
            }
            .primaryAction()
            .disabled(!ready || busy)
        }
        .onChange(of: passphrase) { _, typed in
            checking = !typed.isEmpty
            if typed.isEmpty { check = nil }
        }
        .task(id: passphrase) { await checkStrength() }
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

    /// The desktop's meter: three bars and a word, or the mismatch.
    @ViewBuilder private var strength: some View {
        if let check {
            let strength = PassphraseStrength(valid: check.valid, score: check.score)
            HStack(spacing: 8) {
                HStack(spacing: 3) {
                    ForEach(0..<3, id: \.self) { index in
                        Capsule()
                            .fill(index < strength.bars ? (check.valid ? AnyShapeStyle(.green) : AnyShapeStyle(.orange)) : AnyShapeStyle(.quaternary))
                            .frame(width: 24, height: 4)
                    }
                }
                .accessibilityHidden(true)
                if mismatch {
                    Text("Doesn’t match the passphrase.")
                } else {
                    Text(strength.label)
                }
            }
            .accessibilityElement(children: .combine)
        } else if mismatch {
            Text("Doesn’t match the passphrase.")
        }
    }

    private func clearSecrets() {
        passphrase = ""
        confirm = ""
        check = nil
        checking = false
    }

    /// A long passphrase takes the check a moment: never on the main actor,
    /// and not for every keystroke.
    private func checkStrength() async {
        let typed = passphrase
        guard !typed.isEmpty else { return }
        try? await Task.sleep(for: .milliseconds(150))
        guard !Task.isCancelled else { return }
        let result = await Task.detached(priority: .userInitiated) {
            mobileCheckPassphraseStrength(passphrase: typed)
        }.value
        guard !Task.isCancelled else { return }
        check = result
        checking = false
    }

    private func submit() {
        guard ready, !busy else { return }
        let entered = passphrase
        let deviceName = name
        // Not offered (no biometrics here): nil, so nothing is opted out.
        let faceID: Bool? = faceIDAvailable ? enableFaceID : nil
        busy = true
        Task {
            let done: Bool
            switch purpose {
            case .create:
                done = await model.createFirstVault(passphrase: entered, deviceName: deviceName, enableFaceID: faceID)
            case .join:
                done = await model.finishFirstJoin(passphrase: entered, enableFaceID: faceID)
            case .recover:
                model.firstRunRecover = true
                done = await model.createDevice(passphrase: entered, deviceName: deviceName, enableFaceID: faceID)
                if !done { model.firstRunRecover = false }
            }
            if done { clearSecrets() }
            busy = false
        }
    }
}
