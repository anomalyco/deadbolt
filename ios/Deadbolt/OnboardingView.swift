import SwiftUI

/// First run: this iPhone's device passphrase, then Create vault or Join
/// existing vault.
struct OnboardingView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 28) {
                Spacer(minLength: 24)
                DeadboltMark(size: 64)
                Text("Deadbolt")
                    .font(.largeTitle.weight(.bold))
                Spacer()
                if model.pairingLink != nil {
                    PendingPairingNote(message: "Code received.", onDismiss: { model.endPairing() })
                }
                NavigationLink("Get started") { CreatePassphraseView() }
                    .buttonStyle(PrimaryButtonStyle())
            }
            .padding(24)
            .background(Theme.background)
        }
    }
}

/// The device passphrase: Argon2id-wraps this iPhone's keys. Face ID can
/// stand in for it (offered here, checked), but it is the root.
struct CreatePassphraseView: View {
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

    private var ready: Bool {
        (check?.valid ?? false) && passphrase == confirm && !deviceName.trimmingCharacters(in: .whitespaces).isEmpty
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                ScreenHeader(title: "Passphrase", subtitle: "It unlocks Deadbolt on this iPhone. Nobody can reset it.")
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Name")
                    PlainField(title: "iPhone", text: $deviceName)
                }
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Passphrase")
                    SecretField(title: "Passphrase", text: $passphrase, purpose: .newPassphrase)
                    SecretField(title: "Confirm passphrase", text: $confirm, purpose: .newPassphrase) { submit() }
                    strength
                }
                if faceIDAvailable {
                    CheckboxRow(
                        title: "Unlock with \(Biometrics.label)",
                        symbol: Biometrics.symbol,
                        isOn: $enableFaceID
                    )
                    .padding(14)
                    .cardSurface()
                    .disabled(busy)
                }
                Button {
                    submit()
                } label: {
                    BusyLabel("Continue", busy: busy, busyAccessibilityLabel: "Deriving your key")
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!ready || busy)
            }
            .padding(24)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Theme.background)
        .navigationBarTitleDisplayMode(.inline)
        .interactiveDismissDisabled(busy)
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

    private func clearSecrets() {
        passphrase = ""
        confirm = ""
        check = nil
    }

    @ViewBuilder private var strength: some View {
        if let check {
            HStack(spacing: 8) {
                HStack(spacing: 3) {
                    ForEach(0..<4, id: \.self) { index in
                        Capsule()
                            .fill(index < Int(check.score) ? (check.valid ? Theme.accent : Theme.warning) : Theme.hairline)
                            .frame(width: 22, height: 4)
                    }
                }
                Text(!confirm.isEmpty && confirm != passphrase ? "Passphrases don't match" : check.summary)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private func submit() {
        guard ready, !busy else { return }
        let entered = passphrase
        busy = true
        Task {
            let name = deviceName.trimmingCharacters(in: .whitespaces)
            // Not offered (no biometrics here): nil, so nothing is opted out.
            let faceID: Bool? = faceIDAvailable ? enableFaceID : nil
            if await model.createDevice(passphrase: entered, deviceName: name, enableFaceID: faceID) {
                clearSecrets()
            }
            busy = false
        }
    }
}

/// First run once set up: Create vault, or Join existing vault with another
/// device's code. Recovering with the 24 words stays a quiet last resort.
struct AddVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var isFirstVault = false
    /// Checked on appear and on each return to the foreground, not per render.
    @State private var faceIDAvailable = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Spacer(minLength: 40)
                DeadboltMark(size: 56)
                    .padding(.bottom, 20)
                NavigationLink { CreateVaultView() } label: {
                    Text("Create vault")
                }
                .buttonStyle(PrimaryButtonStyle())
                NavigationLink { JoinVaultView(inSheet: false) } label: {
                    Text("Join existing vault")
                }
                .buttonStyle(SecondaryButtonStyle())
                NavigationLink { RecoverVaultView() } label: {
                    Text("Recover a vault").font(.footnote).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.top, 6)
                if isFirstVault, FaceIDOffer.shows(available: faceIDAvailable, enrolled: model.biometricEnrolled) {
                    FaceIDOfferRow()
                        .padding(.top, 14)
                        .transition(.opacity)
                }
            }
            .buttonStyle(.plain)
            .padding(24)
            .animation(reduceMotion ? nil : .smooth(duration: 0.2), value: model.biometricEnrolled)
        }
        .background(Theme.background)
        .onAppear { faceIDAvailable = Biometrics.available() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { faceIDAvailable = Biometrics.available() } }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if isFirstVault {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Lock") { model.lock() }
                }
            }
        }
    }
}

/// Before the first vault (and before Settings exists): one tap turns on Face
/// ID unlock. `AddVaultView` hides it once it's on; errors stay inline.
private struct FaceIDOfferRow: View {
    @Environment(AppModel.self) private var model
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button { enable() } label: {
                HStack(spacing: 12) {
                    Image(systemName: Biometrics.symbol)
                        .font(.system(size: 17, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 28)
                    Text("Turn on \(Biometrics.label)").font(.subheadline.weight(.semibold))
                    Spacer(minLength: 0)
                    BusyLabel(busy: busy, busyAccessibilityLabel: "Turning on \(Biometrics.label)") {
                        Text("Turn On").font(.subheadline.weight(.medium)).foregroundStyle(Theme.accent)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cornerRadius, style: .continuous)
                    .strokeBorder(Theme.hairline, lineWidth: 1)
            )
            .disabled(busy)
            if let error { InlineError(message: error) }
        }
    }

    private func enable() {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            switch await model.setFaceID(true) {
            case .done: model.show("\(Biometrics.label) is on", symbol: Biometrics.symbol)
            case .cancelled, .interrupted: break
            case let .failed(message): error = message
            }
            busy = false
        }
    }
}

/// Names a new vault, then shows its recovery kit exactly once.
struct CreateVaultView: View {
    /// Opened from the vault switcher, with Cancel.
    var inSheet = false
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = "personal"
    @State private var created: MobileVaultCreated?
    @State private var stored = false
    @State private var busy = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if let created {
                    kit(created)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        PlainField(title: "Name", text: $name)
                            .onChange(of: name) { _, typed in name = VaultName.normalize(typed) }
                        if !name.isEmpty, !VaultName.isValid(name) {
                            Text("Use a-z, 0-9, - and _, starting with a letter.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button(busy ? "Creating…" : "Create") { create() }
                        .buttonStyle(PrimaryButtonStyle())
                        .disabled(busy || !VaultName.isValid(name))
                }
            }
            .padding(24)
        }
        .background(Theme.background)
        .navigationTitle(created == nil ? "New vault" : "")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(created != nil)
        .interactiveDismissDisabled(created != nil || busy)
        .toolbar {
            if inSheet, created == nil {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() }.disabled(busy) }
            }
        }
    }

    private func kit(_ created: MobileVaultCreated) -> some View {
        let words = created.recoveryKit.split(whereSeparator: \.isWhitespace).map(String.init)
        return VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(title: "Save your recovery kit", subtitle: "Deadbolt won't show these 24 words again.")
            // No copy button: the recovery root never goes on the clipboard.
            RecoveryWordsGrid(words: words)
                .privacySensitive()
            CheckboxRow(title: "I’ve saved these words", isOn: $stored)
            Button("Done") {
                Task {
                    await model.vaultAdded(created.vault)
                    self.created = nil
                    dismiss()
                }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(!stored)
        }
    }

    private func create() {
        busy = true
        let vaultName = name
        Task {
            defer { busy = false }
            do {
                created = try await model.run { try $0.createVault(name: vaultName) }
            } catch {
                model.report(error)
            }
        }
    }
}

/// Vault names are slugs: 1–64 lowercase letters, digits, `-` or `_`,
/// starting with a letter (the Rust core's rule).
enum VaultName {
    static func normalize(_ typed: String) -> String {
        String(typed.lowercased().map { $0 == " " ? "-" : $0 }.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }.prefix(64))
    }

    static func isValid(_ name: String) -> Bool {
        guard let first = name.first, first.isASCII, first.isLetter, name.count <= 64 else { return false }
        return normalize(name) == name
    }
}
