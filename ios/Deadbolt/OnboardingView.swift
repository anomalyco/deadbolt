import SwiftUI

/// First run: what Deadbolt is, then this iPhone's device passphrase.
struct OnboardingView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 28) {
                Spacer(minLength: 24)
                DeadboltMark(size: 64)
                VStack(alignment: .leading, spacing: 10) {
                    Text("Deadbolt")
                        .font(.largeTitle.weight(.bold))
                    Text("Passwords, passkeys and codes, kept on your own devices and synced only through storage you own.")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                VStack(alignment: .leading, spacing: 18) {
                    feature("iphone.and.arrow.forward", "Pair with your Mac", "Scan a code and this iPhone joins your vault.")
                    feature(Biometrics.symbol, "Approve with \(Biometrics.label)", "Your Mac's agents ask; you allow or deny here while Deadbolt is open.")
                    feature("key.viewfinder", "AutoFill everywhere", "Passwords, passkeys and one-time codes in every app.")
                }
                Spacer()
                if model.pairingLink != nil {
                    PendingPairingNote(
                        message: "Pairing code received. Set up this iPhone first, then check the code with your Mac.",
                        onDismiss: { model.endPairing() }
                    )
                }
                NavigationLink("Set up this iPhone") { CreatePassphraseView() }
                    .buttonStyle(PrimaryButtonStyle())
            }
            .padding(24)
            .background(Theme.background)
        }
    }

    private func feature(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: symbol)
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(Theme.accent)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.semibold))
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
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
                ScreenHeader(
                    title: "Device passphrase",
                    subtitle: "It unlocks Deadbolt on this iPhone. Nobody can reset it, Deadbolt included, so pick one you'll remember."
                )
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("This iPhone's name")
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
                        detail: "Your passphrase still works, and Settings can turn this off.",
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

/// How a vault arrives on this iPhone: paired from a Mac, created fresh, or
/// recovered with its 24 words.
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
                ScreenHeader(
                    title: isFirstVault ? "Add your first vault" : "Add a vault",
                    subtitle: "Join a vault from your Mac, start a new one, or bring one back with its recovery kit."
                )
                .padding(.bottom, 10)
                NavigationLink { PairingView() } label: {
                    ChoiceRow(symbol: "qrcode.viewfinder", title: "Pair with your Mac",
                              detail: "Run deadbolt pair --qr on your Mac, then scan or paste its code.")
                }
                NavigationLink { CreateVaultView() } label: {
                    ChoiceRow(symbol: "plus.rectangle.on.folder", title: "Create a new vault",
                              detail: "Starts empty on this iPhone, with a fresh 24-word recovery kit.")
                }
                NavigationLink { RecoverVaultView() } label: {
                    ChoiceRow(symbol: "lifepreserver", title: "Recover a vault",
                              detail: "Lost every device? Use the 24 words and the vault's remote storage.")
                }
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
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Turn on \(Biometrics.label)").font(.subheadline.weight(.semibold))
                        Text("Unlock Deadbolt without typing your passphrase.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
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
                    ScreenHeader(title: "New vault", subtitle: "You can share it with your other devices later.")
                    VStack(alignment: .leading, spacing: 8) {
                        PlainField(title: "Vault name", text: $name)
                            .onChange(of: name) { _, typed in name = VaultName.normalize(typed) }
                        Text("Lowercase letters, digits, - and _, starting with a letter.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Button(busy ? "Creating…" : "Create vault") { create() }
                        .buttonStyle(PrimaryButtonStyle())
                        .disabled(busy || !VaultName.isValid(name))
                }
            }
            .padding(24)
        }
        .background(Theme.background)
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(created != nil)
        .interactiveDismissDisabled(created != nil)
    }

    private func kit(_ created: MobileVaultCreated) -> some View {
        let words = created.recoveryKit.split(whereSeparator: \.isWhitespace).map(String.init)
        return VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Recovery kit",
                subtitle: "These 24 words can rebuild \(created.vault.name) if you lose every device. Write them down and keep them offline. Deadbolt won't show them again."
            )
            // No copy button: the recovery root never goes on the clipboard.
            RecoveryWordsGrid(words: words)
                .privacySensitive()
            CheckboxRow(title: "I've stored these words somewhere safe", isOn: $stored)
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
