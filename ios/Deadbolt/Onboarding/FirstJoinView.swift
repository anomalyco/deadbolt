import SwiftUI

/// First run's Join, as the desktop's: the four words another device's Add
/// device (or `deadbolt devices add`) shows, typed, pasted or scanned, or
/// a Mac's `dbjoin1:` QR code. The pairing runs here, before anything is
/// saved: the vault arrives and waits in memory while this iPhone's
/// passphrase is chosen. A failed join stays here, its words kept, with one
/// line saying why.
struct FirstJoinView: View {
    @Environment(AppModel.self) private var model
    @State private var code = ""
    /// A scanned, pasted or linked invite, in memory only (it carries the
    /// invite's key), so Try again needs no rescan.
    @State private var invite: String?
    @State private var scanning = false
    @State private var busy = false
    @State private var issue: PairingIssue?
    @State private var task: Task<Void, Never>?
    @State private var source = CodeSource.app
    @FocusState private var focused: Bool

    private var joinCode: JoinCode? {
        if let invite { return .invite(invite) }
        return JoinCode.parse(code)
    }

    var body: some View {
        Form {
            Section {
                if invite != nil {
                    received
                } else {
                    field
                }
            } header: {
                Text("Enter the code shown on a device with your vault.")
                    .textCase(nil)
            } footer: {
                if let issue {
                    VStack(alignment: .leading, spacing: 6) {
                        InlineError(message: issue.message)
                        if issue.localNetworkHint { Text(PairingIssue.localNetworkAdvice) }
                    }
                } else if let notice = model.firstJoinNotice, !busy {
                    Text(notice)
                }
            }
            Section {
                Button { scanning = true } label: {
                    Label("Scan QR code", systemImage: "qrcode.viewfinder")
                }
            }
            // The desktop's "Get a code from": App, Mobile and CLI, and the two steps there.
            Section("Get a code from") {
                Picker("Get a code from", selection: $source) {
                    Label("App", systemImage: "laptopcomputer").tag(CodeSource.app)
                    Label("Mobile", systemImage: "iphone").tag(CodeSource.mobile)
                    Label("CLI", systemImage: "terminal").tag(CodeSource.cli)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                switch source {
                case .app:
                    Text("1. Open Deadbolt on a device with your vault")
                    Text("2. **Devices › Add device**")
                case .mobile:
                    Text("1. Open Deadbolt on your phone")
                    Text("2. **Devices › Add device**")
                case .cli:
                    Text("1. Open a terminal on a machine with your vault")
                    Text("2. Run `deadbolt devices add`")
                }
            }
            .font(.subheadline)
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Join from another device")
        .navigationBarTitleDisplayMode(.inline)
        .stepActions {
            Button {
                if let joinCode { join(joinCode) }
            } label: {
                BusyLabel(issue?.retryable == true ? "Try again" : "Join", busy: busy, busyAccessibilityLabel: "Joining")
            }
            .primaryAction()
            .disabled(busy || joinCode == nil)
        }
        // The vault arrived: choose this iPhone's passphrase. Cancel there
        // drops it and comes back here.
        .navigationDestination(isPresented: Binding(
            get: { model.firstJoin != nil },
            set: { if !$0 { model.cancelFirstJoin(saying: true) } }
        )) {
            FirstPassphraseView(purpose: .join)
        }
        .onAppear {
            // A `dbjoin1:` link that opened the app.
            if invite == nil, let linked = model.takePairingPayload() {
                invite = linked
                model.endPairing()
            }
            #if DEBUG
            if code.isEmpty, invite == nil, let typed = Demo.routeArgument, Demo.route?.hasPrefix("welcome-join") == true {
                code = JoinCode.typing(typed)
            }
            #endif
            if !busy, invite == nil { focused = true }
        }
        .sheet(isPresented: $scanning) {
            QrScannerSheet { scanned in
                scanning = false
                switch JoinCode.parse(scanned) {
                case let .invite(payload)?:
                    invite = payload
                    join(.invite(payload))
                case let .words(words)?:
                    invite = nil
                    code = words
                    join(.words(words))
                case nil:
                    issue = PairingIssue(message: String(localized: "That isn't a Deadbolt code."))
                }
            } onType: {
                scanning = false
                invite = nil
                focused = true
            }
            .trackedSheet()
        }
    }

    private var field: some View {
        TextField("violin garden tiger lamp", text: $code)
            .font(.code())
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.asciiCapable)
            .submitLabel(.join)
            .focused($focused)
            .onSubmit { if let joinCode { join(joinCode) } }
            .onChange(of: code) { before, typed in
                // A Mac's invite pasted here joins like its QR code.
                if let pasted = PairingLink.normalize(typed) {
                    invite = pasted
                    code = ""
                    issue = nil
                    join(.invite(pasted))
                    return
                }
                let shaped = JoinCode.typing(typed)
                if shaped != typed { code = shaped }
                if issue?.retryable == false { issue = nil }
                // A whole code arriving at once in an empty field is a paste: join at once.
                if before.isEmpty, case let .words(words)? = JoinCode.parse(typed) { join(.words(words)) }
            }
            .privacySensitive()
            .accessibilityLabel("Code")
            .hiddenWhileCaptured()
    }

    /// A Mac's invite, scanned, pasted or linked: never shown (it carries
    /// its key), and forgotten with the button.
    private var received: some View {
        HStack {
            Label("Code received", systemImage: "qrcode")
            Spacer()
            Button("Forget code", systemImage: "xmark.circle.fill") {
                invite = nil
                issue = nil
                focused = true
            }
            .labelStyle(.iconOnly)
            .foregroundStyle(.secondary)
            .buttonStyle(.borderless)
        }
    }

    private func join(_ joinCode: JoinCode) {
        guard !busy else { return }
        busy = true
        issue = nil
        model.firstJoinNotice = nil
        focused = false
        let deviceName = UIDevice.current.name
        task = Task {
            defer { busy = false }
            do {
                try await model.startFirstJoin(joinCode, deviceName: deviceName)
            } catch is CancellationError {
            } catch {
                guard !Task.isCancelled else { return }
                var localNetwork: Bool? = false
                if case let .invite(payload) = joinCode { localNetwork = PairingLink.isLocalNetwork(payload) }
                let failure = PairingIssue(error, localNetwork: localNetwork)
                issue = PairingIssue(
                    message: Sentence.of(failure.message), retryable: failure.retryable,
                    localNetworkHint: failure.localNetworkHint
                )
                // A code refused for good stays refused: forget an invite and its key.
                if !failure.retryable { invite = nil }
            }
        }
    }
}

/// Where "Get a code from" says a code comes from.
private enum CodeSource: Hashable {
    case app, mobile, cli
}
