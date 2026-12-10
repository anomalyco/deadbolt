import SwiftUI

/// Join a vault: the four words another device's Add device shows, typed or
/// scanned, or a Mac's `dbjoin1:` QR code. Using the code is the whole
/// approval: there's nothing to compare or confirm after, so it joins at
/// once (`joinIroh`, or every vault a Mac's invite offers that isn't here).
struct JoinVaultView: View {
    /// Opened for a `dbjoin1:` link (the root's sheet): takes the waiting
    /// invite from the model and joins when the user taps Join.
    var linkId: UUID?
    var initialCode = ""
    /// Opens the camera at once.
    var startsScanning = false
    /// Shown as a sheet, with Cancel; otherwise pushed.
    var inSheet = false
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    /// A scanned, pasted or linked invite, in memory only (it carries the
    /// invite's key), so Try again needs no rescan.
    @State private var invite: String?
    @State private var scanning = false
    @State private var openedScanner = false
    @State private var busy = false
    @State private var issue: PairingIssue?
    /// The running join, cancelled when the screen goes away.
    @State private var task: Task<Void, Never>?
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
                Text("Code")
            } footer: {
                if let issue {
                    VStack(alignment: .leading, spacing: 6) {
                        InlineError(message: issue.message)
                        if issue.localNetworkHint { Text(PairingIssue.localNetworkAdvice) }
                    }
                } else if busy {
                    Text("Joining can take up to a minute.")
                }
            }
            Section {
                Button { scanning = true } label: {
                    Label("Scan QR code", systemImage: "qrcode.viewfinder")
                }
                if issue?.localNetworkHint == true, let settings = URL(string: UIApplication.openSettingsURLString) {
                    Button { UIApplication.shared.open(settings) } label: {
                        Label("Open Settings", systemImage: "gear")
                    }
                }
            }
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Join a vault")
        .navigationBarTitleDisplayMode(inSheet || linkId != nil ? .inline : .automatic)
        .toolbar(.hidden, for: .tabBar)
        .navigationBarBackButtonHidden(busy)
        .interactiveDismissDisabled(busy)
        .toolbar {
            if inSheet || linkId != nil {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { close() }
                        .disabled(busy)
                }
            }
        }
        .stepActions {
            Button {
                if let joinCode { join(joinCode) }
            } label: {
                BusyLabel(issue?.retryable == true ? "Try again" : "Join", busy: busy, busyAccessibilityLabel: "Joining")
            }
            .primaryAction()
            .disabled(busy || joinCode == nil)
        }
        .task(id: linkId) {
            guard linkId != nil else { return }
            if let linked = model.takePairingPayload() {
                invite = linked
                issue = nil
            }
        }
        .onAppear {
            #if DEBUG
            // `-demoRoute pairing`: a made-up invite, as if its QR code was
            // scanned. Joining it fails, since no Mac made it.
            if Demo.route == "pairing", invite == nil, code.isEmpty { invite = "dbjoin1:ZGVtbw" }
            #endif
            if code.isEmpty, !initialCode.isEmpty { code = JoinCode.typing(initialCode) }
            if startsScanning, !openedScanner {
                openedScanner = true
                scanning = true
            } else if !busy, invite == nil, linkId == nil {
                focused = true
            }
        }
        .onDisappear {
            task?.cancel()
            invite = nil
            model.isJoining = false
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
        TextField("violin-garden-tiger-lamp", text: $code)
            .font(.code())
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.asciiCapable)
            .submitLabel(.join)
            .focused($focused)
            .onSubmit { if let joinCode { join(joinCode) } }
            .onChange(of: code) { _, typed in
                // A Mac's invite pasted here joins like its QR code.
                if let pasted = PairingLink.normalize(typed) {
                    invite = pasted
                    code = ""
                    issue = nil
                    return
                }
                let shaped = JoinCode.typing(typed)
                if shaped != typed { code = shaped }
                if issue?.retryable == false { issue = nil }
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
        guard !busy, let session = model.session else { return }
        busy = true
        issue = nil
        focused = false
        // Incoming `dbjoin1:` links wait while this runs (up to about 90 s).
        model.isJoining = true
        task = Task {
            defer {
                busy = false
                model.isJoining = false
            }
            do {
                let joined: [MobileVaultInfo] = try await LongCall.run {
                    switch joinCode {
                    case let .words(words):
                        return [try session.joinIroh(code: words)]
                    case let .invite(payload):
                        let preview = try session.inspectQrInvite(qrPayload: payload, nowUnix: 0)
                        let ids = preview.vaults.filter { !$0.alreadyJoined }.map(\.vaultId)
                        guard !ids.isEmpty else {
                            throw MobileError.Conflict(message: "this device already has that vault")
                        }
                        return try session.acceptQrInvite(qrPayload: payload, selectedVaultIds: ids, nowUnix: 0)
                    }
                }
                guard !Task.isCancelled, model.session === session else { return }
                // List the new vaults before leaving, so nothing swaps under the screen.
                await model.vaultsAdded(joined)
                guard !Task.isCancelled, model.session === session else { return }
                model.show(verbatim: PairingSummary.joined(joined))
                code = ""
                close()
            } catch MobileError.Locked {
                model.lock()
            } catch {
                guard !Task.isCancelled, model.session === session else { return }
                var localNetwork: Bool? = false
                if case let .invite(payload) = joinCode { localNetwork = PairingLink.isLocalNetwork(payload) }
                let failure = PairingIssue(error, localNetwork: localNetwork)
                issue = PairingIssue(
                    message: Sentence.of(failure.message), retryable: failure.retryable,
                    localNetworkHint: failure.localNetworkHint
                )
                // A code refused for good stays refused: forget it and its key.
                if !failure.retryable { invite = nil }
            }
        }
    }

    /// Cancel, or joined: forget the invite and leave.
    private func close() {
        task?.cancel()
        invite = nil
        if let linkId { model.endPairing(linkId) }
        dismiss()
    }
}