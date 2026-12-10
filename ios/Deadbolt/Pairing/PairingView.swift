import SwiftUI

/// Pairing by a Mac's QR code is two steps. `inspectQrInvite` checks the
/// invite and writes nothing; only after the user matches the safety code
/// with their Mac and picks vaults does `acceptQrInvite` add this device.
struct PairingView: View {
    /// Opened for a `dbjoin1:` link (the root's pairing sheet): takes the
    /// waiting invite from the model and checks it at once, with Cancel.
    var linkId: UUID?
    /// Pushed from Join a vault's Scan QR code: opens the camera at once.
    var startsScanning = false
    /// Joined: the screen that pushed this one can leave too.
    var onJoined: () -> Void = {}
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// The last invite scanned, pasted or linked, in memory only, so Retry
    /// works after Allow on iOS's Local Network prompt without a new scan.
    @State private var payload: String?
    @State private var preview: MobilePairPreview?
    @State private var selection = VaultSelection()
    @State private var sheet: Sheet?
    @State private var busy = Busy.idle
    @State private var issue: PairingIssue?
    /// The running inspect or join, cancelled when the screen goes away.
    @State private var task: Task<Void, Never>?
    /// Bumped by every inspect, join and reset, so a stale result never
    /// lands on a newer invite.
    @State private var attempt = 0
    @State private var openedScanner = false

    /// One sheet slot: scanning hands off to pasting without two sheets racing.
    enum Sheet: String, Identifiable {
        case scan, paste
        var id: String { rawValue }
    }

    enum Busy { case idle, checking, joining }

    var body: some View {
        content
            .animation(.smooth(duration: 0.2), value: busy)
            .navigationTitle("Join a vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(.hidden, for: .tabBar)
            .interactiveDismissDisabled(busy == .joining)
            .navigationBarBackButtonHidden(busy == .joining)
            .toolbar {
                if linkId != nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(role: .cancel) { close() }
                            .disabled(busy == .joining)
                    }
                }
            }
            .task(id: linkId) {
                guard linkId != nil else { return }
                task?.cancel()
                reset()
                if let linked = model.takePairingPayload() { inspect(linked) }
            }
            .task {
                #if DEBUG
                if linkId == nil, preview == nil, Demo.route == "pairing", !openedScanner {
                    openedScanner = true
                    showDemoInvite()
                }
                #endif
                guard startsScanning, !openedScanner else { return }
                openedScanner = true
                sheet = .scan
            }
            .onDisappear {
                task?.cancel()
                reset()
            }
            .sheet(item: $sheet) { sheet in
                switch sheet {
                case .scan:
                    QrScannerSheet { scanned in
                        self.sheet = nil
                        inspect(scanned)
                    } onPaste: {
                        self.sheet = .paste
                    }
                    .trackedSheet()
                case .paste:
                    PasteInviteSheet { pasted in
                        self.sheet = nil
                        inspect(pasted)
                    }
                    .trackedSheet()
                }
            }
    }

    @ViewBuilder private var content: some View {
        if let preview, let payload {
            // One countdown drives the expiry line and Join, so an invite
            // opened already expired can't be joined either.
            ExpiryCountdown(expires: preview.expiresUnix) { left in
                // Rounded up: Join stays until the invite has really expired.
                confirm(preview, payload: payload, secondsLeft: Int(left.rounded(.up)))
            }
        } else if busy == .checking {
            checking
        } else if let issue, let payload, issue.retryable {
            unreachable(issue, payload: payload)
        } else {
            choose
        }
    }

    // MARK: - Choosing and checking

    private var choose: some View {
        List {
            Section {
                Button { sheet = .scan } label: {
                    Label("Scan QR code", systemImage: "qrcode.viewfinder")
                }
                Button { sheet = .paste } label: {
                    Label("Paste invite", systemImage: "doc.on.clipboard")
                }
            } footer: {
                VStack(alignment: .leading, spacing: 8) {
                    if let issue { InlineError(message: issue.message) }
                    Text("On your Mac, open Devices and choose Add device, or run `deadbolt devices add`.")
                }
            }
        }
        .readableWidth()
    }

    private var checking: some View {
        VStack(spacing: 14) {
            ProgressView()
                .controlSize(.large)
            Text("Checking the invite…")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }

    /// The invite couldn't be fetched. Retry reuses the invite in memory, so
    /// allowing Local Network access never needs a second scan.
    private func unreachable(_ issue: PairingIssue, payload: String) -> some View {
        ContentUnavailableView {
            Label("Couldn't reach your Mac", systemImage: issue.localNetworkHint ? "wifi.exclamationmark" : "exclamationmark.icloud")
        } description: {
            VStack(spacing: 10) {
                Text(issue.localNetworkHint ? PairingIssue.localNetworkAdvice : "Check this \(ThisDevice.kind)'s connection, then try again.")
                Text(issue.message).font(.footnote)
            }
        } actions: {
            Button {
                inspect(payload)
            } label: {
                Label("Retry", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.glassProminent)
            .controlSize(.large)
            if issue.localNetworkHint, let settings = URL(string: UIApplication.openSettingsURLString) {
                Button("Open Settings") { UIApplication.shared.open(settings) }
                    .buttonStyle(.glass)
                    .controlSize(.large)
            }
            FallbackButton("Scan another code") { scanAnother(openScanner: true) }
        }
    }

    // MARK: - Confirming

    private func confirm(_ preview: MobilePairPreview, payload: String, secondsLeft left: Int) -> some View {
        List {
            Section {
                VStack(spacing: 6) {
                    Text(SafetyCode.grouped(preview.fingerprint))
                        .font(.system(.largeTitle, design: .monospaced, weight: .semibold))
                        .monospacedDigit()
                        .tracking(2)
                        .lineLimit(1)
                        .minimumScaleFactor(0.6)
                        .accessibilityLabel("Code \(SafetyCode.spoken(preview.fingerprint))")
                    Text(left > 0 ? "Expires in \(left / 60):\(String(format: "%02d", left % 60))" : "Expired")
                        .font(.footnote)
                        .monospacedDigit()
                        .foregroundStyle(left > 30 ? AnyShapeStyle(.secondary) : AnyShapeStyle(.orange))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
            } header: {
                Text("Safety code")
            } footer: {
                Text(left > 0
                    ? "Join only if your Mac shows exactly this code. If it doesn't, cancel: someone else made this invite."
                    : "Make a new code on your Mac.")
            }
            Section {
                LabeledContent("Invited by", value: preview.inviterName)
                LabeledContent("Connection") {
                    HStack(spacing: 6) {
                        Image(systemName: preview.transport == "Local Wi-Fi" ? "wifi" : "icloud")
                            .accessibilityHidden(true)
                        Text(preview.transport)
                    }
                }
            }
            Section {
                ForEach(selection.vaults) { vaultRow($0) }
            } header: {
                HStack {
                    Text(selection.vaults.count == 1 ? "Vault" : "Vaults")
                    Spacer()
                    if selection.offersBulkToggle {
                        Button(selection.allSelected ? "None" : "Select all") { selection.toggleAll() }
                            .font(.footnote.weight(.semibold))
                            .textCase(nil)
                            .buttonStyle(.borderless)
                            .disabled(busy != .idle)
                    }
                }
            } footer: {
                if selection.allAlreadyJoined {
                    Text(selection.vaults.count == 1
                        ? "This vault is already on this \(ThisDevice.kind). Nothing to join."
                        : "Every vault in this code is already on this \(ThisDevice.kind). Nothing to join.")
                }
            }
            if let issue, !selection.allAlreadyJoined, left > 0 || busy == .joining {
                Section {
                    InlineError(message: issue.message)
                } footer: {
                    if issue.localNetworkHint { Text(PairingIssue.localNetworkAdvice) }
                }
            }
        }
        .readableWidth()
        .stepActions { actions(payload: payload, secondsLeft: left) }
    }

    private func vaultRow(_ vault: MobilePairVaultPreview) -> some View {
        let selected = selection.isSelected(vault)
        return Button {
            selection.toggle(vault)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: vault.alreadyJoined || selected ? "checkmark.circle.fill" : "circle")
                    .font(.title2)
                    .foregroundStyle(selected ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(vault.name).foregroundStyle(.primary)
                    Text(vault.alreadyJoined ? "Already on this \(ThisDevice.kind)" : vault.hasRemote ? "Syncs remotely" : "Local only")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            .contentShape(Rectangle())
        }
        .disabled(vault.alreadyJoined || busy != .idle)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder
    private func actions(payload: String, secondsLeft left: Int) -> some View {
        if selection.allAlreadyJoined {
            Button("Done") { close() }
                .primaryAction()
        } else if left <= 0 && busy != .joining {
            Button {
                scanAnother(openScanner: true)
            } label: {
                Label("Scan another code", systemImage: "qrcode.viewfinder")
            }
            .primaryAction()
        } else {
            joinButton(payload: payload)
        }
    }

    /// The label stays laid out under the spinner, so the button never
    /// changes size while joining.
    private func joinButton(payload: String) -> some View {
        let joining = busy == .joining
        return Button {
            accept(payload)
        } label: {
            BusyLabel(busy: joining, busyAccessibilityLabel: "Joining") {
                Text(selection.joinTitle)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
        }
        .primaryAction()
        .disabled(selection.selectedIds.isEmpty)
        .allowsHitTesting(!joining)
        .accessibilityRemoveTraits(joining ? .isButton : [])
        .accessibilityAddTraits(joining ? .updatesFrequently : [])
    }

    // MARK: - Actions

    private func inspect(_ raw: String) {
        guard busy == .idle else { return }
        preview = nil
        guard let normalized = PairingLink.normalize(raw) else {
            payload = nil
            issue = PairingIssue(
                message: "That isn't a Deadbolt pairing code. Scan the QR code on your Mac again.",
                retryable: false, localNetworkHint: false
            )
            return
        }
        payload = normalized
        issue = nil
        busy = .checking
        attempt += 1
        let mine = attempt
        task = Task {
            defer { if attempt == mine { busy = .idle } }
            do {
                let checked = try await model.run { try $0.inspectQrInvite(qrPayload: normalized, nowUnix: 0) }
                guard attempt == mine, !Task.isCancelled else { return }
                preview = checked
                selection = VaultSelection(checked.vaults)
            } catch MobileError.Locked {
            } catch {
                guard attempt == mine, !Task.isCancelled else { return }
                let failure = PairingIssue(error, localNetwork: PairingLink.isLocalNetwork(normalized))
                issue = failure
                // A code Rust refused stays refused: forget it.
                if !failure.retryable { payload = nil }
            }
        }
    }

    private func accept(_ payload: String) {
        let ids = selection.selectedIds
        guard !ids.isEmpty, busy == .idle else { return }
        // The transport Rust verified, not a second decode of the payload.
        let localNetwork = preview.map { $0.transport == "Local Wi-Fi" }
        busy = .joining
        model.isJoining = true
        issue = nil
        attempt += 1
        let mine = attempt
        task = Task {
            defer {
                if attempt == mine {
                    busy = .idle
                    model.isJoining = false
                }
            }
            do {
                let joined = try await model.run {
                    try $0.acceptQrInvite(qrPayload: payload, selectedVaultIds: ids, nowUnix: 0)
                }
                guard attempt == mine, !Task.isCancelled, model.phase == .unlocked else { return }
                // List the new vaults before leaving, so nothing swaps under the sheet.
                await model.vaultsAdded(joined)
                guard attempt == mine, !Task.isCancelled, model.phase == .unlocked else { return }
                model.show(verbatim: PairingSummary.added(joined))
                onJoined()
                close()
            } catch MobileError.Locked {
                reset()
            } catch {
                guard attempt == mine, !Task.isCancelled else { return }
                let failure = PairingIssue(error, localNetwork: localNetwork)
                if !failure.retryable {
                    // Refused for good (declined, conflict, expired): drop the
                    // invite and its key, and offer a new scan instead of Join.
                    self.payload = nil
                    preview = nil
                    selection = VaultSelection()
                }
                issue = failure
            }
        }
    }

    /// Forgets this invite and goes back to scanning.
    private func scanAnother(openScanner: Bool = false) {
        reset()
        if openScanner { sheet = .scan }
    }

    /// Forgets the invite and its key, and orphans any running work.
    private func reset() {
        attempt += 1
        payload = nil
        preview = nil
        selection = VaultSelection()
        issue = nil
        busy = .idle
        model.isJoining = false
    }

    /// Cancel, Done or joined: forget the invite and leave.
    private func close() {
        let link = linkId
        reset()
        if let link { model.endPairing(link) }
        dismiss()
    }

    #if DEBUG
    /// Demo route `pairing`: a made-up invite, to look at the check. Joining
    /// it fails, since no Mac made it.
    private func showDemoInvite() {
        let now = UInt64(Date().timeIntervalSince1970)
        let invite = MobilePairPreview(
            vaults: [
                MobilePairVaultPreview(vaultId: "demo-personal", name: "personal", alreadyJoined: true, hasRemote: true),
                MobilePairVaultPreview(vaultId: "demo-work", name: "work", alreadyJoined: false, hasRemote: true),
                MobilePairVaultPreview(vaultId: "demo-family", name: "family", alreadyJoined: false, hasRemote: false),
            ],
            inviterDevice: String(repeating: "ab", count: 32), inviterName: "Ryan's MacBook Pro",
            fingerprint: "a1b2c3d4", expiresUnix: now + 272, transport: "Local Wi-Fi"
        )
        payload = "dbjoin1:demo"
        preview = invite
        selection = VaultSelection(invite.vaults)
    }
    #endif
}

/// Pasting a `dbjoin1:` invite: for the Simulator, or a Mac without a
/// camera in reach.
struct PasteInviteSheet: View {
    let onSubmit: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    private var ready: Bool { !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    // The invite carries its key.
                    TextField("dbjoin1:…", text: $text, axis: .vertical)
                        .font(.code(.footnote))
                        .lineLimit(3...10)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityLabel("Invite")
                        .hiddenWhileCaptured()
                } footer: {
                    Text("The dbjoin1: code your Mac shows under its QR code.")
                }
            }
            .navigationTitle("Paste invite")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Check", role: .confirm) { onSubmit(text) }
                        .disabled(!ready)
                }
                ToolbarItem(placement: .bottomBar) {
                    PasteButton(payloadType: String.self) { strings in
                        if let pasted = strings.first { text = pasted }
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}