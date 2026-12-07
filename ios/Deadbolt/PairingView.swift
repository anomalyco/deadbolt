import SwiftUI

/// Pairing is two steps. `inspectQrInvite` checks the invite and writes
/// nothing; only after the user matches the safety code with their Mac and
/// picks vaults does `acceptQrInvite` add this iPhone to them.
struct PairingView: View {
    /// Opened for a `dbjoin1:` link (the root's pairing sheet): takes the
    /// waiting invite from the model and checks it at once, with a Cancel
    /// button for the sheet.
    var linkId: UUID?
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

    /// One sheet slot: scanning hands off to pasting without two sheets racing.
    enum Sheet: String, Identifiable {
        case scan, paste
        var id: String { rawValue }
    }

    enum Busy { case idle, checking, joining }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if let preview, let payload {
                    confirm(preview, payload: payload)
                } else if busy == .checking {
                    checking
                } else if let issue, let payload, issue.retryable {
                    unreachable(issue, payload: payload)
                } else {
                    choose
                }
            }
            .padding(24)
            .animation(.smooth(duration: 0.2), value: busy)
        }
        .background(Theme.background)
        .navigationTitle("Pair with Mac")
        .navigationBarTitleDisplayMode(.inline)
        .interactiveDismissDisabled(busy == .joining)
        .navigationBarBackButtonHidden(busy == .joining)
        .toolbar {
            if linkId != nil {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { close() }.disabled(busy == .joining)
                }
            }
        }
        .task(id: linkId) {
            guard linkId != nil else { return }
            task?.cancel()
            reset()
            if let linked = model.takePairingPayload() { inspect(linked) }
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

    // MARK: - Choosing and checking

    private var choose: some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Pair with your Mac",
                subtitle: "On your Mac, open Deadbolt › Settings › Devices › Pair iPhone, or run the command below. It shows a QR code and an 8-character code."
            )
            Text("deadbolt pair --qr --all")
                .font(.code(.callout, weight: .medium))
                .textSelection(.enabled)
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .cardSurface()
            if let issue { InlineError(message: issue.message) }
            Button {
                sheet = .scan
            } label: {
                Label("Scan QR code", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(PrimaryButtonStyle())
            Button {
                sheet = .paste
            } label: {
                Label("Paste invite code", systemImage: "doc.on.clipboard")
            }
            .buttonStyle(SecondaryButtonStyle())
        }
    }

    private var checking: some View {
        VStack(spacing: 16) {
            ProgressView()
            Text("Checking the invite with your Mac…")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 240)
    }

    /// The invite couldn't be fetched. Retry reuses the invite in memory, so
    /// allowing Local Network access never needs a second scan.
    private func unreachable(_ issue: PairingIssue, payload: String) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            ScreenHeader(
                title: "Couldn't reach your Mac",
                subtitle: issue.localNetworkHint
                    ? PairingIssue.localNetworkAdvice
                    : "Check this iPhone's connection, then try again."
            )
            InlineError(message: issue.message)
            Button {
                inspect(payload)
            } label: {
                Label("Retry", systemImage: "arrow.clockwise")
            }
            .buttonStyle(PrimaryButtonStyle())
            if issue.localNetworkHint, let settings = URL(string: UIApplication.openSettingsURLString) {
                Button {
                    UIApplication.shared.open(settings)
                } label: {
                    Label("Open Settings", systemImage: "gear")
                }
                .buttonStyle(SecondaryButtonStyle())
            }
            Button("Scan another code") { scanAnother(openScanner: true) }
                .buttonStyle(SecondaryButtonStyle())
        }
    }

    // MARK: - Confirming

    /// One countdown drives the expiry line and the Join button, so an invite
    /// opened already expired can't be joined either.
    private func confirm(_ preview: MobilePairPreview, payload: String) -> some View {
        ExpiryCountdown(expires: preview.expiresUnix) { left in
            // Rounded up: Join stays until the invite has really expired.
            confirm(preview, payload: payload, secondsLeft: Int(left.rounded(.up)))
        }
    }

    private func confirm(_ preview: MobilePairPreview, payload: String, secondsLeft left: Int) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Check the code",
                subtitle: "Join only if your Mac shows exactly this code. If it doesn't, cancel: someone else made this invite."
            )
            codeCard(preview, secondsLeft: left)
            facts(preview)
            vaultList
            actions(payload: payload, secondsLeft: left)
        }
    }

    private func codeCard(_ preview: MobilePairPreview, secondsLeft left: Int) -> some View {
        VStack(spacing: 14) {
            Text(SafetyCode.grouped(preview.fingerprint))
                .font(.system(size: 40, weight: .semibold, design: .monospaced).monospacedDigit())
                .tracking(2)
                .foregroundStyle(Theme.accent)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .accessibilityLabel("Code \(SafetyCode.spoken(preview.fingerprint))")
            Text(left > 0 ? "Expires in \(left / 60):\(String(format: "%02d", left % 60))" : "Expired · make a new code on your Mac")
                .font(.footnote.monospacedDigit())
                .foregroundStyle(left > 30 ? Color.secondary : Theme.warning)
        }
        .padding(.horizontal, 16)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
        .cardSurface()
    }

    private func facts(_ preview: MobilePairPreview) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text("Invited by").foregroundStyle(.secondary)
                Spacer()
                Text(preview.inviterName).fontWeight(.medium).multilineTextAlignment(.trailing)
            }
            .padding(14)
            .accessibilityElement(children: .combine)
            Hairline()
            HStack {
                Text("Connection").foregroundStyle(.secondary)
                Spacer()
                Label(preview.transport, systemImage: preview.transport == "Local Wi-Fi" ? "wifi" : "icloud")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Theme.raised, in: Capsule())
            }
            .padding(14)
            .accessibilityElement(children: .combine)
        }
        .font(.subheadline)
        .cardSurface()
    }

    private var vaultList: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                SectionLabel(selection.vaults.count == 1 ? "Vault" : "Vaults")
                Spacer()
                if selection.offersBulkToggle {
                    Button(selection.allSelected ? "None" : "Select all") { selection.toggleAll() }
                        .font(.footnote.weight(.semibold))
                        .buttonStyle(.borderless)
                        .disabled(busy != .idle)
                }
            }
            VStack(spacing: 0) {
                ForEach(Array(selection.vaults.enumerated()), id: \.element.id) { index, vault in
                    if index > 0 { Hairline() }
                    vaultRow(vault)
                }
            }
            .cardSurface()
        }
    }

    private func vaultRow(_ vault: MobilePairVaultPreview) -> some View {
        let selected = selection.isSelected(vault)
        return Button {
            selection.toggle(vault)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: vault.alreadyJoined || selected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 22))
                    .foregroundStyle(selected ? Theme.accent : Color.secondary)
                VStack(alignment: .leading, spacing: 3) {
                    Text(vault.name).font(.body.weight(.medium)).foregroundStyle(.primary)
                    Text(vault.hasRemote ? "Syncs remotely" : "Local only")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                if vault.alreadyJoined { Badge(text: "Already on this iPhone") }
            }
            .padding(14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(vault.alreadyJoined || busy != .idle)
        .opacity(vault.alreadyJoined ? 0.5 : 1)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder
    private func actions(payload: String, secondsLeft left: Int) -> some View {
        if selection.allAlreadyJoined {
            Text(selection.vaults.count == 1
                ? "This vault is already on this iPhone. Nothing to join."
                : "Every vault in this code is already on this iPhone. Nothing to join.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button("Done") { close() }
                .buttonStyle(PrimaryButtonStyle())
        } else if left <= 0 && busy != .joining {
            Button {
                scanAnother(openScanner: true)
            } label: {
                Label("Scan another code", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(PrimaryButtonStyle())
            cancelButton
        } else {
            if let issue {
                InlineError(message: issue.message)
                if issue.localNetworkHint {
                    Text(PairingIssue.localNetworkAdvice)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            joinButton(payload: payload)
            if busy == .joining {
                Text("Confirm on your Mac: it asks to add this iPhone.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
            }
            cancelButton
        }
    }

    /// The label stays laid out under the spinner, so the button never
    /// changes size while joining.
    private func joinButton(payload: String) -> some View {
        let joining = busy == .joining
        return Button {
            accept(payload)
        } label: {
            ZStack {
                Text(selection.joinTitle)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .opacity(joining ? 0 : 1)
                if joining { ProgressView() }
            }
            .padding(.horizontal, 16)
        }
        .buttonStyle(PrimaryButtonStyle())
        .disabled(selection.selectedIds.isEmpty)
        .allowsHitTesting(!joining)
        .accessibilityLabel(joining ? "Joining" : selection.joinTitle)
        .accessibilityRemoveTraits(joining ? .isButton : [])
        .accessibilityAddTraits(joining ? .updatesFrequently : [])
    }

    private var cancelButton: some View {
        Button("Cancel", role: .cancel) { close() }
            .buttonStyle(SecondaryButtonStyle())
            .disabled(busy == .joining)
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
                model.show(PairingSummary.added(joined))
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
}

/// Pasting a `dbjoin1:` invite: for the Simulator, or a Mac without a camera
/// in reach.
struct PasteInviteSheet: View {
    let onSubmit: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Text("Paste the dbjoin1: code your Mac printed under the QR code.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                TextEditor(text: $text)
                    .font(.code(.footnote))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .scrollContentBackground(.hidden)
                    .padding(10)
                    .frame(minHeight: 140)
                    .cardSurface()
                Button {
                    if let pasted = UIPasteboard.general.string { text = pasted }
                } label: {
                    Label("Paste from clipboard", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(SecondaryButtonStyle())
                Spacer()
            }
            .padding(20)
            .background(Theme.background)
            .navigationTitle("Invite code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Check") { onSubmit(text) }
                        .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}