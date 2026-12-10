import SwiftUI

/// Join a vault: the four words another device's Add device shows, typed or
/// scanned, or a desktop's QR code scanned. Using the code is the whole
/// approval: there is nothing to compare or confirm after.
struct JoinVaultView: View {
    /// Opened for a `dbjoin1:` link (the root's sheet): takes the waiting
    /// invite from the model, and joins when the user taps Join.
    var linkId: UUID?
    /// Shown as a sheet, with Cancel; otherwise pushed (first run).
    var inSheet = true
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var typed = ""
    /// A scanned or linked invite, in memory only, so Retry needs no rescan.
    @State private var invite: String?
    @State private var scanning = false
    @State private var busy = false
    @State private var issue: PairingIssue?
    @State private var task: Task<Void, Never>?
    @FocusState private var focused: Bool

    private var code: JoinCode? {
        if let invite { return .invite(invite) }
        return JoinCode.parse(typed)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if invite != nil {
                    Label("Code received", systemImage: "qrcode")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 14)
                        .frame(maxWidth: .infinity, minHeight: 50, alignment: .leading)
                        .cardSurface()
                } else {
                    TextField("Code", text: $typed)
                        .font(.code(.body))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.oneTimeCode)
                        .submitLabel(.join)
                        .focused($focused)
                        .onSubmit { if let code { join(code) } }
                        .disabled(busy)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 50)
                        .cardSurface()
                }
                if let issue {
                    InlineError(message: issue.message)
                    if issue.localNetworkHint, let settings = URL(string: UIApplication.openSettingsURLString) {
                        Button("Open Settings") { UIApplication.shared.open(settings) }
                            .buttonStyle(SecondaryButtonStyle())
                    }
                }
                Button {
                    if let code { join(code) }
                } label: {
                    BusyLabel(issue?.retryable == true ? "Try again" : "Join", busy: busy, busyAccessibilityLabel: "Joining")
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(busy || code == nil)
                Button {
                    scanning = true
                } label: {
                    Label("Scan", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(busy)
            }
            .padding(24)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Theme.background)
        .navigationTitle("Join a vault")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(busy)
        .interactiveDismissDisabled(busy)
        .toolbar {
            if inSheet {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { close() }.disabled(busy)
                }
            }
        }
        .task(id: linkId) {
            guard linkId != nil else { return }
            if let linked = model.takePairingPayload() { invite = linked }
        }
        .onChange(of: typed) { _, _ in if issue?.retryable == false { issue = nil } }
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
                    typed = JoinCode.spaced(words)
                    join(.words(words))
                case nil:
                    issue = PairingIssue(message: "That isn't a Deadbolt code.")
                }
            } onType: {
                scanning = false
                invite = nil
                focused = true
            }
            .trackedSheet()
        }
    }

    private func join(_ code: JoinCode) {
        guard !busy else { return }
        busy = true
        model.isJoining = true
        issue = nil
        focused = false
        task = Task {
            defer {
                busy = false
                model.isJoining = false
            }
            do {
                let joined: [MobileVaultInfo]
                switch code {
                case let .words(words):
                    let vault = try await model.run { try $0.joinIroh(code: words) }
                    joined = [vault]
                case let .invite(payload):
                    joined = try await model.run { session in
                        let preview = try session.inspectQrInvite(qrPayload: payload, nowUnix: 0)
                        let ids = preview.vaults.filter { !$0.alreadyJoined }.map(\.vaultId)
                        guard !ids.isEmpty else {
                            throw MobileError.Conflict(message: "This device already has that vault.")
                        }
                        return try session.acceptQrInvite(qrPayload: payload, selectedVaultIds: ids, nowUnix: 0)
                    }
                }
                guard !Task.isCancelled, model.phase == .unlocked else { return }
                await model.vaultsAdded(joined)
                guard !Task.isCancelled, model.phase == .unlocked else { return }
                model.show(PairingSummary.joined(joined))
                close()
            } catch MobileError.Locked {
            } catch {
                guard !Task.isCancelled else { return }
                var localNetwork: Bool? = false
                if case let .invite(payload) = code { localNetwork = PairingLink.isLocalNetwork(payload) }
                let failure = PairingIssue(error, localNetwork: localNetwork)
                // A code refused for good stays refused: forget it.
                if !failure.retryable { invite = nil }
                issue = failure
            }
        }
    }

    private func close() {
        task?.cancel()
        invite = nil
        if let linkId { model.endPairing(linkId) }
        dismiss()
    }
}

/// The vault switcher: the current vault selects everything (items, devices,
/// settings). Its menu lists the vaults, then New vault… and Join a vault….
struct VaultSwitcher: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Menu {
            ForEach(model.vaults) { vault in
                Button {
                    model.select(vault.id)
                } label: {
                    if vault.id == model.selectedVault?.id {
                        Label(vault.name, systemImage: "checkmark")
                    } else {
                        Text(vault.name)
                    }
                }
            }
            Divider()
            Button("New vault…") { model.vaultSheet = .create }
            Button("Join a vault…") { model.vaultSheet = .join }
        } label: {
            HStack(spacing: 4) {
                Text(model.selectedVault?.name ?? "Vault")
                    .font(.headline)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .foregroundStyle(.primary)
        }
        .accessibilityLabel("Vault: \(model.selectedVault?.name ?? "none")")
    }
}

/// New vault… and Join a vault…, from the switcher on any tab.
enum VaultSheet: String, Identifiable {
    case create, join
    var id: String { rawValue }
}
