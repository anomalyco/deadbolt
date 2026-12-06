import SwiftUI

/// M1: pairing is two steps. `inspectQrInvite` checks the invite and writes
/// nothing; only after the user matches the fingerprint with their Mac does
/// `acceptQrInvite` add this iPhone to the vault.
struct PairingView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var payload: String?
    @State private var preview: MobilePairPreview?
    @State private var sheet: Sheet?
    @State private var busy = false

    /// One sheet slot: scanning hands off to pasting without two sheets racing.
    enum Sheet: String, Identifiable {
        case scan, paste
        var id: String { rawValue }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if let preview, let payload {
                    confirm(preview, payload: payload)
                } else {
                    choose
                }
            }
            .padding(24)
        }
        .background(Theme.background)
        .navigationTitle("Pair with Mac")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .scan:
                QrScannerSheet { scanned in
                    self.sheet = nil
                    inspect(scanned)
                } onPaste: {
                    self.sheet = .paste
                }
            case .paste:
                PasteInviteSheet { pasted in
                    self.sheet = nil
                    inspect(pasted)
                }
            }
        }
    }

    private var choose: some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Pair with your Mac",
                subtitle: "On your Mac, run the command below. It shows a QR code and an 8-character code."
            )
            Text("deadbolt pair --qr")
                .font(.code(.callout, weight: .medium))
                .textSelection(.enabled)
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .cardSurface()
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
            if busy { ProgressView("Checking invite…").frame(maxWidth: .infinity) }
        }
        .disabled(busy)
    }

    private func confirm(_ preview: MobilePairPreview, payload: String) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Check the code",
                subtitle: "Join only if your Mac shows exactly this code. If it doesn't, cancel: someone else made this invite."
            )
            VStack(spacing: 14) {
                Text(Self.grouped(preview.fingerprint))
                    .font(.system(size: 40, weight: .semibold, design: .monospaced))
                    .tracking(2)
                    .foregroundStyle(Theme.accent)
                    .accessibilityLabel("Code \(preview.fingerprint.map(String.init).joined(separator: " "))")
                PairExpiry(expiresUnix: preview.expiresUnix)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
            .cardSurface()

            VStack(spacing: 0) {
                fact("Vault", preview.vaultName)
                Hairline()
                fact("Invited by", preview.inviterName)
                Hairline()
                fact("Connection", preview.isLanTransport ? "Local network" : "Vault remote storage")
            }
            .cardSurface()

            TimelineView(.periodic(from: .now, by: 1)) { context in
                let expired = context.date.timeIntervalSince1970 >= Double(preview.expiresUnix)
                Button {
                    accept(payload)
                } label: {
                    if busy {
                        HStack(spacing: 10) { ProgressView().tint(.white); Text("Joining…") }
                    } else {
                        Text(expired ? "Invite expired" : "Codes match · Join \(preview.vaultName)")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(busy || expired)
            }
            Button("Cancel", role: .cancel) {
                self.preview = nil
                self.payload = nil
            }
            .buttonStyle(SecondaryButtonStyle())
            .disabled(busy)
        }
    }

    private func fact(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value).fontWeight(.medium).multilineTextAlignment(.trailing)
        }
        .font(.subheadline)
        .padding(14)
        .accessibilityElement(children: .combine)
    }

    static func grouped(_ fingerprint: String) -> String {
        let upper = fingerprint.uppercased()
        guard upper.count == 8 else { return upper }
        return String(upper.prefix(4)) + " " + String(upper.suffix(4))
    }

    private func inspect(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                preview = try await model.run { try $0.inspectQrInvite(qrPayload: trimmed, nowUnix: 0) }
                payload = trimmed
            } catch {
                model.report(error)
            }
        }
    }

    private func accept(_ payload: String) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let joined = try await model.mutate { try $0.acceptQrInvite(qrPayload: payload, nowUnix: 0) }
                self.payload = nil
                self.preview = nil
                await model.vaultAdded(joined)
                model.show("Joined \(joined.name)")
                dismiss()
            } catch {
                model.report(error)
            }
        }
    }
}

/// "Expires in 4:32", ticking.
private struct PairExpiry: View {
    let expiresUnix: UInt64

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = max(0, Int(expiresUnix) - Int(context.date.timeIntervalSince1970))
            Text(left > 0 ? "Expires in \(left / 60):\(String(format: "%02d", left % 60))" : "Expired · make a new code on your Mac")
                .font(.footnote.monospacedDigit())
                .foregroundStyle(left > 30 ? Color.secondary : Theme.warning)
        }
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