import SwiftUI

/// One login or passkey, read-only. Its secrets are read from the pack when
/// the view opens and dropped when it closes.
struct ItemDetailView: View {
    @Environment(AppModel.self) private var model
    let entry: Entry
    @State private var secret: ViewerSecret?
    @State private var revealed = false
    @State private var error: String?

    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    SiteTile(title: entry.hit.title, passkey: entry.isPasskey)
                    VStack(alignment: .leading) {
                        Text(entry.hit.title).font(.title3.bold())
                        Text(entry.isPasskey ? "Passkey" : "Login").foregroundStyle(.secondary)
                    }
                }
            }
            if let username = entry.hit.username, !username.isEmpty {
                Section("Username") { CopyRow(value: username, secret: false) }
            }
            if let password = secret?.password() {
                Section("Password") {
                    HStack {
                        Text(revealed ? password : String(repeating: "•", count: 12))
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .accessibilityIdentifier("password")
                        Spacer()
                        Button(revealed ? "Hide" : "Reveal") { revealed.toggle() }
                            .buttonStyle(.borderless)
                        CopyButton(value: password, secret: true)
                    }
                }
            }
            if let secret, entry.hit.hasTotp {
                Section("One-time code") { TotpRow(secret: secret) }
            }
            if !entry.hit.urls.isEmpty {
                Section("Websites") {
                    ForEach(entry.hit.urls, id: \.self) { CopyRow(value: $0, secret: false) }
                }
            }
            if let rp = entry.hit.passkeyRpId {
                Section {
                    LabeledContent("Website", value: rp)
                    if let user = entry.hit.username { LabeledContent("User", value: user) }
                    if let credential = entry.hit.passkeyCredentialId {
                        LabeledContent("Credential") {
                            Text(credential).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                        }
                    }
                } header: {
                    Text("Passkey")
                } footer: {
                    Text("Sign in with this passkey from Safari or an app: Deadbolt offers it after Face ID. Passkeys are read-only on this phone.")
                }
            }
            Section {
                LabeledContent("Vault", value: entry.vault.label)
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
        .navigationTitle(entry.hit.title)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            do {
                secret = try model.handle(for: entry)?.fillSecret(itemId: entry.hit.itemId)
            } catch {
                self.error = AppModel.describe(error)
            }
        }
        .onDisappear {
            secret = nil
            revealed = false
        }
    }
}

struct TotpRow: View {
    let secret: ViewerSecret

    var body: some View {
        let period = (try? secret.totpPeriod()).flatMap { $0 } ?? 30
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let now = UInt64(context.date.timeIntervalSince1970)
            let code = (try? secret.totpCode(nowUnix: now)).flatMap { $0 } ?? "------"
            let left = period - now % period
            HStack {
                Text(Self.grouped(code))
                    .font(.title2.monospacedDigit().weight(.semibold))
                    .accessibilityIdentifier("totp")
                Spacer()
                Gauge(value: Double(left), in: 0...Double(period)) {
                    EmptyView()
                } currentValueLabel: {
                    Text("\(left)").font(.caption.monospacedDigit())
                }
                .gaugeStyle(.accessoryCircularCapacity)
                .scaleEffect(0.6)
                .frame(width: 34, height: 34)
                .tint(left <= 5 ? .red : .accentColor)
                CopyButton(value: code, secret: true)
            }
        }
    }

    /// `123 456`, as authenticator apps show it.
    static func grouped(_ code: String) -> String {
        guard code.count == 6 || code.count == 8 else { return code }
        let mid = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<mid]) \(code[mid...])"
    }
}

struct CopyRow: View {
    let value: String
    let secret: Bool

    var body: some View {
        HStack {
            Text(value).textSelection(.enabled).lineLimit(2)
            Spacer()
            CopyButton(value: value, secret: secret)
        }
    }
}

struct CopyButton: View {
    let value: String
    let secret: Bool
    @State private var copied = false

    var body: some View {
        Button {
            Clipboard.copy(value, secret: secret)
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(copied ? "Copied" : "Copy")
    }
}
