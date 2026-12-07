import SwiftUI

/// What the user types for a vault's remote storage, before it becomes a
/// `MobileRemoteConfig`. Secrets stay in masked fields.
struct RemoteDraft: Equatable {
    enum Kind: String, CaseIterable, Identifiable {
        case s3 = "S3", r2 = "R2", webdav = "WebDAV"
        var id: String { rawValue }
    }

    var kind: Kind = .r2
    var endpoint = ""
    var bucket = ""
    var region = ""
    var prefix = ""
    var pathStyle = false
    var accessKeyId = ""
    var secretAccessKey = ""
    var sessionToken = ""
    var url = ""
    var username = ""
    var password = ""

    private func clean(_ value: String) -> String { value.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// The config, or nil while a required field is empty.
    var config: MobileRemoteConfig? {
        switch kind {
        case .s3, .r2:
            guard !clean(endpoint).isEmpty, !clean(bucket).isEmpty,
                  !clean(accessKeyId).isEmpty, !secretAccessKey.isEmpty else { return nil }
            let region = clean(region).isEmpty ? (kind == .r2 ? "auto" : "us-east-1") : clean(region)
            return .s3(
                endpoint: clean(endpoint), bucket: clean(bucket), region: region, prefix: clean(prefix),
                pathStyle: pathStyle, accessKeyId: clean(accessKeyId), secretAccessKey: secretAccessKey,
                sessionToken: clean(sessionToken).isEmpty ? nil : clean(sessionToken)
            )
        case .webdav:
            guard !clean(url).isEmpty else { return nil }
            return .webdav(
                url: clean(url),
                username: clean(username).isEmpty ? nil : clean(username),
                password: password.isEmpty ? nil : password
            )
        }
    }

    /// Pre-fills the non-secret fields from a saved remote.
    init(_ info: MobileRemoteInfo? = nil) {
        guard let info else { return }
        if info.kind.lowercased().contains("webdav") {
            kind = .webdav
            url = info.url
            username = info.username ?? ""
        } else {
            kind = info.url.contains("r2.cloudflarestorage.com") ? .r2 : .s3
            endpoint = info.url
            bucket = info.bucket ?? ""
            region = info.region ?? ""
        }
        prefix = info.prefix
    }
}

/// The remote storage fields for S3, Cloudflare R2 and WebDAV.
struct RemoteFields: View {
    @Binding var draft: RemoteDraft

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("Storage", selection: $draft.kind) {
                ForEach(RemoteDraft.Kind.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            switch draft.kind {
            case .s3, .r2:
                PlainField(
                    title: draft.kind == .r2 ? "https://<account>.r2.cloudflarestorage.com" : "https://s3.amazonaws.com",
                    text: $draft.endpoint, keyboard: .URL
                )
                PlainField(title: "Bucket", text: $draft.bucket)
                PlainField(title: draft.kind == .r2 ? "Region (auto)" : "Region (us-east-1)", text: $draft.region)
                PlainField(title: "Prefix (optional)", text: $draft.prefix)
                PlainField(title: "Access key ID", text: $draft.accessKeyId)
                SecretField(title: "Secret access key", text: $draft.secretAccessKey, purpose: .item)
                if draft.kind == .s3 {
                    SecretField(title: "Session token (optional)", text: $draft.sessionToken, purpose: .item)
                    Toggle("Path-style URLs", isOn: $draft.pathStyle)
                        .font(.subheadline)
                        .padding(.horizontal, 4)
                }
            case .webdav:
                PlainField(title: "https://dav.example.com/deadbolt", text: $draft.url, keyboard: .URL)
                PlainField(title: "Username (optional)", text: $draft.username)
                SecretField(title: "Password (optional)", text: $draft.password, purpose: .item)
            }
        }
    }
}

/// Disaster recovery: every device is gone, so the 24-word recovery root
/// rebuilds the vault from its remote, revoking the lost devices.
struct RecoverVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var vaultId = ""
    @State private var words = ""
    @State private var remote = RemoteDraft()
    @State private var busy = false

    private var wordCount: Int { words.split(whereSeparator: \.isWhitespace).count }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                ScreenHeader(
                    title: "Recover a vault",
                    subtitle: "Only for when you've lost every device. Recovering revokes the vault's old devices; to add this iPhone alongside a Mac you still have, pair instead."
                )
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Vault ID")
                    PlainField(title: "64 hex digits from your recovery kit", text: $vaultId)
                        .font(.code(.callout))
                }
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        SectionLabel("Recovery words")
                        Spacer()
                        Text("\(wordCount) of 24")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(wordCount == 24 ? Theme.accent : .secondary)
                    }
                    TextEditor(text: $words)
                        .font(.code(.callout))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .scrollContentBackground(.hidden)
                        .padding(10)
                        .frame(minHeight: 130)
                        .cardSurface()
                        .privacySensitive()
                }
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Where the vault is stored")
                    RemoteFields(draft: $remote)
                }
                Button {
                    recover()
                } label: {
                    if busy {
                        HStack(spacing: 10) { ProgressView(); Text("Recovering…") }
                    } else {
                        Text("Recover vault")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(busy || wordCount != 24 || vaultId.isEmpty || remote.config == nil)
            }
            .padding(24)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Theme.background)
        .navigationBarTitleDisplayMode(.inline)
        .interactiveDismissDisabled(busy)
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { clearSecrets() }
        }
        .onDisappear { clearSecrets() }
    }

    private func clearSecrets() {
        words = ""
        remote.secretAccessKey = ""
        remote.sessionToken = ""
        remote.password = ""
    }

    private func recover() {
        guard let config = remote.config else { return }
        let id = vaultId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let phrase = words.split(whereSeparator: \.isWhitespace).joined(separator: " ").lowercased()
        busy = true
        Task {
            defer { busy = false }
            do {
                let vault = try await model.mutate { try $0.recoverVault(vaultId: id, words: phrase, config: config) }
                clearSecrets()
                await model.vaultAdded(vault)
                model.show("Recovered \(vault.name)")
                dismiss()
            } catch {
                model.report(error)
            }
        }
    }
}