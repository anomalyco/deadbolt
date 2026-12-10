import SwiftUI

/// The remote storage fields for S3, Cloudflare R2 and WebDAV, as `Form`
/// sections: drop it into any `Form`. Secrets go in masked fields that
/// iOS never offers to fill or save.
struct RemoteFields: View {
    @Binding var draft: RemoteDraft

    var body: some View {
        Section {
            Picker("Storage", selection: $draft.kind) {
                ForEach(RemoteDraft.Kind.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
        switch draft.kind {
        case .s3, .r2:
            Section("Bucket") {
                field("Endpoint", text: $draft.endpoint, prompt: endpointPrompt, url: true)
                field("Bucket", text: $draft.bucket, prompt: "Required")
                field("Region", text: $draft.region, prompt: draft.kind == .r2 ? "auto" : "us-east-1")
                field("Prefix", text: $draft.prefix, prompt: "Optional")
                if draft.kind == .s3 {
                    Toggle("Path-style URLs", isOn: $draft.pathStyle)
                }
            }
            Section {
                field("Access key ID", text: $draft.accessKeyId, prompt: "Required")
                secret("Secret key", text: $draft.secretAccessKey, prompt: "Required")
                if draft.kind == .s3 || draft.hasSessionToken {
                    secret(
                        "Session token",
                        text: $draft.sessionToken,
                        prompt: draft.hasSessionToken ? String(localized: "Saved") : String(localized: "Optional")
                    )
                }
            } header: {
                Text("Credentials")
            } footer: {
                if draft.hasSessionToken {
                    Text("A session token is saved. Enter it again to keep it.")
                }
            }
        case .webdav:
            Section {
                field("URL", text: $draft.url, prompt: "https://dav.example.com", url: true)
                field("Username", text: $draft.username, prompt: "Optional")
                secret("Password", text: $draft.password, prompt: "Optional")
            }
        }
    }

    private var endpointPrompt: String {
        draft.kind == .r2 ? "https://…r2.cloudflarestorage.com" : "https://s3.amazonaws.com"
    }

    private func field(_ title: String, text: Binding<String>, prompt: String, url: Bool = false) -> some View {
        LabeledContent(title) {
            TextField(title, text: text, prompt: Text(prompt))
                .multilineTextAlignment(.trailing)
                .keyboardType(url ? .URL : .asciiCapable)
                .textContentType(url ? .URL : nil)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
        }
    }

    private func secret(_ title: String, text: Binding<String>, prompt: String) -> some View {
        LabeledContent(title) {
            SecretField(title: title, text: text, purpose: .item, prompt: prompt)
                .multilineTextAlignment(.trailing)
        }
    }
}