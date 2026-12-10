import SwiftUI

/// Disaster recovery: every device is gone, so the 24-word recovery root
/// rebuilds the vault from its remote storage and removes the lost devices.
struct RecoverVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var vaultId = ""
    @State private var words = ""
    @State private var remote = RemoteDraft()
    @State private var busy = false
    @State private var error: String?

    private var wordCount: Int { words.split(whereSeparator: \.isWhitespace).count }
    private var ready: Bool {
        wordCount == 24 && !vaultId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && remote.config != nil
    }

    var body: some View {
        Form {
            Section {
                TextField("64 hex digits", text: $vaultId)
                    .font(.code(.callout))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } header: {
                Text("Vault ID")
            } footer: {
                Text("Only for when every device is lost. Recovering removes the vault's old devices; to add this \(ThisDevice.kind) beside a device you still have, join instead.")
            }
            Section {
                TextEditor(text: $words)
                    .font(.code(.callout))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 120)
                    .privacySensitive()
                    .accessibilityLabel("Recovery words")
                    .hiddenWhileCaptured()
            } header: {
                HStack {
                    Text("Recovery words")
                    Spacer()
                    Text("\(wordCount) of 24")
                        .monospacedDigit()
                        .foregroundStyle(wordCount == 24 ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                }
            }
            RemoteFields(draft: $remote)
            if let error {
                Section { InlineError(message: error) }
            }
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Recover a vault")
        .toolbar(.hidden, for: .tabBar)
        .scrollDismissesKeyboard(.interactively)
        .navigationBarBackButtonHidden(busy)
        .interactiveDismissDisabled(busy)
        .stepActions {
            Button {
                recover()
            } label: {
                BusyLabel("Recover", busy: busy, busyAccessibilityLabel: "Recovering")
            }
            .primaryAction()
            .disabled(busy || !ready)
        }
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
        guard let config = remote.config, ready, !busy else { return }
        let id = vaultId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let phrase = words.split(whereSeparator: \.isWhitespace).joined(separator: " ").lowercased()
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                let vault = try await model.mutate { try $0.recoverVault(vaultId: id, words: phrase, config: config) }
                clearSecrets()
                await model.vaultAdded(vault)
                model.show("Recovered \(vault.name)")
                dismiss()
            } catch MobileError.Locked {
            } catch {
                self.error = Sentence.of(error)
            }
        }
    }
}