import SwiftUI

/// New vault: a name, then its 24-word recovery kit, shown exactly once.
struct NewVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var created: MobileVaultCreated?
    @State private var stored = false
    @State private var busy = false
    @State private var error: String?
    @FocusState private var focused: Bool

    var body: some View {
        Group {
            if let created {
                kit(created)
            } else {
                naming
            }
        }
        .readableWidth()
        .toolbar(.hidden, for: .tabBar)
        .navigationBarBackButtonHidden(created != nil || busy)
        .interactiveDismissDisabled(created != nil || busy)
        .onAppear {
            // A kit still waiting to be confirmed comes back, rather than a new vault.
            if created == nil, let waiting = model.unconfirmedKit { created = waiting }
            if name.isEmpty, created == nil { name = Self.suggestedName(taken: model.vaults.map(\.name)) }
        }
    }

    /// "personal" for the first vault; the next free common name after that.
    nonisolated static func suggestedName(taken: [String]) -> String {
        ["personal", "work", "family", "shared"].first { !taken.contains($0) } ?? ""
    }

    private var naming: some View {
        Form {
            Section {
                TextField("Name", text: $name)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($focused)
                    .onSubmit(create)
                    .onChange(of: name) { _, typed in
                        let slug = VaultName.normalize(typed)
                        if slug != typed { name = slug }
                        error = nil
                    }
            } header: {
                Text("Name")
            } footer: {
                if let error {
                    InlineError(message: error)
                } else if !name.isEmpty, !VaultName.isValid(name) {
                    Text("Start with a letter.")
                }
            }
        }
        .disabled(busy)
        .navigationTitle("New vault")
        .stepActions {
            Button {
                create()
            } label: {
                BusyLabel("Create", busy: busy, busyAccessibilityLabel: "Creating")
            }
            .primaryAction()
            .disabled(busy || !VaultName.isValid(name))
        }
        .onAppear { focused = true }
    }

    /// No copy button and nothing selectable: the recovery root goes on
    /// paper, never on the clipboard.
    private func kit(_ created: MobileVaultCreated) -> some View {
        let words = created.recoveryKit.split(whereSeparator: \.isWhitespace).map(String.init)
        return List {
            Section {
                RecoveryWordsGrid(words: words)
                    .privacySensitive()
            } footer: {
                Text("These 24 words can rebuild \(created.vault.name) if you lose every device. Write them down and keep them offline. Deadbolt won't show them again.")
            }
            Section {
                Toggle("I've stored these words", isOn: $stored)
            }
        }
        .navigationTitle("Recovery kit")
        .stepActions {
            Button {
                finish(created)
            } label: {
                BusyLabel("Done", busy: busy)
            }
            .primaryAction()
            .disabled(!stored || busy)
        }
    }

    private func create() {
        guard VaultName.isValid(name), !busy else { return }
        busy = true
        error = nil
        let vaultName = name
        Task {
            defer { busy = false }
            do {
                let made = try await model.run { try $0.createVault(name: vaultName) }
                model.recoveryKitShown(made)
                created = made
            } catch MobileError.Locked {
            } catch {
                self.error = Sentence.of(error)
            }
        }
    }

    private func finish(_ created: MobileVaultCreated) {
        busy = true
        model.recoveryKitStored(vault: created.vault.id)
        Task {
            await model.vaultAdded(created.vault)
            busy = false
            self.created = nil
            dismiss()
        }
    }
}