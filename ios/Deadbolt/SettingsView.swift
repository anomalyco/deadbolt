import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var removing: VaultRecord?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(model.records) { record in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(record.label).font(.headline)
                            Text("\(record.itemCount) items · pack \(record.generation)")
                                .font(.subheadline).foregroundStyle(.secondary)
                            Text(record.isExpired()
                                 ? "Keys expired \(record.expires.formatted(date: .abbreviated, time: .omitted))"
                                 : "Keys expire \(record.expires.formatted(date: .abbreviated, time: .omitted))")
                                .font(.subheadline)
                                .foregroundStyle(record.isExpired() ? .red : .secondary)
                        }
                        .swipeActions {
                            Button("Remove", role: .destructive) { removing = record }
                        }
                    }
                } header: {
                    Text("Vaults")
                } footer: {
                    Text("This phone holds a read-only copy of each vault. Export again from your computer to update it or renew its keys.")
                }
                Section("Add or update a vault") {
                    AddVaultSteps()
                        .padding(.vertical, 6)
                }
                Section {
                    LabeledContent("AutoFill") {
                        Text("Settings → General → AutoFill & Passwords")
                            .font(.footnote).multilineTextAlignment(.trailing)
                    }
                } footer: {
                    Text("Turn on Deadbolt there to fill passwords and sign in with passkeys in Safari and apps.")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .confirmationDialog(
                "Remove \(removing?.label ?? "")?",
                isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                titleVisibility: .visible
            ) {
                Button("Remove from this iPhone", role: .destructive) {
                    if let record = removing {
                        Task {
                            await model.remove(record)
                            dismiss()
                        }
                    }
                }
            } message: {
                Text("Its keys and data leave this phone. The vault on your computer stays as it is.")
            }
        }
    }
}
