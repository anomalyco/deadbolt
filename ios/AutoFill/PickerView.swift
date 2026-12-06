import SwiftUI

struct PickerView: View {
    @Bindable var model: PickerModel
    @State private var query = ""

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(model.title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    if case .configured = model.phase {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { model.finish() }
                        }
                    } else {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { model.cancel() }
                        }
                    }
                }
        }
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .locked:
            VStack(spacing: 16) {
                Image(systemName: "faceid").font(.system(size: 48)).foregroundStyle(.tint)
                Text("Unlock Deadbolt to fill").foregroundStyle(.secondary)
                Button("Unlock") { Task { await model.unlock() } }
                    .buttonStyle(.borderedProminent)
            }
        case .configured:
            ContentUnavailableView(
                "Deadbolt is on",
                systemImage: "checkmark.shield",
                description: Text("Deadbolt offers your logins and passkeys above the keyboard. Open the app to add or update a vault.")
            )
        case let .failed(message):
            ContentUnavailableView("Can't fill", systemImage: "exclamationmark.lock", description: Text(message))
        case .choosing:
            List {
                if model.candidates.isEmpty {
                    Text("No saved logins for this site.").foregroundStyle(.secondary)
                } else {
                    Section("For this site") {
                        ForEach(model.candidates) { row($0) }
                    }
                }
                let others = model.everything.filter { candidate in
                    !model.candidates.contains { $0.id == candidate.id } && matches(candidate)
                }
                if !others.isEmpty {
                    Section("Other logins") {
                        ForEach(others) { row($0) }
                    }
                }
            }
            .searchable(text: $query, prompt: "Search logins")
        }
    }

    private func matches(_ candidate: PickerModel.Candidate) -> Bool {
        guard !query.isEmpty else { return true }
        let text = ([candidate.hit.title, candidate.hit.username ?? ""] + candidate.hit.urls).joined(separator: " ")
        return text.localizedCaseInsensitiveContains(query)
    }

    private func row(_ candidate: PickerModel.Candidate) -> some View {
        Button { model.choose(candidate) } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(candidate.hit.title).foregroundStyle(.primary)
                Text(candidate.hit.username ?? (candidate.hit.passkeyRpId != nil ? "Passkey" : ""))
                    .font(.subheadline).foregroundStyle(.secondary)
            }
        }
    }
}
