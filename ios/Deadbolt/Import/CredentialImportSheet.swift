import AuthenticationServices
import SwiftUI

/// Another app exported to Deadbolt through the system's Credential
/// Exchange sheet: reads what it sent (only once unlocked, only once per
/// token) and shows the same review as a file import.
struct CredentialImportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let request: CredentialImportRequest
    @State private var plan: ImportPlan?
    @State private var error: String?

    #if DEBUG
    /// Demo routes: what an app would have sent, without the system.
    var demo: ASExportedCredentialData?
    #endif

    var body: some View {
        NavigationStack {
            Group {
                if let plan {
                    ImportReview(plan: plan, onCancel: close, onDone: close)
                } else if let error {
                    ContentUnavailableView {
                        Label("Couldn't import", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(error)
                    } actions: {
                        Button("Done", action: close)
                    }
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Import")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if plan == nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(role: .cancel, action: close)
                    }
                }
            }
        }
        .task { await load() }
    }

    private func load() async {
        #if DEBUG
        if let demo {
            plan = CredentialExchangeImport.plan(demo)
            return
        }
        #endif
        do {
            let data = try await ASCredentialImportManager().importCredentials(token: request.token)
            plan = CredentialExchangeImport.plan(data)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func close() {
        model.endCredentialImport(request.id)
        dismiss()
    }
}