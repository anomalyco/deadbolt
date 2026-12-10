import SwiftUI

/// What an import would add, checked against the chosen vault, then the
/// import itself with its progress and outcome. Shared by file imports and
/// Credential Exchange. Duplicates are skipped by default; nothing already
/// in the vault is changed or deleted.
struct ImportReview: View {
    @Environment(AppModel.self) private var model
    let plan: ImportPlan
    /// Shown as Cancel while reviewing (a sheet); nil keeps the back button.
    var onCancel: (() -> Void)?
    let onDone: () -> Void
    @State private var vaultId: String?
    @State private var existing: ImportExisting?
    /// The plan's items already in the vault, worked out once per vault.
    @State private var duplicates: Set<UUID> = []
    @State private var skipDuplicates = true
    @State private var stage = Stage.review
    @State private var loadError: String?

    enum Stage: Equatable {
        case review
        case importing(done: Int, total: Int)
        case finished(ImportOutcome)
    }

    private var chosen: [ImportItem] {
        skipDuplicates ? plan.items.filter { !duplicates.contains($0.id) } : plan.items
    }

    private var vaultName: String {
        model.vaults.first { $0.id == vaultId }?.name ?? String(localized: "this vault")
    }

    var body: some View {
        Group {
            switch stage {
            case .review: review
            case let .importing(done, total): importing(done: done, total: total)
            case let .finished(outcome): finished(outcome)
            }
        }
        .navigationBarBackButtonHidden(stage != .review)
        .interactiveDismissDisabled(stage != .review)
        .toolbar {
            if let onCancel, stage == .review {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel, action: onCancel)
                }
            }
        }
        .onChange(of: model.vaults.map(\.id), initial: true) { _, ids in
            if vaultId.map(ids.contains) != true { vaultId = model.selectedVault?.id }
        }
        .task(id: vaultId) { await loadExisting() }
    }

    // MARK: Review

    @ViewBuilder private var review: some View {
        if plan.items.isEmpty {
            ContentUnavailableView {
                Label("Nothing to import", systemImage: "tray")
            } description: {
                Text(plan.skipped.isEmpty ? "The export has no items." : skippedSummary)
            } actions: {
                Button("Done", action: onDone)
            }
        } else {
            List {
                Section {
                    ForEach(plan.kinds, id: \.kind) { entry in
                        LabeledContent {
                            Text(entry.count, format: .number)
                        } label: {
                            Label(ItemSchemas.plural(entry.kind), systemImage: ItemKind.symbol(entry.kind))
                        }
                    }
                } header: {
                    Text(plan.source)
                }
                if model.vaults.count > 1 {
                    Section {
                        Picker("Vault", selection: $vaultId) {
                            ForEach(model.vaults) { Text($0.name).tag(Optional($0.id)) }
                        }
                    }
                }
                if !duplicates.isEmpty {
                    Section {
                        Toggle("Skip duplicates", isOn: $skipDuplicates)
                    } footer: {
                        Text("\(duplicates.count.formatted()) already in \(vaultName).")
                    }
                }
                if let loadError {
                    Section { InlineError(message: loadError) }
                }
                if !plan.skipped.isEmpty {
                    Section("Not imported") {
                        ForEach(plan.skipped.keys.sorted(), id: \.self) { reason in
                            Text(reason.text(plan.skipped[reason] ?? 0).capitalizedFirst)
                        }
                    }
                }
            }
            .readableWidth()
            .stepActions {
                Button(importTitle) { start() }
                    .primaryAction()
                    .disabled(chosen.isEmpty || existing == nil || vaultId == nil)
            }
        }
    }

    private var importTitle: String {
        let count = chosen.count
        return String(localized: "Import \(count) items")
    }

    private var skippedSummary: String {
        plan.skipped.keys.sorted().map { $0.text(plan.skipped[$0] ?? 0).capitalizedFirst }.joined(separator: "\n")
    }

    // MARK: Importing and done

    private func importing(done: Int, total: Int) -> some View {
        VStack(spacing: 16) {
            ProgressView(value: Double(done), total: Double(max(total, 1)))
                .frame(maxWidth: 320)
            Text("Importing \(done.formatted()) of \(total.formatted())")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .contentTransition(.numericText())
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }

    private func finished(_ outcome: ImportOutcome) -> some View {
        ContentUnavailableView {
            Label(
                String(localized: "\(outcome.imported) items imported"),
                systemImage: outcome.failed == 0 ? "checkmark.circle" : "exclamationmark.triangle"
            )
        } description: {
            VStack(spacing: 6) {
                if outcome.failed > 0 {
                    Text("\(outcome.failed) couldn't be imported: \(outcome.firstError ?? String(localized: "unknown error"))")
                } else if outcome.imported > 0 {
                    Text("Into \(vaultName).")
                }
                if !outcome.skipped.isEmpty {
                    Text(Self.skippedNotice(outcome.skipped))
                }
            }
        } actions: {
            Button("Done", action: onDone)
                .buttonStyle(.glassProminent)
        }
    }

    private static func skippedNotice(_ skipped: [ImportReason: Int]) -> String {
        let reasons = skipped.keys.sorted().map { $0.text(skipped[$0] ?? 0) }.joined(separator: ", ")
        return String(localized: "Skipped: \(reasons).")
    }

    // MARK: Work

    private func loadExisting() async {
        guard let vault = vaultId else { return }
        existing = nil
        duplicates = []
        loadError = nil
        let items = plan.items
        do {
            let (found, dupes) = try await model.run { session in
                let found = try ImportExisting.load(session: session, vault: vault)
                return (found, Set(items.filter(found.contains).map(\.id)))
            }
            guard !Task.isCancelled else { return }
            existing = found
            duplicates = dupes
        } catch {
            guard !Task.isCancelled else { return }
            // Without the vault's contents, everything counts as new.
            existing = ImportExisting()
            loadError = ErrorText.describe(error)
        }
    }

    private func start() {
        guard let vault = vaultId else { return }
        let items = chosen
        stage = .importing(done: 0, total: items.count)
        Task {
            let outcome = await ImportRunner.run(items, vault: vault, model: model) { done in
                withAnimation { stage = .importing(done: done, total: items.count) }
            }
            stage = .finished(outcome)
            if outcome.imported > 0 { model.selectedVaultId = vault }
        }
    }
}

/// Settings › Import: a password export from another app, read on this
/// device. Pushed from Settings (the back button leaves it); `inSheet`
/// adds the sheet's own Close, and Cancel while reviewing.
struct ImportView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    private let inSheet: Bool
    @State private var choosing = false
    @State private var reading = false
    @State private var plan: ImportPlan?
    @State private var error: String?

    init(inSheet: Bool = false) {
        self.inSheet = inSheet
    }

    #if DEBUG
    /// Demo routes: opens on a plan, as if a file had been read, in a sheet.
    init(plan: ImportPlan?) {
        inSheet = true
        _plan = State(initialValue: plan)
    }
    #endif

    var body: some View {
        Group {
            if let plan {
                ImportReview(plan: plan, onCancel: inSheet ? { dismiss() } : nil, onDone: { dismiss() })
            } else {
                chooser
                    .toolbar {
                        if inSheet {
                            ToolbarItem(placement: .cancellationAction) {
                                Button(role: .close) { dismiss() }
                            }
                        }
                    }
            }
        }
        .navigationTitle("Import")
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(
            isPresented: $choosing,
            allowedContentTypes: [.commaSeparatedText, .json, .plainText, .tabSeparatedText]
        ) { result in
            switch result {
            case let .success(url): read(url)
            case let .failure(failure): error = failure.localizedDescription
            }
        }
    }

    private var chooser: some View {
        Form {
            if let error {
                Section { InlineError(message: error) }
            }
            Section {
                Button {
                    choosing = true
                } label: {
                    LabeledContent {
                        if reading { ProgressView() }
                    } label: {
                        Label("Choose export file", systemImage: "doc.badge.plus")
                    }
                }
                .disabled(reading)
            } footer: {
                Text("A CSV or JSON export from Apple Passwords, 1Password, Bitwarden, Chrome or Firefox. To bring passkeys too, export from the other app and choose Deadbolt.")
            }
        }
        .readableWidth()
    }

    /// Reads and maps the file off the main actor; only the plan comes back.
    private func read(_ url: URL) {
        reading = true
        error = nil
        Task {
            let result = await Task.detached(priority: .userInitiated) { FileImport.plan(at: url) }.value
            reading = false
            switch result {
            case let .success(plan): withAnimation { self.plan = plan }
            case let .failure(failure): error = failure.message
            }
        }
    }
}