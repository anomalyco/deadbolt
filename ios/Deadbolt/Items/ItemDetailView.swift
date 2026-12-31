import SwiftUI

/// One item: its fields in the schema's order as rows (tap one to copy
/// it), secrets masked until revealed, a live one-time code, notes, health
/// findings and tags. A passkey is read-only: sites make and change it. A
/// deleted item opens read-only too, with Restore.
struct ItemDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    let itemId: String
    let vaultId: String
    var deleted = false
    /// Opens the editor once loaded (demo routes).
    var opensEditor = false
    /// Closes this screen when it's a split view's detail column, which
    /// `dismiss` can't; nil dismisses.
    var onGone: (() -> Void)?
    @State private var item: MobileItemDetail?
    @State private var findings: [MobileHealthFinding] = []
    @State private var revealed: Set<String> = []
    @State private var editing = false
    @State private var confirmDelete = false
    @State private var openedEditor = false
    /// Deleted or restored from here: on its way out, not missing.
    @State private var leaving = false
    @State private var scanningCode = false

    init(itemId: String, vaultId: String, deleted: Bool = false, opensEditor: Bool = false, onGone: (() -> Void)? = nil) {
        self.itemId = itemId
        self.vaultId = vaultId
        self.deleted = deleted
        self.opensEditor = opensEditor
        self.onGone = onGone
    }

    /// Deleted, restored, or gone on another device: off screen.
    private func close() {
        if let onGone { onGone() } else { dismiss() }
    }

    /// Fields shown as rows. Left out: a passkey's private key (the core no longer
    /// sends it; this is defense in depth) and its state flags (shown as
    /// badges), the TOTP seed (the code row), files, and plain notes (the
    /// notes card). A secret note (`kind == "secret"`) stays a masked row.
    nonisolated static func visibleFields(of item: MobileItemDetail) -> [MobileField] {
        let passkeyOnly: Set<String> = ["private-key", "unconfirmed", "rp-unknown"]
        return item.fields.filter { field in
            !(item.kind == "passkey" && passkeyOnly.contains(field.name))
                && field.kind != "otp" && field.kind != "file" && !field.value.isEmpty
                && !isPlainNote(field)
        }
    }

    nonisolated static func isPlainNote(_ field: MobileField) -> Bool {
        field.name == "notes" && field.kind == "note"
    }

    /// A passkey's state, from the fields PR #382 defines ("1" when set).
    nonisolated static func passkeyFlags(of item: MobileItemDetail) -> (unconfirmed: Bool, rpUnknown: Bool) {
        func flag(_ name: String) -> Bool {
            item.kind == "passkey" && item.fields.contains { $0.name == name && $0.value == "1" && $0.kind != "secret" }
        }
        return (flag("unconfirmed"), flag("rp-unknown"))
    }

    /// The rows, in reading order, without the links nobody reads.
    private static func rows(of item: MobileItemDetail) -> [MobileField] {
        let fields = visibleFields(of: item).filter { !ItemFields.links.contains($0.name) }
        let order = ItemFields.order(fields.map(\.name), kind: item.kind)
        return order.compactMap { name in fields.first { $0.name == name } }
    }

    var body: some View {
        List {
            if let item { content(item) }
        }
        // The header row names the item; the title stays for the back menu.
        .navigationTitle(item?.label ?? "")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(removing: .title)
        .toolbar { toolbar }
        .confirmationDialog("Delete \(item?.label ?? "this item")?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { delete() }
        } message: {
            Text("It moves to Recently Deleted on every device in this vault.")
        }
        .sheet(isPresented: $editing) {
            if let item {
                ItemEditorView(vaultId: vaultId, editing: item)
                    .environment(model)
            }
        }
        .sheet(isPresented: $scanningCode) {
            CodeScanSheet { addCode($0) }
                .trackedSheet()
                .environment(model)
        }
        .task(id: model.revision) { await load() }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = [] } }
    }

    @ViewBuilder private func content(_ item: MobileItemDetail) -> some View {
        let flags = Self.passkeyFlags(of: item)
        Section {
            header(item)
            ForEach(Self.rows(of: item), id: \.name) { field in
                FieldRow(
                    field: field,
                    revealed: revealed.contains(field.name),
                    onReveal: { toggleReveal(field.name) },
                    onCopy: { copy(field) },
                    onOpen: Self.link(field).map { url in { openURL(url) } }
                )
            }
            if item.hasTotp, !deleted {
                OneTimeCodeRow(itemId: item.id, vaultId: vaultId) { code in
                    model.copy(code, label: "Code")
                }
            } else if item.kind == "login", !deleted {
                Button("Set up verification code", systemImage: "qrcode.viewfinder") { scanningCode = true }
            }
        } footer: {
            if flags.rpUnknown {
                Text("The site no longer lists this passkey, so it can't be used to sign in.")
            } else if flags.unconfirmed {
                Text("Unconfirmed until it's first used to sign in.")
            }
        }

        if let notes = item.fields.first(where: { Self.isPlainNote($0) && !$0.value.isEmpty })?.value {
            Section("Notes") {
                Text(notes)
                    .selectable(true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contextMenu {
                        Button("Copy", systemImage: "doc.on.doc") { model.copy(notes, label: "Notes", policy: .publicValue) }
                    }
            }
        }

        if !findings.isEmpty {
            Section("Security") {
                ForEach(findings, id: \.kind) { finding in
                    FindingRow(finding: finding)
                }
            }
        }

        if !item.tags.isEmpty {
            Section("Tags") {
                Text(item.tags.map { "#\($0)" }.joined(separator: "  "))
                    .foregroundStyle(.tint)
                    .selectable(true)
            }
        }

        Section {
            if !deleted {
                Button("Delete item", role: .destructive) { confirmDelete = true }
            }
        } footer: {
            VStack(alignment: .leading, spacing: 2) {
                if let changed = item.passwordChanged {
                    Text("Password changed \(Self.changed(changed))")
                }
                if let deletedAt = item.deletedAt {
                    Text("Deleted \(ItemFields.date(unix: deletedAt).formatted(date: .abbreviated, time: .shortened))")
                }
                Text("ID \(item.shortId)").font(.code(.caption))
            }
        }
    }

    private func header(_ item: MobileItemDetail) -> some View {
        let flags = Self.passkeyFlags(of: item)
        return HStack(spacing: 14) {
            KindTile(kind: item.kind, title: item.label, size: 48)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.label)
                    .font(.title3.weight(.semibold))
                    .lineLimit(2)
                Group {
                    if flags.rpUnknown {
                        Text("Passkey · Removed by site").foregroundStyle(.red)
                    } else if flags.unconfirmed {
                        Text("Passkey · Unconfirmed")
                    } else {
                        Text(ItemSchemas.singular(item.kind))
                    }
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if let item {
            if deleted {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Restore") { restore() }
                }
            } else {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(item.favorite ? "Remove from favorites" : "Add to favorites",
                           systemImage: item.favorite ? "star.fill" : "star") {
                        setFavorite(!item.favorite)
                    }
                    .contentTransition(.symbolEffect(.replace))
                }
                if item.kind != "passkey" {
                    ToolbarSpacer(.fixed, placement: .topBarTrailing)
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Edit") { editing = true }
                    }
                }
            }
        }
    }

    // MARK: Actions

    private func toggleReveal(_ name: String) {
        if revealed.contains(name) { revealed.remove(name) } else { revealed.insert(name) }
    }

    private func copy(_ field: MobileField) {
        model.copy(field.value, label: ItemFields.title(field.name), policy: ItemFields.policy(for: field))
    }

    private func load() async {
        let id = itemId, vault = vaultId, deleted = deleted
        do {
            let (loaded, health) = try await model.run { session in
                let item = try session.getItem(vault: vault, itemIdOrQuery: id, deleted: deleted)
                let health = deleted ? nil : try? session.healthReport(vault: vault)
                return (item, health)
            }
            guard !Task.isCancelled else { return }
            item = loaded
            findings = health?.items.first { $0.itemId == loaded.id }?.findings ?? []
            if opensEditor, !openedEditor {
                openedEditor = true
                editing = true
            }
        } catch MobileError.NotFound {
            // Deleted or restored on another device meanwhile.
            if !leaving, !Task.isCancelled { close() }
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }

    /// A scanned code for a login that had none.
    private func addCode(_ link: OtpLink) {
        let id = itemId, vault = vaultId
        Task {
            do {
                item = try await model.mutate(vault: vault) {
                    try $0.updateItem(
                        vault: vault, itemId: id, name: nil,
                        setFields: [MobileFieldInput(name: "otp", value: link.uri, kind: nil)], unsetFields: [],
                        favorite: nil, addTags: [], removeTags: []
                    )
                }
                model.show("Verification code added")
            } catch {
                model.report(error)
            }
        }
    }

    private func setFavorite(_ favorite: Bool) {
        let id = itemId, vault = vaultId
        Task {
            do {
                item = try await model.mutate(vault: vault) {
                    try $0.updateItem(
                        vault: vault, itemId: id, name: nil, setFields: [], unsetFields: [],
                        favorite: favorite, addTags: [], removeTags: []
                    )
                }
            } catch {
                model.report(error)
            }
        }
    }

    private func delete() {
        let commands = ItemCommands(model: model, openURL: openURL)
        leaving = true
        Task {
            if await commands.delete(id: itemId, vault: vaultId) { close() } else { leaving = false }
        }
    }

    private func restore() {
        let commands = ItemCommands(model: model, openURL: openURL)
        leaving = true
        Task {
            if await commands.restore(id: itemId, vault: vaultId) { close() } else { leaving = false }
        }
    }

    /// A website field's link, or a passkey's relying party as one.
    private static func link(_ field: MobileField) -> URL? {
        if field.kind == "url" { return ItemFields.webURL(field.value) }
        if field.name == "rp-id" { return ItemFields.webURL("https://\(field.value)") }
        return nil
    }

    /// `2026-03-01` as "Mar 1, 2026"; anything else as it came.
    private static func changed(_ value: String) -> String {
        ItemFields.date(value)?.formatted(date: .abbreviated, time: .omitted) ?? value
    }
}

/// One field: its name over its value. Tap copies; a secret is masked until
/// revealed and never selectable; a website opens from its trailing button.
private struct FieldRow: View {
    let field: MobileField
    let revealed: Bool
    let onReveal: () -> Void
    let onCopy: () -> Void
    let onOpen: (() -> Void)?

    private var secret: Bool { ItemFields.isSecret(field.kind) }
    private var multiline: Bool { field.value.contains("\n") }

    var body: some View {
        HStack(spacing: 4) {
            Button(action: onCopy) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(ItemFields.title(field.name))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    value
                }
                // A button centers wrapped lines: a long value reads from the leading edge.
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.primary)
            .accessibilityHint("Copies")
            if secret {
                Button(action: onReveal) {
                    Image(systemName: revealed ? "eye.slash" : "eye")
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
                .accessibilityLabel(revealed ? "Hide \(ItemFields.title(field.name))" : "Show \(ItemFields.title(field.name))")
            }
            if let onOpen {
                Button(action: onOpen) {
                    Image(systemName: "arrow.up.forward.app")
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Open \(ItemFields.title(field.name).lowercased())")
            }
        }
        .contextMenu {
            Button("Copy", systemImage: "doc.on.doc", action: onCopy)
            if secret {
                Button(revealed ? "Hide" : "Show", systemImage: revealed ? "eye.slash" : "eye", action: onReveal)
            }
            if let onOpen {
                Button("Open", systemImage: "safari", action: onOpen)
            }
        }
    }

    @ViewBuilder private var value: some View {
        if secret && !revealed {
            // The same 12 dots for every secret: not even its line count shows.
            Text(String(repeating: "•", count: 12))
                .font(.code())
                .accessibilityLabel("Hidden")
        } else if secret {
            Text(field.name == "number" ? ItemFields.grouped(field.value) : field.value)
                .font(multiline ? .code(.footnote) : .code())
                .selectable(false)
                .privacySensitive()
                .hiddenWhileCaptured()
        } else {
            Text(ItemFields.display(field))
                .lineLimit(field.kind == "url" ? 1 : 4)
                .truncationMode(.middle)
                .selectable(true)
        }
    }
}

/// A health finding for this item, from the core's report.
private struct FindingRow: View {
    let finding: MobileHealthFinding
    @Environment(\.openURL) private var openURL

    var body: some View {
        let label = Label {
            Text(finding.summary)
        } icon: {
            Image(systemName: finding.isRisk ? "exclamationmark.triangle.fill" : "info.circle")
                .foregroundStyle(finding.isRisk ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
        }
        if let link = finding.docUrl.flatMap(ItemFields.webURL) {
            Button { openURL(link) } label: { label }
                .foregroundStyle(.primary)
        } else {
            label
        }
    }
}

/// A live one-time code: tabular digits and a ring that drains with the
/// period. the core computes each code; the ring is local time. Tap copies.
struct OneTimeCodeRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let itemId: String
    let vaultId: String
    let onCopy: (String) -> Void
    @State private var code: String?
    @State private var expires = Date.distantPast
    @State private var period: Double = 30

    var body: some View {
        Button {
            if let code { onCopy(code) }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("One-time code")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text(code.map(TotpFormat.grouped) ?? "––– –––")
                        .font(.code(.title3, weight: .semibold))
                        .contentTransition(.numericText())
                        .selectable(false)
                        .privacySensitive()
                        .hiddenWhileCaptured()
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                TimelineView(.animation(minimumInterval: reduceMotion ? 1 : 1.0 / 15)) { context in
                    let left = max(0, expires.timeIntervalSince(context.date))
                    ZStack {
                        CountdownRing(progress: left / max(period, 1))
                        Text("\(Int(left.rounded(.up)))")
                            .font(.caption2.monospacedDigit().weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                    .frame(width: 30, height: 30)
                    .accessibilityElement()
                    .accessibilityLabel("\(Int(left.rounded(.up))) seconds left")
                }
            }
            .contentShape(Rectangle())
        }
        .foregroundStyle(.primary)
        .accessibilityHint("Copies")
        .task(id: itemId) { await tick() }
    }

    private func tick() async {
        let id = itemId, vault = vaultId
        while !Task.isCancelled {
            guard let totp = try? await model.run({ try $0.itemTotp(vault: vault, itemIdOrQuery: id, nowUnixMs: 0) }) else {
                return
            }
            withAnimation(reduceMotion ? nil : .snappy) { code = totp.code }
            period = Double(totp.period)
            expires = Date().addingTimeInterval(Double(totp.remainingMs) / 1000)
            try? await Task.sleep(for: .milliseconds(Int(totp.remainingMs) + 60))
        }
    }
}