import SwiftUI

/// One item: every field with reveal and copy, a live TOTP code, passkey
/// details, notes and tags. A passkey's private key is never shown.
struct ItemDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let itemId: String
    let vaultId: String
    @State private var item: MobileItemDetail?
    @State private var revealed: Set<String> = []
    @State private var confirmDelete = false
    @Environment(\.scenePhase) private var scenePhase

    /// Fields shown as rows. Left out: a passkey's private key (Rust no longer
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

    var body: some View {
        ScrollView {
            if let item {
                VStack(alignment: .leading, spacing: 20) {
                    header(item)
                    let fields = Self.visibleFields(of: item)
                    if !fields.isEmpty || item.hasTotp {
                        VStack(spacing: 0) {
                            ForEach(Array(fields.enumerated()), id: \.offset) { index, field in
                                if index > 0 { Hairline().padding(.leading, 16) }
                                fieldRow(field)
                            }
                            if item.hasTotp {
                                if !fields.isEmpty { Hairline().padding(.leading, 16) }
                                TotpRow(itemId: item.id, vaultId: vaultId)
                            }
                        }
                        .cardSurface()
                    }
                    if let notes = item.fields.first(where: { Self.isPlainNote($0) && !$0.value.isEmpty })?.value {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionLabel("Notes")
                            Text(notes)
                                .font(.body)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(16)
                                .cardSurface()
                        }
                    }
                    if !item.tags.isEmpty { tags(item.tags) }
                    footer(item)
                }
                .padding(20)
            } else {
                ProgressView().padding(.top, 80)
            }
        }
        .background(Theme.background)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { toolbar }
        .confirmationDialog("Delete this item?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { delete() }
        } message: {
            Text("It moves to Recently Deleted on every device in this vault.")
        }
        .task(id: model.revision) { await load() }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = [] } }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if let item {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    toggleFavorite(item)
                } label: {
                    Image(systemName: item.favorite ? "star.fill" : "star")
                        .foregroundStyle(item.favorite ? Theme.warning : .secondary)
                }
                .accessibilityLabel(item.favorite ? "Remove from favorites" : "Add to favorites")
                Menu {
                    NavigationLink {
                        ItemEditorView(vaultId: vaultId, editing: item)
                    } label: {
                        Label("Edit", systemImage: "pencil")
                    }
                    Button(role: .destructive) { confirmDelete = true } label: {
                        Label("Delete", systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("More")
            }
        }
    }

    private func header(_ item: MobileItemDetail) -> some View {
        HStack(spacing: 14) {
            KindTile(kind: item.kind, title: item.label, size: 52)
            VStack(alignment: .leading, spacing: 4) {
                Text(item.label)
                    .font(.title2.weight(.semibold))
                    .lineLimit(2)
                HStack(spacing: 6) {
                    Text(ItemSchemas.singular(item.kind))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    let flags = Self.passkeyFlags(of: item)
                    ItemBadges(unconfirmed: flags.unconfirmed, rpUnknown: flags.rpUnknown)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func fieldRow(_ field: MobileField) -> some View {
        let secret = field.kind == "secret"
        let shown = !secret || revealed.contains(field.name)
        return HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(field.name.fieldTitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if field.kind == "url", let url = URL(string: field.value), url.scheme?.hasPrefix("http") == true {
                    Link(field.value, destination: url)
                        .font(.body)
                        .lineLimit(1)
                } else {
                    Text(shown ? field.value : String(repeating: "•", count: 12))
                        .font(secret ? .code(.body) : .body)
                        .selectable(!secret)
                        .lineLimit(secret ? nil : 3)
                        .privacySensitive(secret)
                }
            }
            Spacer(minLength: 8)
            if secret {
                IconButton(symbol: shown ? "eye.slash" : "eye", label: shown ? "Hide" : "Reveal") {
                    if shown { revealed.remove(field.name) } else { revealed.insert(field.name) }
                }
            }
            IconButton(symbol: "doc.on.doc", label: "Copy \(field.name.fieldTitle)") {
                model.copy(field.value, label: field.name.fieldTitle, policy: secret ? .secret : .publicValue)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func tags(_ tags: [String]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Tags")
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(tags, id: \.self) { Badge(text: "#" + $0) }
                }
            }
        }
    }

    private func footer(_ item: MobileItemDetail) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            if let changed = item.passwordChanged {
                Text("Password changed \(changed)")
            }
            Text("ID \(item.shortId)").font(.code(.caption))
        }
        .font(.caption)
        .foregroundStyle(.tertiary)
    }

    private func load() async {
        let id = itemId, vault = vaultId
        do {
            item = try await model.run { try $0.getItem(vault: vault, itemIdOrQuery: id, deleted: false) }
        } catch MobileError.NotFound {
            dismiss()
        } catch {
            model.report(error)
        }
    }

    private func toggleFavorite(_ item: MobileItemDetail) {
        let id = item.id, vault = vaultId, favorite = !item.favorite
        Task {
            do {
                self.item = try await model.mutate(vault: vault) {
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
        let id = itemId, vault = vaultId
        Task {
            do {
                _ = try await model.mutate(vault: vault) { try $0.deleteItem(vault: vault, itemId: id) }
                model.show("Deleted", symbol: "trash.fill")
                dismiss()
            } catch {
                model.report(error)
            }
        }
    }
}

/// A live one-time code: tabular digits and a ring that drains with the
/// period. Rust computes each code; the ring is local time.
struct TotpRow: View {
    @Environment(AppModel.self) private var model
    let itemId: String
    let vaultId: String
    @State private var code: String?
    @State private var expires = Date.distantPast
    @State private var period: Double = 30

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("One-time code").font(.caption).foregroundStyle(.secondary)
                Text(code.map(TotpFormat.grouped) ?? "––– –––")
                    .font(.code(.title2, weight: .semibold))
                    .contentTransition(.numericText())
                    .privacySensitive()
            }
            Spacer()
            TimelineView(.animation(minimumInterval: 1.0 / 15)) { context in
                let left = max(0, expires.timeIntervalSince(context.date))
                ZStack {
                    CountdownRing(progress: left / max(period, 1))
                    Text("\(Int(left.rounded(.up)))")
                        .font(.caption2.monospacedDigit().weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .frame(width: 30, height: 30)
                .accessibilityLabel("\(Int(left.rounded(.up))) seconds left")
            }
            IconButton(symbol: "doc.on.doc", label: "Copy one-time code") {
                if let code { model.copy(code, label: "Code") }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .task(id: itemId) { await tick() }
    }

    private func tick() async {
        let id = itemId, vault = vaultId
        while !Task.isCancelled {
            guard let totp = try? await model.run({ try $0.itemTotp(vault: vault, itemIdOrQuery: id, nowUnixMs: 0) }) else {
                return
            }
            withAnimation(.snappy) { code = totp.code }
            period = Double(totp.period)
            expires = Date().addingTimeInterval(Double(totp.remainingMs) / 1000)
            try? await Task.sleep(for: .milliseconds(Int(totp.remainingMs) + 60))
        }
    }
}

/// A thin countdown ring that drains as a code's period runs out.
struct CountdownRing: View {
    /// Fraction of the period left, 0...1.
    let progress: Double
    var lineWidth: CGFloat = 2.5

    var body: some View {
        ZStack {
            Circle().stroke(Theme.hairline, lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: max(0, min(1, progress)))
                .stroke(progress < 0.2 ? Theme.warning : Color.primary.opacity(0.7), style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                .rotationEffect(.degrees(-90))
        }
        .accessibilityHidden(true)
    }
}

enum TotpFormat {
    /// "123456" → "123 456"; "12345678" → "1234 5678".
    static func grouped(_ code: String) -> String {
        guard code.count == 6 || code.count == 8 else { return code }
        let size = code.count / 2
        var out = ""
        for (index, char) in code.enumerated() {
            if index > 0, index % size == 0 { out.append(" ") }
            out.append(char)
        }
        return out
    }
}
