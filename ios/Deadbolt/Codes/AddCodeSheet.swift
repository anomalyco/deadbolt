import SwiftUI

/// Saves a verification-code link (from the Camera app, a website or the
/// clipboard) to a login: the matching login is suggested, any other can be
/// picked, or a new one made. A login that already has a code is only
/// changed after the user confirms.
struct AddCodeSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let link: OtpLink
    @State private var vaultId: String?
    @State private var suggestions: [MobileItemSummary] = []
    /// A login found with Other login, listed with the suggestions.
    @State private var picked: MobileItemSummary?
    /// Where the code goes: a login, or nil for a new login.
    @State private var target: MobileItemSummary?
    /// The user chose, so a late load doesn't move the checkmark.
    @State private var userChose = false
    @State private var loaded = false
    @State private var busy = false
    @State private var error: String?
    @State private var confirmReplace = false

    var body: some View {
        NavigationStack {
            Form {
                if let error {
                    Section { InlineError(message: error) }
                }
                Section { header }
                if model.vaults.count > 1 {
                    Section {
                        Picker("Vault", selection: $vaultId) {
                            ForEach(model.vaults) { Text($0.name).tag(Optional($0.id)) }
                        }
                    }
                }
                Section("Add to") {
                    ForEach(rows) { item in
                        choice(selected: target?.id == item.id) {
                            target = item
                        } label: {
                            KindTile(kind: "login", title: item.label)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.label)
                                if let detail = Self.detail(item) {
                                    Text(detail).font(.subheadline).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    choice(selected: target == nil) {
                        target = nil
                    } label: {
                        Image(systemName: "plus")
                            .font(.body.weight(.medium))
                            .foregroundStyle(.tint)
                            .frame(width: 32, height: 32)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("New login")
                            if let account = link.account, link.issuer != nil {
                                Text(account).font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    }
                    if let vaultId {
                        NavigationLink("Other login") {
                            LoginPicker(vaultId: vaultId) { item in
                                picked = item
                                target = item
                                userChose = true
                            }
                        }
                    }
                }
            }
            .navigationTitle("Add verification code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
            .disabled(busy)
        }
        .interactiveDismissDisabled(busy)
        .onChange(of: model.vaults.map(\.id), initial: true) { _, ids in
            if vaultId.map(ids.contains) != true { vaultId = model.selectedVault?.id }
        }
        .task(id: vaultId) { await load() }
    }

    private var header: some View {
        HStack(spacing: 14) {
            KindTile(kind: "login", title: link.title, size: 48)
            VStack(alignment: .leading, spacing: 2) {
                Text(link.title)
                    .font(.title3.weight(.semibold))
                    .lineLimit(2)
                if let account = link.account, link.issuer != nil {
                    Text(account)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            Button(role: .cancel) {
                model.endOtpLink(link.id)
                dismiss()
            }
        }
        ToolbarItem(placement: .confirmationAction) {
            Button(role: .confirm) { save(confirmed: false) } label: {
                BusyLabel(busy: busy, busyAccessibilityLabel: "Saving") { Text("Save") }
            }
            .disabled(busy || !loaded || vaultId == nil)
            .confirmationDialog(
                "Replace the code for \(target?.label ?? "this login")?", isPresented: $confirmReplace, titleVisibility: .visible
            ) {
                Button("Replace code", role: .destructive) { save(confirmed: true) }
            }
        }
    }

    /// One row of the "Add to" choice: tap selects, a checkmark marks it.
    private func choice<Label: View>(
        selected: Bool, action: @escaping () -> Void, @ViewBuilder label: () -> Label
    ) -> some View {
        Button {
            action()
            userChose = true
        } label: {
            HStack(spacing: 12) {
                label()
                Spacer(minLength: 8)
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.tint)
                    .opacity(selected ? 1 : 0)
                    .accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
        .foregroundStyle(.primary)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var rows: [MobileItemSummary] {
        guard let picked, !suggestions.contains(where: { $0.id == picked.id }) else { return suggestions }
        return suggestions + [picked]
    }

    /// "ryan@example.com · Has a code"
    static func detail(_ item: MobileItemSummary) -> String? {
        let parts = [item.detail?.nilIfBlank, item.hasTotp ? "Has a code" : nil].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    // MARK: Loading and saving

    private func load() async {
        guard let vault = vaultId else { return }
        let issuer = link.issuer, account = link.account
        do {
            let found = try await model.run { session in
                try CodeMatch.suggestions(session: session, vault: vault, issuer: issuer, account: account)
            }
            guard !Task.isCancelled else { return }
            suggestions = found
            if picked?.vaultId != vault { picked = nil }
            if !userChose || (target.map { $0.vaultId != vault } ?? false) {
                target = found.first
                userChose = false
            }
            loaded = true
        } catch {
            guard !Task.isCancelled else { return }
            self.error = ErrorText.describe(error)
            // No suggestions, but Save still works: as a new login, or the one picked.
            loaded = true
        }
    }

    private func save(confirmed: Bool) {
        if let target, target.hasTotp, !confirmed {
            confirmReplace = true
            return
        }
        guard let vault = target?.vaultId ?? vaultId else { return }
        let link = self.link, target = self.target
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                let otp = MobileFieldInput(name: "otp", value: link.uri, kind: nil)
                let saved = try await model.mutate(vault: vault) { session in
                    if let target {
                        return try session.updateItem(
                            vault: vault, itemId: target.id, name: nil, setFields: [otp], unsetFields: [],
                            favorite: nil, addTags: [], removeTags: []
                        )
                    }
                    var fields = [otp]
                    if let account = link.account {
                        fields.insert(MobileFieldInput(name: "username", value: account, kind: nil), at: 0)
                    }
                    return try session.createItem(
                        vault: vault, kind: "login", name: link.issuer ?? link.account, fields: fields,
                        favorite: false, tags: []
                    )
                }
                model.endOtpLink(link.id)
                model.show("Code added to \(saved.label)")
                dismiss()
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }
}

/// Every login in a vault, searched by the core, to pick the one a code belongs to.
private struct LoginPicker: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vaultId: String
    let onPick: (MobileItemSummary) -> Void
    @State private var query = ""
    @State private var items: [MobileItemSummary]?

    var body: some View {
        List(items ?? []) { item in
            Button {
                onPick(item)
                dismiss()
            } label: {
                HStack(spacing: 12) {
                    KindTile(kind: "login", title: item.label)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.label)
                        if let detail = AddCodeSheet.detail(item) {
                            Text(detail).font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .foregroundStyle(.primary)
        }
        .overlay {
            if let items, items.isEmpty {
                if query.isEmpty {
                    ContentUnavailableView("No logins", systemImage: "key.horizontal")
                } else {
                    ContentUnavailableView.search(text: query)
                }
            }
        }
        .navigationTitle("Logins")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
        .task(id: query) { await load() }
    }

    private func load() async {
        let vault = vaultId
        let words = query.split(whereSeparator: \.isWhitespace).map(String.init)
        if !words.isEmpty { try? await Task.sleep(for: .milliseconds(150)) }
        guard !Task.isCancelled else { return }
        let found = try? await model.run { session in
            try session.listItems(vault: vault, query: words, kind: "login", tags: [], favoritesOnly: false, deleted: false)
        }
        guard !Task.isCancelled else { return }
        items = found ?? []
    }
}

/// Which logins a code is probably for: the core's search for the issuer, and
/// logins whose website is the issuer's (GitHub, github.com). The one with
/// the link's account as its username comes first.
enum CodeMatch {
    static let limit = 3

    nonisolated static func suggestions(
        session: MobileSession, vault: String, issuer: String?, account: String?
    ) throws -> [MobileItemSummary] {
        guard let issuer else { return [] }
        let words = issuer.split(whereSeparator: \.isWhitespace).map { key(String($0)) }.filter { !$0.isEmpty }
        guard let first = words.first else { return [] }
        func search(_ query: [String]) throws -> [MobileItemSummary] {
            try session.listItems(vault: vault, query: query, kind: "login", tags: [], favoritesOnly: false, deleted: false)
        }
        // "Amazon Web Services" finds "Amazon" when the whole name finds
        // nothing. the core also matches usernames: only titles count here
        // ("Example" isn't every login at example.com).
        var hits = try search(words)
        if hits.isEmpty, words.count > 1 { hits = try search([first]) }
        hits = hits.filter { key($0.label).contains(first) }
        let keys: Set<String> = [key(issuer), first]
        do {
            let ids = Set(try session.listAutofillIdentities()
                .filter { $0.vaultId == vault && $0.kind == "login" && $0.domains.contains { keys.contains(self.key(site: $0)) } }
                .map(\.itemId))
            if !ids.isEmpty {
                let logins = try session.listItems(vault: vault, query: [], kind: "login", tags: [], favoritesOnly: false, deleted: false)
                hits += logins.filter { ids.contains($0.id) && !hits.contains($0) }
            }
        }
        return Array(rank(hits, account: account).prefix(limit))
    }

    /// The account's own login first; otherwise the core's order.
    nonisolated static func rank(_ items: [MobileItemSummary], account: String?) -> [MobileItemSummary] {
        guard let account = account?.lowercased() else { return items }
        let same = items.filter { $0.detail?.lowercased() == account }
        return same + items.filter { $0.detail?.lowercased() != account }
    }

    /// "GitHub, Inc." → "githubinc"; compared with a site's first label.
    nonisolated static func key(_ text: String) -> String {
        String(text.lowercased().unicodeScalars.filter(CharacterSet.alphanumerics.contains).map(Character.init))
    }

    /// "github.com" → "github"
    nonisolated static func key(site: String) -> String {
        key(String(site.split(separator: ".").first ?? ""))
    }
}

private extension String {
    var nilIfBlank: String? { trimmingCharacters(in: .whitespaces).isEmpty ? nil : self }
}