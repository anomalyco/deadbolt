import SwiftUI

/// The search tab: every item in the selected vault, matched by the core as
/// the desktop matches it, `#tag` and `is:favorite` included. With nothing
/// typed it offers favorites and the vault's tags to tap. It is the search
/// tab's root: `.searchable` on the tab's own root is what lets the tab bar
/// turn the tab into the field. On iPad the results sit beside the open item.
struct ItemSearchView: View {
    @Environment(AppModel.self) private var model
    @State private var query = ""
    @State private var selection: ItemRoute?
    @State private var results: [MobileItemSummary]?
    @State private var favorites: [MobileItemSummary] = []
    @State private var tags: [MobileTagCount] = []

    private var vault: MobileVaultInfo? { model.selectedVault }
    private var terms: [String] { Self.terms(query) }

    /// Splits typed text into the core's query words, keeping `#"tag with
    /// spaces"` together.
    static func terms(_ text: String) -> [String] {
        var words: [String] = []
        var current = ""
        var quoted = false
        for char in text {
            if char == "\"", current.hasPrefix("#") { quoted.toggle() }
            if char.isWhitespace, !quoted {
                if !current.isEmpty { words.append(current) }
                current = ""
            } else {
                current.append(char)
            }
        }
        if !current.isEmpty { words.append(current) }
        return words
    }

    var body: some View {
        ListDetailSplit(selection: $selection) {
            list
                .navigationTitle("Search")
                .navigationSubtitle(model.vaults.count > 1 ? (vault?.name ?? "") : "")
        } detail: { route in
            // Deleted from there (or gone elsewhere): iPad's detail column closes too.
            ItemRouteScreen(route: route) { selection = nil }
        } placeholder: {
            ContentUnavailableView("No item selected", systemImage: "magnifyingglass")
        }
        .searchable(text: $query, prompt: "Items, #tags")
        .searchSuggestions { tagCompletions }
        .task(id: "\(vault?.id ?? "")|\(model.revision)") { await loadSuggestions() }
        .task(id: "\(vault?.id ?? "")|\(terms)|\(model.revision)") { await search() }
        // Never the last vault's results, favorites or tags under this one's name.
        .onChange(of: vault?.id) {
            selection = nil
            results = nil
            favorites = []
            tags = []
        }
        #if DEBUG
        .onAppear { if Demo.takes("search") { query = Demo.routeArgument ?? "" } }
        #endif
    }

    private var list: some View {
        List(selection: $selection) {
            if terms.isEmpty {
                suggestions
            } else if let results {
                ForEach(results) { item in
                    NavigationLink(value: ItemRoute.item(id: item.id, vault: item.vaultId)) {
                        ItemRow(item: item)
                    }
                    .itemRowActions(item)
                }
            }
        }
        .selectionReadable()
        .overlay {
            if !terms.isEmpty, results?.isEmpty == true {
                ContentUnavailableView.search(text: query.trimmingCharacters(in: .whitespaces))
            }
        }
    }

    @ViewBuilder private var suggestions: some View {
        if !favorites.isEmpty {
            Section("Favorites") {
                ForEach(favorites) { item in
                    NavigationLink(value: ItemRoute.item(id: item.id, vault: item.vaultId)) {
                        ItemRow(item: item, showsFavorite: false)
                    }
                    .itemRowActions(item)
                }
            }
        }
        if !tags.isEmpty {
            Section("Tags") {
                ForEach(tags, id: \.tag) { tag in
                    Button {
                        query = Self.token(for: tag.tag) + " "
                    } label: {
                        LabeledContent {
                            Text("\(tag.count)")
                        } label: {
                            Label(tag.tag, systemImage: "number")
                        }
                    }
                    .foregroundStyle(.primary)
                }
            }
        }
    }

    /// While a `#tag` is being typed, the vault's tags that complete it.
    @ViewBuilder private var tagCompletions: some View {
        if let last = query.split(separator: " ", omittingEmptySubsequences: false).last, last.hasPrefix("#") {
            let typed = last.dropFirst().trimmingCharacters(in: CharacterSet(charactersIn: "\"")).lowercased()
            let head = query.dropLast(last.count)
            ForEach(tags.filter { $0.tag.lowercased().hasPrefix(typed) && "#\($0.tag)" != last }, id: \.tag) { tag in
                Label(tag.tag, systemImage: "number")
                    .searchCompletion(head + Self.token(for: tag.tag) + " ")
            }
        }
    }

    static func token(for tag: String) -> String {
        tag.contains(where: \.isWhitespace) ? "#\"\(tag)\"" : "#\(tag)"
    }

    private func loadSuggestions() async {
        guard let vaultId = vault?.id else { return }
        do {
            let (favorites, tags) = try await model.run { session in
                (
                    try session.listItems(vault: vaultId, query: [], kind: nil, tags: [], favoritesOnly: true, deleted: false),
                    try session.listTags(vault: vaultId)
                )
            }
            guard !Task.isCancelled else { return }
            self.favorites = favorites
            self.tags = tags
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }

    private func search() async {
        let terms = self.terms
        guard let vaultId = vault?.id, !terms.isEmpty else {
            results = nil
            return
        }
        try? await Task.sleep(for: .milliseconds(120))
        guard !Task.isCancelled else { return }
        do {
            let found = try await model.run {
                try $0.listItems(vault: vaultId, query: terms, kind: nil, tags: [], favoritesOnly: false, deleted: false)
            }
            guard !Task.isCancelled else { return }
            results = found
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }
}