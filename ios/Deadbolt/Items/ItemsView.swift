import SwiftUI

/// The Items tab: the selected vault's items, favorites first, then the
/// rest alphabetically, the way Notes keeps pinned notes on top. One filter
/// menu narrows by kind and tag (Rust filters); the title switches vaults.
/// On iPad the list sits beside the open item.
struct ItemsView: View {
    @Environment(AppModel.self) private var model
    /// Bumped by New Item (`⌘N`) to open the editor.
    var newItemRequests = 0
    @State private var handledNewItemRequests = 0
    @State private var listing: ItemListing?
    @State private var kind: String?
    @State private var tag: String?
    @State private var creating = false
    /// The open screen: a tapped row, a new item once saved, a demo route.
    @State private var selection: ItemRoute?
    #if DEBUG
    @State private var demoEditId: String?
    @State private var demoGenerator = false
    #endif

    private var vault: MobileVaultInfo? { model.selectedVault }
    private var filtering: Bool { kind != nil || tag != nil }

    var body: some View {
        ListDetailSplit(selection: $selection) {
            list
        } detail: { route in
            destination(route)
        } placeholder: {
            ContentUnavailableView("No item selected", systemImage: "key.horizontal")
        }
        // `initial`: a request made before this view existed (a quick action
        // from a locked start) still opens the editor, once.
        .onChange(of: newItemRequests, initial: true) {
            guard newItemRequests > handledNewItemRequests else { return }
            handledNewItemRequests = newItemRequests
            if vault != nil { creating = true }
        }
    }

    @ViewBuilder private func destination(_ route: ItemRoute) -> some View {
        switch route {
        // Deleted from there (or gone elsewhere): iPad's detail column closes too.
        case let .item(id, vault):
            #if DEBUG
            ItemDetailView(itemId: id, vaultId: vault, opensEditor: demoEditId == id) { selection = nil }
            #else
            ItemDetailView(itemId: id, vaultId: vault) { selection = nil }
            #endif
        case let .deleted(id, vault): ItemDetailView(itemId: id, vaultId: vault, deleted: true) { selection = nil }
        case let .trash(vault): RecentlyDeletedView(vaultId: vault)
        }
    }

    private var list: some View {
        List(selection: $selection) {
            if let listing {
                let favorites = listing.items.filter(\.favorite)
                let others = listing.items.filter { !$0.favorite }
                if !favorites.isEmpty {
                    Section("Favorites") { rows(favorites, showsFavorite: false) }
                }
                if !others.isEmpty {
                    Section {
                        rows(others, showsFavorite: true)
                    } header: {
                        if !favorites.isEmpty { Text(kind.map(ItemSchemas.plural) ?? "Items") }
                    }
                }
                // Also with no items left: the list's own row is what opens
                // it on iPhone (a selection no row backs pushes a blank page).
                if listing.deleted > 0, !filtering, let vault {
                    Section {
                        NavigationLink(value: ItemRoute.trash(vault: vault.id)) {
                            Label("Recently Deleted", systemImage: "trash")
                        }
                        .badge(listing.deleted)
                    }
                }
            }
        }
        .selectionReadable()
        .overlay { emptyState }
        .navigationTitle(vault?.name ?? "Items")
        .navigationSubtitle(filterSummary)
        .toolbar { toolbar }
        .refreshable { await model.syncNow() }
        .sheet(isPresented: $creating) {
            if let vault {
                ItemEditorView(vaultId: vault.id, opensGenerator: opensGenerator) { saved in
                    selection = .item(id: saved.id, vault: saved.vaultId)
                }
                .environment(model)
            }
        }
        .task(id: loadKey) { await load() }
        .onChange(of: vault?.id) {
            kind = nil
            tag = nil
            selection = nil
            // Never the last vault's rows under this one's name.
            listing = nil
        }
        #if DEBUG
        .onAppear { if Demo.takes("vault"), let name = Demo.routeArgument { model.selectedVaultId = model.vaults.first { $0.name == name }?.id } }
        #endif
    }

    private var opensGenerator: Bool {
        #if DEBUG
        demoGenerator
        #else
        false
        #endif
    }

    private func rows(_ items: [MobileItemSummary], showsFavorite: Bool) -> some View {
        ForEach(items) { item in
            NavigationLink(value: ItemRoute.item(id: item.id, vault: item.vaultId)) {
                ItemRow(item: item, showsFavorite: showsFavorite)
            }
            .itemRowActions(item)
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if model.vaults.count > 1 {
            ToolbarItem(placement: .topBarLeading) { VaultMenu() }
        }
        ToolbarItem(placement: .topBarTrailing) { filterMenu }
        ToolbarSpacer(.fixed, placement: .topBarTrailing)
        ToolbarItem(placement: .topBarTrailing) {
            Button("New item", systemImage: "plus") { creating = true }
                .disabled(vault == nil)
        }
    }

    private var filterMenu: some View {
        Menu {
            Picker("Kind", selection: $kind) {
                Label("All items", systemImage: "square.grid.2x2").tag(String?.none)
                ForEach(listing?.kinds ?? [], id: \.self) { kind in
                    Label(ItemSchemas.plural(kind), systemImage: ItemKind.symbol(kind)).tag(Optional(kind))
                }
            }
            if let tags = listing?.tags, !tags.isEmpty {
                Picker(selection: $tag) {
                    Text("Any tag").tag(String?.none)
                    ForEach(tags, id: \.tag) { tag in
                        Text("#\(tag.tag)").tag(Optional(tag.tag))
                    }
                } label: {
                    Label("Tag", systemImage: "number")
                }
                .pickerStyle(.menu)
            }
            if filtering {
                Divider()
                Button("Clear filters", systemImage: "xmark.circle") { kind = nil; tag = nil }
            }
        } label: {
            Label("Filter", systemImage: "line.3.horizontal.decrease")
                .symbolVariant(filtering ? .circle.fill : .none)
        }
        .disabled(listing == nil)
    }

    /// Under the title while a filter is on, so it shows once the menu closes.
    private var filterSummary: String {
        [kind.map(ItemSchemas.plural), tag.map { "#\($0)" }].compactMap { $0 }.joined(separator: " · ")
    }

    // MARK: Empty states

    @ViewBuilder private var emptyState: some View {
        if let listing, listing.items.isEmpty {
            if filtering {
                ContentUnavailableView {
                    Label("No matching items", systemImage: "line.3.horizontal.decrease")
                } actions: {
                    Button("Clear filters") { kind = nil; tag = nil }
                }
            } else {
                ContentUnavailableView {
                    Label("No items", systemImage: "key.horizontal")
                } description: {
                    Text("Items from your other devices appear here once they sync.")
                } actions: {
                    Button("New item") { creating = true }
                        .buttonStyle(.glassProminent)
                }
            }
        }
    }

    // MARK: Loading

    private var loadKey: String {
        "\(vault?.id ?? "")|\(kind ?? "")|\(tag ?? "")|\(model.revision)"
    }

    private func load() async {
        guard let vaultId = vault?.id else { return }
        let kind = self.kind, tags = tag.map { [$0] } ?? []
        do {
            let loaded = try await model.run { session in
                let all = try session.listItems(vault: vaultId, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: false)
                let shown = kind == nil && tags.isEmpty ? all : try session.listItems(
                    vault: vaultId, query: [], kind: kind, tags: tags, favoritesOnly: false, deleted: false
                )
                let deleted = try session.listItems(vault: vaultId, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: true)
                return ItemListing(
                    items: shown,
                    kinds: ItemSchemas.all.map(\.kind).filter { kind in all.contains { $0.kind == kind } },
                    tags: try session.listTags(vault: vaultId),
                    deleted: deleted.count
                )
            }
            guard !Task.isCancelled else { return }
            listing = loaded
            // The open item left (deleted here or elsewhere): close it, which
            // a split view's detail column can't do by itself.
            if case let .item(id, _) = selection, kind == nil, tags.isEmpty, !loaded.items.contains(where: { $0.id == id }) {
                selection = nil
            }
            // A filter for what's gone (the last login deleted, a tag removed) lets go.
            if let kind, !loaded.kinds.contains(kind) { self.kind = nil }
            if let tag, !loaded.tags.contains(where: { $0.tag == tag }) { self.tag = nil }
            #if DEBUG
            await demoRoute(loaded)
            #endif
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }

    #if DEBUG
    /// `item:<label>`, `edit-item:<label>`, `new-item`, `generator`,
    /// `trash[:<label to delete first>]`, `delete-all[:<label to keep and open>]`
    /// (every other item to Recently Deleted), `filter:<kind|#tag>`, `vault:<name>`.
    private func demoRoute(_ loaded: ItemListing) async {
        func find(_ label: String?) -> MobileItemSummary? { loaded.items.first { $0.label == label } }
        if Demo.takes("item"), let hit = find(Demo.routeArgument) {
            selection = .item(id: hit.id, vault: hit.vaultId)
        } else if Demo.takes("edit-item"), let hit = find(Demo.routeArgument) {
            demoEditId = hit.id
            selection = .item(id: hit.id, vault: hit.vaultId)
        } else if Demo.takes("new-item") {
            creating = true
        } else if Demo.takes("generator") {
            demoGenerator = true
            creating = true
        } else if Demo.takes("trash"), let vault {
            if let hit = find(Demo.routeArgument) {
                await ItemCommands(model: model, openURL: OpenURLAction { _ in .handled }).delete(hit)
            }
            selection = .trash(vault: vault.id)
        } else if Demo.takes("delete-all") {
            let commands = ItemCommands(model: model, openURL: OpenURLAction { _ in .handled })
            for item in loaded.items where item.label != Demo.routeArgument { await commands.delete(item) }
            if let kept = find(Demo.routeArgument) { selection = .item(id: kept.id, vault: kept.vaultId) }
        } else if Demo.takes("filter"), let value = Demo.routeArgument {
            if value.hasPrefix("#") { tag = String(value.dropFirst()) } else { kind = value }
        }
    }
    #endif
}

/// One load of the list: what shows, the kinds and tags the filter offers,
/// and how many items wait in Recently Deleted.
struct ItemListing: Sendable {
    var items: [MobileItemSummary]
    var kinds: [String]
    var tags: [MobileTagCount]
    var deleted: Int
}
