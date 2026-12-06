import SwiftUI

/// The vault: one vault at a time, searchable, filtered by kind or favorites.
struct VaultListView: View {
    @Environment(AppModel.self) private var model
    @State private var items: [MobileItemSummary] = []
    @State private var loaded = false
    @State private var query = ""
    @State private var filter = Filter.all

    enum Filter: Hashable {
        case all, favorites, kind(String)
    }

    private var vault: MobileVaultInfo? { model.selectedVault }

    private var shown: [MobileItemSummary] {
        switch filter {
        case .all: items
        case .favorites: items.filter(\.favorite)
        case .kind(let kind): items.filter { $0.kind == kind }
        }
    }

    /// Kinds present in this vault, in schema order.
    private var kinds: [String] {
        let present = Set(items.map(\.kind))
        return ItemSchemas.all.map(\.kind).filter(present.contains)
    }

    private var loadKey: String {
        "\(vault?.id ?? "")|\(query)|\(model.revision)"
    }

    var body: some View {
        List {
            if !items.isEmpty {
                pills
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 8, trailing: 0))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            }
            ForEach(shown) { item in
                NavigationLink(value: item) {
                    ItemRow(item: item)
                }
                .listRowBackground(Theme.surface)
                .alignmentGuide(.listRowSeparatorLeading) { _ in 52 }
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .overlay { emptyState }
        .navigationTitle(vault?.name ?? "Vault")
        .navigationDestination(for: MobileItemSummary.self) { item in
            ItemDetailView(itemId: item.id, vaultId: item.vaultId)
        }
        .searchable(text: $query, prompt: "Search \(vault?.name ?? "vault")")
        .refreshable { await model.syncNow() }
        .toolbar {
            if model.vaults.count > 1 {
                ToolbarItem(placement: .topBarLeading) { vaultMenu }
            }
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink {
                    ItemEditorView(vaultId: vault?.id)
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New item")
                .disabled(vault == nil)
            }
        }
        .task(id: loadKey) { await load() }
    }

    private var pills: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                FilterPill(title: "All", selected: filter == .all) { filter = .all }
                if items.contains(where: \.favorite) {
                    FilterPill(title: "Favorites", selected: filter == .favorites) { filter = .favorites }
                }
                ForEach(kinds, id: \.self) { kind in
                    FilterPill(title: ItemSchemas.plural(kind), selected: filter == .kind(kind)) {
                        filter = filter == .kind(kind) ? .all : .kind(kind)
                    }
                }
            }
            .padding(.horizontal, 16)
        }
    }

    private var vaultMenu: some View {
        Menu {
            ForEach(model.vaults) { vault in
                Button {
                    model.selectedVaultId = vault.id
                    filter = .all
                } label: {
                    if vault.id == self.vault?.id {
                        Label(vault.name, systemImage: "checkmark")
                    } else {
                        Text(vault.name)
                    }
                }
            }
        } label: {
            Label("Vaults", systemImage: "square.stack")
        }
    }

    @ViewBuilder private var emptyState: some View {
        if loaded && shown.isEmpty {
            if !query.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                ContentUnavailableView {
                    Label("Nothing here yet", systemImage: "lock.rectangle.stack")
                } description: {
                    Text("Add a login, card or note with +, or pair with your Mac to bring its vault here.")
                }
            }
        }
    }

    private func load() async {
        guard let vaultId = vault?.id else { return }
        if !query.isEmpty { try? await Task.sleep(for: .milliseconds(180)) }
        guard !Task.isCancelled else { return }
        let terms = query.split(whereSeparator: \.isWhitespace).map(String.init)
        do {
            items = try await model.run {
                try $0.listItems(vault: vaultId, query: terms, kind: nil, tags: [], favoritesOnly: false, deleted: false)
            }
            loaded = true
            if case .kind(let kind) = filter, !items.contains(where: { $0.kind == kind }) { filter = .all }
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }
}

struct ItemRow: View {
    let item: MobileItemSummary

    var body: some View {
        HStack(spacing: 12) {
            KindTile(kind: item.kind, title: item.label)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(item.label)
                        .font(.body.weight(.medium))
                        .lineLimit(1)
                    if item.favorite {
                        Image(systemName: "star.fill")
                            .font(.caption2)
                            .foregroundStyle(Theme.warning)
                            .accessibilityLabel("Favorite")
                    }
                }
                if let detail = item.detail, !detail.isEmpty {
                    Text(detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 0)
            ItemBadges(hasTotp: item.hasTotp, unconfirmed: item.unconfirmed, rpUnknown: item.rpUnknown)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

/// An item's quiet markers: a one-time code, and a passkey's state from
/// PR #382 (not yet confirmed by the site, or removed by it).
struct ItemBadges: View {
    var hasTotp = false
    let unconfirmed: Bool
    let rpUnknown: Bool

    var body: some View {
        HStack(spacing: 4) {
            if hasTotp {
                Image(systemName: "clock.arrow.circlepath")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .accessibilityLabel("Has one-time code")
            }
            if unconfirmed { Badge(text: "Unconfirmed", tint: Theme.warning) }
            if rpUnknown { Badge(text: "Removed by site", tint: Theme.red) }
        }
    }
}

/// The Rust item schemas, read once.
enum ItemSchemas {
    static let all: [MobileItemSchema] = mobileItemSchemas()

    static func schema(_ kind: String) -> MobileItemSchema? { all.first { $0.kind == kind } }
    static func singular(_ kind: String) -> String { (schema(kind)?.singular ?? kind).capitalizedFirst }
    static func plural(_ kind: String) -> String { (schema(kind)?.plural ?? kind).capitalizedFirst }
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }

    /// "rp-id" → "Relying party"; "sign-in-with" → "Sign in with".
    var fieldTitle: String {
        let known = ["rp-id": "Relying party", "url": "Website", "otp": "One-time code", "cvv": "CVV",
                     "pin": "PIN", "ssh": "SSH", "api": "API", "id": "ID"]
        if let title = known[self] { return title }
        return replacingOccurrences(of: "-", with: " ").capitalizedFirst
    }
}