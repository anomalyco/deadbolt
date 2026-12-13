import SwiftUI

/// Recently Deleted: soft-deleted items, newest first. Each opens
/// read-only and restores across every device in the vault.
struct RecentlyDeletedView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    let vaultId: String
    @State private var items: [MobileItemSummary]?

    var body: some View {
        List {
            ForEach(items ?? []) { item in
                // A destination link, not a value: this screen is also pushed
                // from code, where value links don't resolve.
                NavigationLink {
                    ItemDetailView(itemId: item.id, vaultId: item.vaultId, deleted: true)
                } label: {
                    HStack {
                        ItemRow(item: item, showsFavorite: false)
                        if let deletedAt = item.deletedAt {
                            Text(ItemFields.date(unix: deletedAt).formatted(.relative(presentation: .named)))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .swipeActions(edge: .trailing) {
                    Button("Restore", systemImage: "arrow.uturn.backward") { restore(item) }
                        .tint(.blue)
                }
                .contextMenu {
                    Button("Restore", systemImage: "arrow.uturn.backward") { restore(item) }
                }
            }
        }
        .overlay {
            if items?.isEmpty == true {
                ContentUnavailableView("No recently deleted items", systemImage: "trash")
            }
        }
        .navigationTitle("Recently Deleted")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { await load() }
    }

    private func load() async {
        let vault = vaultId
        do {
            let deleted = try await model.run {
                try $0.listItems(vault: vault, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: true)
            }
            guard !Task.isCancelled else { return }
            items = deleted.sorted { ($0.deletedAt ?? 0) > ($1.deletedAt ?? 0) }
        } catch {
            if !Task.isCancelled { model.report(error) }
        }
    }

    private func restore(_ item: MobileItemSummary) {
        let commands = ItemCommands(model: model, openURL: openURL)
        Task { await commands.restore(id: item.id, vault: item.vaultId) }
    }
}