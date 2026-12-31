import SwiftUI

/// What a row offers without opening the item: copy its secret, username or
/// code, open its website, favorite it, delete it. Values are read from
/// The core only when asked for, one item at a time.
@MainActor
struct ItemCommands {
    let model: AppModel
    let openURL: OpenURLAction

    /// The field a row's swipe copies: the core's primary field for the kind.
    static func primaryField(_ kind: String) -> String? {
        guard let field = ItemSchemas.schema(kind)?.primaryField, field != "file" else { return nil }
        return field
    }

    static func has(_ field: String, _ kind: String) -> Bool {
        ItemSchemas.schema(kind)?.fields.contains { $0.name == field } == true
    }

    func detail(_ item: MobileItemSummary) async -> MobileItemDetail? {
        let id = item.id, vault = item.vaultId, deleted = item.deletedAt != nil
        do {
            return try await model.run { try $0.getItem(vault: vault, itemIdOrQuery: id, deleted: deleted) }
        } catch {
            model.report(error)
            return nil
        }
    }

    func copy(_ name: String, of item: MobileItemSummary) async {
        guard let detail = await detail(item) else { return }
        let title = ItemFields.title(name)
        guard let field = detail.fields.first(where: { $0.name == name && !$0.value.isEmpty }) else {
            model.show("No \(title.lowercased())", symbol: "exclamationmark.circle.fill")
            return
        }
        model.copy(field.value, label: title, policy: ItemFields.policy(for: field))
    }

    func copyCode(_ item: MobileItemSummary) async {
        let id = item.id, vault = item.vaultId
        do {
            let totp = try await model.run { try $0.itemTotp(vault: vault, itemIdOrQuery: id, nowUnixMs: 0) }
            model.copy(totp.code, label: "Code")
        } catch {
            model.report(error)
        }
    }

    func openWebsite(_ item: MobileItemSummary) async {
        guard let detail = await detail(item) else { return }
        let link = detail.fields.lazy.filter { $0.kind == "url" || $0.name == "rp-id" }
            .compactMap { ItemFields.webURL($0.name == "rp-id" ? "https://\($0.value)" : $0.value) }
            .first
        guard let link else {
            model.show("No website", symbol: "exclamationmark.circle.fill")
            return
        }
        openURL(link)
    }

    func setFavorite(_ favorite: Bool, _ item: MobileItemSummary) async {
        let id = item.id, vault = item.vaultId
        do {
            _ = try await model.mutate(vault: vault) {
                try $0.updateItem(
                    vault: vault, itemId: id, name: nil, setFields: [], unsetFields: [],
                    favorite: favorite, addTags: [], removeTags: []
                )
            }
        } catch {
            model.report(error)
        }
    }

    /// Soft delete: the item moves to Recently Deleted on every device.
    func delete(_ item: MobileItemSummary) async {
        await delete(id: item.id, vault: item.vaultId)
    }

    @discardableResult
    func delete(id: String, vault: String) async -> Bool {
        do {
            _ = try await model.mutate(vault: vault) { try $0.deleteItem(vault: vault, itemId: id) }
            model.show("Moved to Recently Deleted", symbol: "trash.fill")
            return true
        } catch {
            model.report(error)
            return false
        }
    }

    @discardableResult
    func restore(id: String, vault: String) async -> Bool {
        do {
            _ = try await model.mutate(vault: vault) { try $0.restoreItem(vault: vault, itemId: id) }
            model.show("Restored", symbol: "arrow.uturn.backward.circle.fill")
            return true
        } catch {
            model.report(error)
            return false
        }
    }
}

/// A live item row's swipe actions and context menu.
struct ItemRowActions: ViewModifier {
    let item: MobileItemSummary
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    private var commands: ItemCommands { ItemCommands(model: model, openURL: openURL) }
    private var primary: String? { ItemCommands.primaryField(item.kind) }

    func body(content: Content) -> some View {
        content
            .swipeActions(edge: .leading) {
                favoriteButton.tint(.yellow)
            }
            .swipeActions(edge: .trailing) {
                deleteButton
                if let primary {
                    Button("Copy \(ItemFields.title(primary).lowercased())", systemImage: "doc.on.doc") {
                        Task { await commands.copy(primary, of: item) }
                    }
                    .tint(.blue)
                }
            }
            .contextMenu {
                if let primary {
                    Button("Copy \(ItemFields.title(primary).lowercased())", systemImage: "doc.on.doc") {
                        Task { await commands.copy(primary, of: item) }
                    }
                }
                if primary != "username", ItemCommands.has("username", item.kind) {
                    Button("Copy username", systemImage: "person") {
                        Task { await commands.copy("username", of: item) }
                    }
                }
                if item.hasTotp {
                    Button("Copy code", systemImage: "clock.arrow.circlepath") {
                        Task { await commands.copyCode(item) }
                    }
                }
                if ItemCommands.has("url", item.kind) || item.kind == "passkey" {
                    Button("Open website", systemImage: "safari") {
                        Task { await commands.openWebsite(item) }
                    }
                }
                Divider()
                favoriteButton
                deleteButton
            }
    }

    private var favoriteButton: some View {
        Button(
            item.favorite ? "Remove from favorites" : "Add to favorites",
            systemImage: item.favorite ? "star.slash" : "star"
        ) {
            Task { await commands.setFavorite(!item.favorite, item) }
        }
    }

    private var deleteButton: some View {
        Button("Delete", systemImage: "trash", role: .destructive) {
            Task { await commands.delete(item) }
        }
    }
}

extension View {
    func itemRowActions(_ item: MobileItemSummary) -> some View {
        modifier(ItemRowActions(item: item))
    }
}