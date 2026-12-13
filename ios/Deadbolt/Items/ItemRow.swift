import SwiftUI

/// Where a row of the Items area leads: an item, a deleted item (read-only)
/// or Recently Deleted. Pushed in whichever tab's stack the row is in.
enum ItemRoute: Hashable {
    case item(id: String, vault: String)
    case deleted(id: String, vault: String)
    case trash(vault: String)
}

extension View {
    /// The Items area's pushed screens, for a tab root's `NavigationStack`.
    func itemDestinations() -> some View {
        navigationDestination(for: ItemRoute.self) { ItemRouteScreen(route: $0) }
    }
}

/// The screen a route opens, pushed or in a split view's detail column.
struct ItemRouteScreen: View {
    let route: ItemRoute
    /// For a split view's detail column, which `dismiss` can't close: the
    /// item was deleted, restored or is gone. Nil pops it, as pushed screens do.
    var onGone: (() -> Void)?

    var body: some View {
        switch route {
        case let .item(id, vault): ItemDetailView(itemId: id, vaultId: vault, onGone: onGone)
        case let .deleted(id, vault): ItemDetailView(itemId: id, vaultId: vault, deleted: true, onGone: onGone)
        case let .trash(vault): RecentlyDeletedView(vaultId: vault)
        }
    }
}

/// One item in a list, the way Passwords draws one: its tile, label and
/// detail line, then quiet markers. A passkey's state from the site rides
/// under the detail line.
struct ItemRow: View {
    let item: MobileItemSummary
    /// Off inside the Favorites section, where the star would repeat its header.
    var showsFavorite = true
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// One line each, as Passwords does, until the text is too big to fit any of it.
    private var lines: Int { dynamicTypeSize.isAccessibilitySize ? 3 : 1 }

    var body: some View {
        HStack(spacing: 12) {
            KindTile(kind: item.kind, title: item.label)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.label)
                    .lineLimit(lines)
                if let detail = item.detail, !detail.isEmpty {
                    Text(detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(lines)
                }
                if item.rpUnknown {
                    Text("Removed by site").font(.caption).foregroundStyle(.red)
                } else if item.unconfirmed {
                    Text("Unconfirmed").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 8)
            HStack(spacing: 6) {
                if item.hasTotp {
                    Image(systemName: "clock.arrow.circlepath")
                        .accessibilityLabel("One-time code")
                }
                if showsFavorite && item.favorite {
                    Image(systemName: "star.fill")
                        .accessibilityLabel("Favorite")
                }
            }
            .font(.footnote)
            .foregroundStyle(.tertiary)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Fields

/// How the Items screens treat a field by its kind and name.
enum ItemFields {
    /// Fields that link to other items by id or hold a form the browser
    /// taught: neither shown nor edited here, and so left as they are by
    /// every edit (the desktop's `LINKS`).
    static let links: Set<String> = ["sign-in-account", "autofill-recipe", "billing"]
    static let editorLinks: Set<String> = links.union(["sign-in-with"])

    static func isSecret(_ kind: String) -> Bool { kind == "secret" || kind == "otp" }

    /// A field's name for people: `fieldTitle`, with a trailing number
    /// spaced off ("address-line1" → "Address line 1").
    static func title(_ name: String) -> String {
        let title = name.fieldTitle
        guard let last = title.last, last.isNumber, title.count > 1,
              let before = title.dropLast().last, before.isLetter else { return title }
        return title.dropLast() + " " + String(last)
    }

    /// Secrets stay on this iPhone and expire; public values don't.
    static func policy(for field: MobileField) -> ClipboardPolicy {
        isSecret(field.kind) ? .secret : .publicValue
    }

    /// A kind's fields in the order a person reads them: a login's
    /// username before its password, a card's holder first (the desktop's
    /// `FIRST`), then the schema's order, then anything else it carries.
    static func order(_ names: [String], kind: String) -> [String] {
        let first: [String] = switch kind {
        case "login": ["username"]
        case "card": ["cardholder"]
        default: []
        }
        let schema = (ItemSchemas.schema(kind)?.fields ?? []).map(\.name)
        func rank(_ name: String) -> Int {
            if let index = first.firstIndex(of: name) { return index }
            if let index = schema.firstIndex(of: name) { return first.count + index }
            return Int.max
        }
        return names.enumerated()
            .sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }
            .map(\.element)
    }

    /// An `http(s)` link, or nil.
    static func webURL(_ value: String) -> URL? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https", url.host() != nil else { return nil }
        return url
    }

    /// What a public value reads as: `2029-08` → `08/2029`, `2026-03-01` as a date.
    static func display(_ field: MobileField) -> String {
        switch field.kind {
        case "month":
            let parts = field.value.split(separator: "-")
            guard parts.count == 2 else { return field.value }
            return "\(parts[1])/\(parts[0])"
        case "date":
            guard let date = date(field.value) else { return field.value }
            return date.formatted(date: .long, time: .omitted)
        default:
            return field.value
        }
    }

    /// A card number grouped as it's printed: 4-6-5 for 15 digits (Amex),
    /// fours otherwise.
    static func grouped(_ number: String) -> String {
        guard number.allSatisfy(\.isNumber), number.count > 8 else { return number }
        let breaks: Set<Int> = number.count == 15 ? [4, 10] : Set(stride(from: 4, to: number.count, by: 4))
        var out = ""
        for (index, char) in number.enumerated() {
            if breaks.contains(index) { out.append(" ") }
            out.append(char)
        }
        return out
    }

    /// `YYYY-MM-DD` as a day in the current calendar.
    static func date(_ value: String) -> Date? {
        let parts = value.prefix(10).split(separator: "-").compactMap { Int($0) }
        guard parts.count == 3 else { return nil }
        return Calendar.current.date(from: DateComponents(year: parts[0], month: parts[1], day: parts[2]))
    }

    static func storage(_ date: Date) -> String {
        let parts = Calendar.current.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    /// Unix seconds (or milliseconds, from older records) as a date.
    static func date(unix: UInt64) -> Date {
        let seconds = unix > 100_000_000_000 ? Double(unix) / 1000 : Double(unix)
        return Date(timeIntervalSince1970: seconds)
    }
}