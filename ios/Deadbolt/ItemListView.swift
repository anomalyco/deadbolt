import SwiftUI

struct ItemListView: View {
    @Environment(AppModel.self) private var model
    @State private var query = ""
    @State private var filter = Filter.all
    @State private var settings = false

    enum Filter: String, CaseIterable, Identifiable {
        case all = "All"
        case logins = "Logins"
        case passkeys = "Passkeys"
        var id: Self { self }
    }

    private var shown: [Entry] {
        model.entries.filter { entry in
            switch filter {
            case .all: true
            case .logins: !entry.isPasskey
            case .passkeys: entry.isPasskey
            }
        }
        .filter { $0.matches(query) }
    }

    var body: some View {
        NavigationStack {
            List {
                Picker("Show", selection: $filter) {
                    ForEach(Filter.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                ForEach(shown) { entry in
                    NavigationLink(value: entry) { ItemRow(entry: entry, showVault: model.records.count > 1) }
                }
            }
            .overlay {
                if shown.isEmpty {
                    ContentUnavailableView(
                        query.isEmpty ? "No items" : "No results for “\(query)”",
                        systemImage: query.isEmpty ? "tray" : "magnifyingglass",
                        description: Text(query.isEmpty ? "This phone shows logins and passkeys." : "")
                    )
                }
            }
            .searchable(text: $query, prompt: "Search logins and passkeys")
            .navigationTitle("Deadbolt")
            .navigationDestination(for: Entry.self) { ItemDetailView(entry: $0) }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { settings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Settings")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { model.lock() } label: { Image(systemName: "lock") }
                        .accessibilityLabel("Lock")
                }
            }
            .sheet(isPresented: $settings) { SettingsView() }
        }
    }
}

struct ItemRow: View {
    let entry: Entry
    var showVault = false

    var body: some View {
        HStack(spacing: 12) {
            SiteTile(title: entry.hit.title, passkey: entry.isPasskey)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.hit.title).font(.body.weight(.medium)).lineLimit(1)
                Text(subtitle).font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            if entry.hit.hasTotp {
                Image(systemName: "clock.badge.checkmark").foregroundStyle(.secondary)
                    .accessibilityLabel("Has a one-time code")
            }
        }
    }

    private var subtitle: String {
        let who = entry.hit.username ?? (entry.isPasskey ? "Passkey" : "")
        return showVault ? "\(who) · \(entry.vault.label)" : who
    }
}

/// A letter tile: Deadbolt makes no network requests for icons.
struct SiteTile: View {
    let title: String
    let passkey: Bool

    var body: some View {
        let letter = title.first.map { String($0).uppercased() } ?? "?"
        let hue = Double(title.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0xffff } % 360) / 360
        RoundedRectangle(cornerRadius: 8)
            .fill(Color(hue: hue, saturation: 0.45, brightness: 0.75))
            .frame(width: 36, height: 36)
            .overlay {
                Text(letter).font(.headline).foregroundStyle(.white)
            }
            .overlay(alignment: .bottomTrailing) {
                if passkey {
                    Image(systemName: "person.badge.key.fill")
                        .font(.system(size: 11))
                        .padding(2)
                        .background(Circle().fill(.background))
                        .offset(x: 4, y: 4)
                }
            }
            .accessibilityHidden(true)
    }
}
