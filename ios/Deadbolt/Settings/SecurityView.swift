import SwiftUI

/// The desktop's Security view: password health across every vault, by
/// category. Each item opens; Ignore and Unignore sync like any edit.
struct SecurityView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    @State private var category: SecurityCategory
    @State private var report: MobileHealthReport?
    @State private var working: Set<String> = []

    init(category: SecurityCategory = .risks) {
        _category = State(initialValue: category)
    }

    private var items: [MobileHealthItem] {
        (report?.items ?? []).filter { !category.findings(of: $0).isEmpty }
    }

    private var showsVault: Bool { model.vaults.count > 1 }

    var body: some View {
        List {
            ForEach(items, id: \.rowId) { item in
                row(item)
            }
        }
        .overlay {
            if report == nil {
                ProgressView()
            } else if items.isEmpty {
                ContentUnavailableView(category.empty, systemImage: "checkmark.shield")
            }
        }
        .navigationTitle("Security")
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    ForEach(SecurityCategory.allCases) { option in
                        Toggle(isOn: Binding(get: { category == option }, set: { if $0 { category = option } })) {
                            Label(option.title, systemImage: option.symbol)
                            Text(Self.items(count(option)))
                        }
                    }
                } label: {
                    Label("Show", systemImage: "line.3.horizontal.decrease")
                }
            }
        }
        .task(id: model.revision) { await load() }
        .refreshable { await load() }
        .animation(.default, value: items.map(\.rowId))
    }

    private var subtitle: String {
        guard report != nil else { return category.title }
        return String(localized: "\(category.title) · \(Self.items(items.count))")
    }

    static func items(_ n: Int) -> String { String(localized: "\(n) items") }

    private func count(_ category: SecurityCategory) -> Int {
        (report?.items ?? []).filter { !category.findings(of: $0).isEmpty }.count
    }

    // MARK: - Rows

    private func row(_ item: MobileHealthItem) -> some View {
        let findings = category.findings(of: item)
        let busy = working.contains(item.rowId)
        return NavigationLink {
            ItemDetailView(itemId: item.itemId, vaultId: item.vaultId)
        } label: {
            HStack(alignment: .top, spacing: 12) {
                KindTile(kind: item.kind, title: item.label)
                VStack(alignment: .leading, spacing: 3) {
                    Text(item.label).lineLimit(1)
                    if let detail = detail(item) {
                        Text(detail)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    ForEach(findings, id: \.kind) { finding in
                        FindingLine(finding: finding, ignored: category == .ignored)
                    }
                }
                Spacer(minLength: 0)
                if busy { ProgressView() }
            }
            .padding(.vertical, 2)
        }
        .disabled(busy)
        .swipeActions(edge: .trailing) {
            Button(category == .ignored ? "Unignore" : "Ignore") {
                setIgnored(item, findings, ignored: category != .ignored)
            }
            .tint(category == .ignored ? .blue : .gray)
        }
        .swipeActions(edge: .leading) {
            if let site = siteAction(item) {
                Button(site.title) { openURL(site.url) }.tint(.blue)
            }
        }
        .contextMenu {
            if let site = siteAction(item) {
                Button(site.title, systemImage: "safari") { openURL(site.url) }
            }
            ForEach(findings, id: \.kind) { finding in
                if let guide = finding.docUrl.flatMap(Self.webURL) {
                    Button(finding.kind == "passkey" ? "Set up a passkey" : "Set up two-factor", systemImage: "book") {
                        openURL(guide)
                    }
                }
            }
            Divider()
            ForEach(findings, id: \.kind) { finding in
                if category == .ignored {
                    Button("Unignore “\(finding.summary)”", systemImage: "eye") {
                        setIgnored(item, [finding], ignored: false)
                    }
                } else {
                    Button("Ignore “\(finding.summary)”", systemImage: "eye.slash") {
                        setIgnored(item, [finding], ignored: true)
                    }
                }
            }
        }
    }

    private func detail(_ item: MobileHealthItem) -> String? {
        let parts = [item.detail, showsVault ? item.vaultName : nil].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// "Change password" at the site's change-password page, or "Open
    /// website" when there isn't one. Web links only.
    private func siteAction(_ item: MobileHealthItem) -> (title: String, url: URL)? {
        if let url = item.changeUrl.flatMap(Self.webURL) { return (String(localized: "Change password"), url) }
        if let url = item.siteUrl.flatMap(Self.webURL) { return (String(localized: "Open website"), url) }
        return nil
    }

    static func webURL(_ text: String) -> URL? {
        guard let url = URL(string: text), let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http", url.host() != nil
        else { return nil }
        return url
    }

    // MARK: - Data

    private func load() async {
        do {
            report = try await model.run { try $0.healthReport(vault: "*") }
        } catch {
            model.report(error)
        }
    }

    private func setIgnored(_ item: MobileHealthItem, _ findings: [MobileHealthFinding], ignored: Bool) {
        let vault = item.vaultId, id = item.itemId, kinds = findings.map(\.kind)
        guard !working.contains(item.rowId), !kinds.isEmpty else { return }
        working.insert(item.rowId)
        Task {
            defer { working.remove(item.rowId) }
            do {
                // Reloads through `revision` afterwards.
                try await model.mutate(vault: vault) { session in
                    for kind in kinds {
                        _ = try session.ignoreHealthFinding(vault: vault, itemId: id, findingKind: kind, ignored: ignored)
                    }
                }
            } catch {
                // Some findings may have changed before the failure: show what stuck.
                await load()
                model.report(error)
            }
        }
    }
}

/// One finding under an item: its summary, with a mark that says whether
/// it's a risk or an upgrade.
private struct FindingLine: View {
    let finding: MobileHealthFinding
    let ignored: Bool

    var body: some View {
        Label {
            Text(finding.summary)
        } icon: {
            Image(systemName: SecurityCategory.symbol(forFinding: finding.kind))
                .foregroundStyle(finding.isRisk && !ignored ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
        }
        .font(.subheadline)
        .foregroundStyle(.secondary)
        .labelIconToTitleSpacing(6)
    }
}

/// The desktop's Security tabs: risks first, then upgrades, then what the
/// user chose to ignore.
enum SecurityCategory: String, CaseIterable, Identifiable {
    case risks, breached, reused, weak, twoFactor, passkeys, ignored

    var id: String { rawValue }

    var title: String {
        switch self {
        case .risks: String(localized: "Risks")
        case .breached: String(localized: "Breached")
        case .reused: String(localized: "Reused")
        case .weak: String(localized: "Weak")
        case .twoFactor: String(localized: "2FA")
        case .passkeys: String(localized: "Passkeys")
        case .ignored: String(localized: "Ignored")
        }
    }

    var symbol: String {
        switch self {
        case .risks: "exclamationmark.shield"
        case .breached: "exclamationmark.octagon"
        case .reused: "arrow.2.squarepath"
        case .weak: "lock.open"
        case .twoFactor: "number.square"
        case .passkeys: "person.badge.key"
        case .ignored: "eye.slash"
        }
    }

    var empty: String {
        switch self {
        case .risks: String(localized: "No risks")
        case .breached: String(localized: "No breached passwords")
        case .reused: String(localized: "No reused passwords")
        case .weak: String(localized: "No weak passwords")
        case .twoFactor: String(localized: "No sites waiting for 2FA")
        case .passkeys: String(localized: "No sites waiting for passkeys")
        case .ignored: String(localized: "Nothing ignored")
        }
    }

    static func symbol(forFinding kind: String) -> String {
        switch kind {
        case "breached", "site-breach": SecurityCategory.breached.symbol
        case "reused": SecurityCategory.reused.symbol
        case "weak": SecurityCategory.weak.symbol
        case "missing-2fa": SecurityCategory.twoFactor.symbol
        case "passkey": SecurityCategory.passkeys.symbol
        default: "exclamationmark.circle"
        }
    }

    /// The findings of `item` this category shows.
    func findings(of item: MobileHealthItem) -> [MobileHealthFinding] {
        switch self {
        case .ignored: item.ignored
        case .risks: item.findings.filter(\.isRisk)
        case .breached: item.findings.filter { $0.kind == "breached" || $0.kind == "site-breach" }
        case .reused: item.findings.filter { $0.kind == "reused" }
        case .weak: item.findings.filter { $0.kind == "weak" }
        case .twoFactor: item.findings.filter { $0.kind == "missing-2fa" }
        case .passkeys: item.findings.filter { $0.kind == "passkey" }
        }
    }
}

private extension MobileHealthItem {
    var rowId: String { vaultId + "/" + itemId }
}