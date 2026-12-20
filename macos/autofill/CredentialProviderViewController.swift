import AppKit
import AuthenticationServices
import Foundation
import LocalAuthentication

private let appGroupID = "group.anomaly.blood-deadbolt"
private let snapshotFile = "autofill-snapshot.json"

private struct AutofillEntry: Decodable, Sendable {
    let id, title, service, username: String
    let password, totp: String?
}
private struct AutofillSnapshot: Decodable, Sendable { let version: Int; let entries: [AutofillEntry] }

private enum AutofillStore {
    static func load() -> [AutofillEntry] {
        guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID),
              let data = try? Data(contentsOf: dir.appendingPathComponent(snapshotFile)),
              let snap = try? JSONDecoder().decode(AutofillSnapshot.self, from: data),
              snap.version == 1
        else { return [] }
        return snap.entries
    }

    static func host(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        let rawHost = URLComponents(string: candidate)?.host ?? trimmed
        var lower = rawHost.lowercased()
        while lower.hasSuffix(".") { lower.removeLast() }
        return lower
    }

    static func match(_ entries: [AutofillEntry], recordID: String?, service: String, user: String) -> AutofillEntry? {
        let target = host(service)
        guard !target.isEmpty else { return nil }
        if let recordID, !recordID.isEmpty {
            return entries.first { $0.id == recordID && host($0.service) == target }
        }
        return entries.first { host($0.service) == target && $0.username == user }
    }
}

public final class CredentialProviderViewController: ASCredentialProviderViewController,
    NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate
{
    private var allEntries: [AutofillEntry] = []
    private var filtered: [AutofillEntry] = []
    private var requestedServices: Set<String> = []
    private let searchField = NSSearchField()
    private let tableView = NSTableView()
    private let statusLabel = NSTextField(labelWithString: "Unlock Deadbolt to share credentials.")
    private let fillButton = NSButton(title: "Fill", target: nil, action: nil)

    public override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 320))
        preferredContentSize = root.frame.size
        searchField.placeholderString = "Search logins"
        searchField.delegate = self

        tableView.addTableColumn(NSTableColumn(identifier: .init("entry")))
        tableView.headerView = nil; tableView.rowHeight = 36
        tableView.dataSource = self; tableView.delegate = self
        tableView.target = self; tableView.doubleAction = #selector(selectTapped)

        let scroll = NSScrollView()
        scroll.documentView = tableView; scroll.hasVerticalScroller = true; scroll.borderType = .bezelBorder

        statusLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        statusLabel.textColor = .secondaryLabelColor; statusLabel.lineBreakMode = .byTruncatingTail

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelTapped))
        cancelBtn.keyEquivalent = "\u{1b}"
        fillButton.target = self; fillButton.action = #selector(selectTapped)
        fillButton.keyEquivalent = "\r"; fillButton.isEnabled = false

        let footer = NSStackView(views: [statusLabel, NSView(), cancelBtn, fillButton])
        footer.spacing = 8
        let stack = NSStackView(views: [searchField, scroll, footer])
        stack.orientation = .vertical
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
        stack.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            stack.topAnchor.constraint(equalTo: root.topAnchor),
            stack.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
    }

    public override func viewWillDisappear() {
        super.viewWillDisappear()
        allEntries.removeAll()
        filtered.removeAll()
    }

    public override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        _ = view
        requestedServices = Set(serviceIdentifiers.map { AutofillStore.host($0.identifier) })
        allEntries = AutofillStore.load()
        applyFilter()
    }

    public override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Never release credentials silently without authenticating the user first.
        cancel(code: .userInteractionRequired)
    }

    public override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        let entries = AutofillStore.load()
        if let req = credentialRequest as? ASPasswordCredentialRequest,
           let id = req.credentialIdentity as? ASPasswordCredentialIdentity,
           let m = AutofillStore.match(entries, recordID: id.recordIdentifier, service: id.serviceIdentifier.identifier, user: id.user),
           let pw = m.password, !pw.isEmpty
        {
            authenticateAndComplete(reason: "Fill password for \(m.title)") { [weak self] in
                self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: m.username, password: pw))
            }
            return
        }
        if #available(macOS 15.0, *), let req = credentialRequest as? ASOneTimeCodeCredentialRequest,
           let id = req.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
           let m = AutofillStore.match(entries, recordID: id.recordIdentifier, service: id.serviceIdentifier.identifier, user: id.label),
           let code = m.totp, !code.isEmpty
        {
            authenticateAndComplete(reason: "Fill one-time code for \(m.title)") { [weak self] in
                self?.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
            }
            return
        }
        cancel(code: .credentialIdentityNotFound)
    }

    private func authenticateAndComplete(reason: String, _ onSuccess: @escaping @MainActor @Sendable () -> Void) {
        let ctx = LAContext()
        let policy: LAPolicy = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard ctx.canEvaluatePolicy(policy, error: nil) else {
            cancel(code: .failed)
            return
        }
        ctx.evaluatePolicy(policy, localizedReason: reason) { [weak self] ok, _ in
            DispatchQueue.main.async {
                if ok { onSuccess() } else { self?.cancel(code: .userCanceled) }
            }
        }
    }

    public func controlTextDidChange(_ obj: Notification) { applyFilter() }
    public func numberOfRows(in tableView: NSTableView) -> Int { filtered.count }
    public func tableViewSelectionDidChange(_ notification: Notification) { fillButton.isEnabled = tableView.selectedRow >= 0 }

    public func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let e = filtered[row]
        let host = AutofillStore.host(e.service)
        let label = host.isEmpty ? "\(e.title) \u{00b7} \(e.username)" : "\(e.title) \u{00b7} \(e.username) \u{00b7} \(host)"
        let cell = NSTextField(labelWithString: label)
        cell.lineBreakMode = .byTruncatingTail
        return cell
    }

    private func applyFilter() {
        let q = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let scoped = (requestedServices.isEmpty || !q.isEmpty) ? allEntries : allEntries.filter {
            requestedServices.contains(AutofillStore.host($0.service))
        }
        filtered = q.isEmpty ? scoped : scoped.filter {
            $0.title.lowercased().contains(q) || $0.username.lowercased().contains(q) || $0.service.lowercased().contains(q)
        }
        statusLabel.stringValue = allEntries.isEmpty ? "Unlock Deadbolt to share credentials." : "\(filtered.count) matching"
        tableView.reloadData()
        fillButton.isEnabled = tableView.selectedRow >= 0
    }

    @objc private func selectTapped() {
        let row = tableView.selectedRow
        guard row >= 0 && row < filtered.count, let pw = filtered[row].password, !pw.isEmpty else {
            return cancel(code: .failed)
        }
        let entry = filtered[row]
        authenticateAndComplete(reason: "Fill password for \(entry.title)") { [weak self] in
            self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: entry.username, password: pw))
        }
    }

    @objc private func cancelTapped() { cancel(code: .userCanceled) }

    private func cancel(code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }
}
