import SwiftUI

/// The extension's sheet: Face ID first, then the matching logins, passkeys
/// or codes (or the passkey-save confirmation), and search over the rest.
/// Drawn by the system like the app; it can't see the app's controls, so
/// what it needs is here.
struct AutoFillPickerView: View {
    @Bindable var model: AutoFillModel

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(title)
                .navigationSubtitle(subtitle)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(role: .cancel) { model.cancel() }
                            .disabled(!model.canCancel)
                    }
                }
        }
        // The extension has no asset catalog, so no AccentColor: the app's
        // monochrome accent is the primary color.
        .tint(.primary)
        .task { await model.unlock() }
    }

    @ViewBuilder private var content: some View {
        switch model.phase {
        case .locked, .unlocking:
            locked
        case .unavailable(let message):
            ContentUnavailableView {
                Label("AutoFill unavailable", systemImage: "lock.trianglebadge.exclamationmark")
            } description: {
                Text(message)
            }
        case .ready:
            switch model.request {
            case .registration(let req): registration(req)
            case .identity: ProgressView()
            default: list
            }
        }
    }

    private var title: String {
        switch model.request {
        case .passwords: String(localized: "Passwords")
        case .passkeys(let rpId, _, _, _): rpId
        case .registration: String(localized: "Save passkey")
        case .oneTimeCodes: String(localized: "One-time codes")
        case .identity: "Deadbolt"
        }
    }

    /// The site iOS asked for, as a host.
    private var subtitle: String {
        switch model.request {
        case .passwords(let sites), .oneTimeCodes(let sites):
            guard let site = sites.first else { return "" }
            return URL(string: site)?.host() ?? site
        default:
            return ""
        }
    }

    // MARK: - Locked

    private var locked: some View {
        ContentUnavailableView {
            Label {
                Text("Unlock to fill")
            } icon: {
                DeadboltMark(size: 56)
            }
        } actions: {
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Use \(Biometrics.label)", systemImage: Biometrics.symbol)
                    .foregroundStyle(Color(uiColor: .systemBackground))
            }
            .buttonStyle(.glassProminent)
            .controlSize(.large)
            .disabled(model.phase == .unlocking || model.isCompleting)
        }
    }

    // MARK: - Choosing

    private var list: some View {
        List {
            if model.query.isEmpty, !model.suggested.isEmpty {
                Section("Suggested") {
                    ForEach(model.suggested) { row($0) }
                }
            }
            if !model.results.isEmpty {
                Section(model.query.isEmpty ? "All" : "Results") {
                    ForEach(model.results) { row($0) }
                }
            }
        }
        .searchable(text: $model.query, placement: .navigationBarDrawer(displayMode: .always))
        .overlay {
            if !model.query.isEmpty, model.results.isEmpty {
                ContentUnavailableView.search(text: model.query)
            } else if model.results.isEmpty, model.suggested.isEmpty {
                if case .oneTimeCodes = model.request {
                    ContentUnavailableView("No codes", systemImage: "number.square")
                } else {
                    ContentUnavailableView("No passwords", systemImage: "key.horizontal")
                }
            }
        }
    }

    private func row(_ entry: AutoFillEntry) -> some View {
        Button {
            model.choose(entry)
        } label: {
            HStack(spacing: 12) {
                KindTile(kind: entry.isPasskey ? "passkey" : "login", title: entry.hit.title)
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.hit.title)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let detail = detail(entry) {
                        Text(detail)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .disabled(model.isCompleting || model.isWorking)
        .accessibilityElement(children: .combine)
    }

    private func detail(_ entry: AutoFillEntry) -> String? {
        let parts = [
            entry.hit.username,
            entry.isPasskey ? String(localized: "Passkey") : nil,
            model.vaults.count > 1 ? model.vaultName(entry.vaultId) : nil,
        ].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    // MARK: - Saving a passkey

    private func registration(_ req: OutboxPasskeyRequest) -> some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    KindTile(kind: "passkey", title: req.rpId, size: 44)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(req.rpId).font(.headline)
                        Text(req.username)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
                if model.vaults.count > 1 {
                    Picker("Save to", selection: $model.registrationVaultId) {
                        ForEach(model.vaults) { Text($0.name).tag(Optional($0.id)) }
                    }
                }
            } footer: {
                Text("Open Deadbolt afterwards to sync it to your other devices.")
            }
        }
        .safeAreaBar(edge: .bottom) {
            Button {
                model.register()
            } label: {
                // On the monochrome accent, in both appearances.
                Text("Save passkey")
                    .foregroundStyle(Color(uiColor: .systemBackground))
                    .opacity(model.isWorking ? 0 : 1)
                    .overlay {
                        if model.isWorking { ProgressView().tint(Color(uiColor: .systemBackground)) }
                    }
            }
                .buttonStyle(.glassProminent)
                .controlSize(.large)
                .buttonSizing(.flexible)
                .disabled(model.isCompleting || model.isWorking)
                .frame(maxWidth: 640)
                .padding(.horizontal, 20)
                .padding(.bottom, 8)
        }
    }
}