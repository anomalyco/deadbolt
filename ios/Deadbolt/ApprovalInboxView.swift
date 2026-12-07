import SwiftUI

/// Requests from your other devices' agents. They arrive only while Deadbolt
/// is open and unlocked: there are no push notifications yet.
struct ApprovalInboxView: View {
    @Environment(AppModel.self) private var model
    @State private var selected: MobilePendingApproval?

    var body: some View {
        List {
            ForEach(model.approvals) { approval in
                Button { selected = approval } label: { ApprovalRow(approval: approval) }
                    .listRowBackground(Theme.surface)
            }
            if let error = model.approvalsError, !model.approvals.isEmpty {
                Text(error).font(.footnote).foregroundStyle(.secondary).listRowBackground(Color.clear)
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .overlay { if model.approvals.isEmpty { empty } }
        .navigationTitle("Approvals")
        .refreshable { await model.pollApprovals() }
        .sheet(item: $selected) { approval in
            ApprovalSheetView(approval: approval)
                .presentationDragIndicator(.visible)
        }
        .onChange(of: model.approvals) { _, pending in
            if let selected, !pending.contains(where: { $0.reqId == selected.reqId }) { self.selected = nil }
        }
    }

    private var empty: some View {
        ContentUnavailableView {
            Label("No requests", systemImage: "checkmark.shield")
        } description: {
            VStack(spacing: 10) {
                Text("When an agent on one of your devices asks for a secret that needs approval, the request appears here.")
                Text("You'll see which device asked, the vault, and the only host the secret may go to. Allow takes \(Biometrics.label); Deny is instant.")
                Text("Requests arrive while Deadbolt is open and unlocked. There are no notifications yet, so keep it open when you expect one.")
                if let error = model.approvalsError {
                    Text(error).font(.footnote).foregroundStyle(.tertiary)
                }
            }
        }
    }
}

struct ApprovalRow: View {
    let approval: MobilePendingApproval

    var body: some View {
        let display = ApprovalDisplay(approval)
        HStack(spacing: 12) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(Theme.accent)
                .frame(width: 36, height: 36)
                .background(Theme.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                Text(display.headline).font(.body.weight(.medium)).foregroundStyle(.primary)
                Text(display.destination.map { "\(display.subheadline) · \($0)" } ?? display.subheadline)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            ExpiryCountdown(expires: approval.expiresUnix) { left in
                Text(left > 0 ? "\(Int(left))s" : "Expired").font(.caption.monospacedDigit()).foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}