import SwiftUI

/// Pending requests, in the tab bar's bottom accessory: who's asking in the
/// newest one, and the time it has left. With more than one, "+N" lists
/// them all, each opening its own sheet. The accessory is already glass, so
/// this is plain content; inline (tab bar minimized) it's one short line.
struct ApprovalBanner: View {
    /// Newest first; the banner shows the first.
    let approvals: [MobilePendingApproval]
    let open: (MobilePendingApproval) -> Void
    @Environment(\.tabViewBottomAccessoryPlacement) private var placement

    var body: some View {
        if let approval = approvals.first {
            HStack(spacing: 0) {
                newest(approval)
                if approvals.count > 1 { all }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
        }
    }

    /// The edges' padding sits inside the controls, so the whole bar is a target.
    private var inset: CGFloat { placement == .inline ? 12 : 16 }

    private func newest(_ approval: MobilePendingApproval) -> some View {
        let device = ApprovalDisplay.clean(approval.originDeviceName, limit: 80)
        return Button {
            open(approval)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "key.horizontal.fill")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.tint)
                if placement == .inline {
                    Text(device)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(device)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        Text("is asking for a secret")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                if placement != .inline {
                    ExpiryCountdown(expires: approval.expiresUnix) { left in
                        Text(ApprovalSheetView.timeLeft(left))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(left < 15 ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                    }
                }
            }
            .padding(.leading, inset)
            .padding(.trailing, approvals.count > 1 ? 0 : inset)
            .frame(maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(ApprovalDisplay(approval).headline)
        .accessibilityHint("Opens the request")
    }

    /// Every pending request, newest first, by who asks and for which vault.
    private var all: some View {
        Menu {
            ForEach(approvals, id: \.reqId) { request in
                Button {
                    open(request)
                } label: {
                    Text(ApprovalDisplay.clean(request.originDeviceName, limit: 80))
                    Text(ApprovalDisplay(request).subheadline)
                }
            }
        } label: {
            Text("+\(approvals.count - 1)")
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(.secondary)
                .padding(.leading, 12)
                .padding(.trailing, inset)
                .frame(minWidth: 44, maxHeight: .infinity, alignment: .trailing)
                .contentShape(Rectangle())
        }
        .accessibilityLabel("All \(approvals.count) requests")
    }
}
