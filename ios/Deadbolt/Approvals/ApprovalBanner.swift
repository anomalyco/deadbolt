import SwiftUI

/// A pending request, in the tab bar's bottom accessory: who's asking, how
/// many more wait, and the time left. The accessory is already glass, so
/// this is plain content; inline (tab bar minimized) it's one short line.
struct ApprovalBanner: View {
    let approval: MobilePendingApproval
    var more = 0
    let action: () -> Void
    @Environment(\.tabViewBottomAccessoryPlacement) private var placement

    private var device: String { ApprovalDisplay.clean(approval.originDeviceName, limit: 80) }

    var body: some View {
        Button(action: action) {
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
                if more > 0 {
                    Text("+\(more)")
                        .font(.subheadline.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if placement != .inline {
                    ExpiryCountdown(expires: approval.expiresUnix) { left in
                        Text(ApprovalSheetView.timeLeft(left))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(left < 15 ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                    }
                }
            }
            .padding(.horizontal, placement == .inline ? 12 : 16)
            .frame(maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .dynamicTypeSize(...DynamicTypeSize.xxLarge)
        .accessibilityLabel(ApprovalDisplay(approval).headline + (more > 0 ? ", and \(more) more" : ""))
        .accessibilityHint("Opens the request")
    }
}