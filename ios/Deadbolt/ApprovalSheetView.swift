import SwiftUI

/// What an approval shows, split by trust. The headline uses only fields the
/// vault verified (origin device, vault, canonical destination host); every
/// string the caller chose goes in `callerSupplied`, rendered quoted.
struct ApprovalDisplay: Equatable {
    struct Quote: Equatable, Identifiable {
        let label: String
        let text: String
        var id: String { label }
    }

    let headline: String
    let subheadline: String
    let destination: String?
    let callerSupplied: [Quote]

    init(_ approval: MobilePendingApproval) {
        headline = "\(Self.clean(approval.originDeviceName, limit: 80)) is asking"
        subheadline = "for a secret in \(Self.clean(approval.vaultName, limit: 80))"
        let host = Self.clean(approval.destination, limit: 253)
        destination = host.isEmpty ? nil : host
        let queries = Array(Set((approval.candidates + approval.exactItems).map(\.query).filter { !$0.isEmpty })).sorted()
        callerSupplied = [
            Quote(label: "Purpose", text: Self.clean(approval.purpose)),
            Quote(label: "Command", text: Self.clean(approval.command)),
            Quote(label: "Caller", text: Self.clean(approval.caller)),
            Quote(label: "Delivered as", text: Self.clean(approval.carried)),
            Quote(label: queries.count > 1 ? "Queries" : "Query", text: Self.clean(queries.joined(separator: "\n"))),
        ].filter { !$0.text.isEmpty }
    }

    /// Defense in depth over Rust's own stripping: drops control characters
    /// and bidi overrides, keeps newlines, and bounds the length.
    static func clean(_ text: String, limit: Int = 600) -> String {
        let bidi: ClosedRange<UInt32> = 0x202A...0x202E
        let isolates: ClosedRange<UInt32> = 0x2066...0x2069
        let scalars = text.unicodeScalars.filter { scalar in
            if scalar == "\n" { return true }
            if bidi.contains(scalar.value) || isolates.contains(scalar.value) { return false }
            if scalar.value == 0x200E || scalar.value == 0x200F || scalar.value == 0x061C { return false }
            return !scalar.properties.generalCategory.isControlOrFormat
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.count > limit ? String(cleaned.prefix(limit)) + "…" : cleaned
    }
}

private extension Unicode.GeneralCategory {
    var isControlOrFormat: Bool { self == .control || self == .format }
}

/// M4: a remote approval. Allow (once or for 15 minutes) needs a fresh Face
/// ID check; Deny signs and sends at once. While either is in flight every
/// action and the swipe-to-dismiss are disabled.
struct ApprovalSheetView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var current: MobilePendingApproval
    @State private var chosen: MobileApprovalCandidate?
    @State private var submitting = false
    @State private var verifying = false
    @State private var error: String?

    init(approval: MobilePendingApproval) {
        _current = State(initialValue: approval)
    }

    private var display: ApprovalDisplay { ApprovalDisplay(current) }
    private var targets: [MobileApprovalCandidate] { current.isFuzzy ? Array(current.candidates.prefix(5)) : current.exactItems }
    private var canAllow: Bool { !targets.isEmpty && (!current.isFuzzy || chosen != nil) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    ApprovalCountdown(issued: current.issuedUnix, expires: current.expiresUnix) { dismiss() }
                    if let error { InlineError(message: error) }
                    header
                    targetsSection
                    if !display.callerSupplied.isEmpty { callerSection }
                }
                .padding(20)
            }
            .safeAreaInset(edge: .bottom) { actions }
            .background(Theme.background)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Later") { dismiss() }.disabled(submitting)
                }
            }
        }
        .interactiveDismissDisabled(submitting)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 12) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 28, weight: .medium))
                .foregroundStyle(Theme.accent)
            VStack(alignment: .leading, spacing: 4) {
                Text(display.headline).font(.title2.weight(.semibold))
                Text(display.subheadline).font(.body).foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                Image(systemName: "globe").foregroundStyle(.secondary)
                if let host = display.destination {
                    Text("Sent only to \(Text(host).font(.code(.subheadline, weight: .semibold)))")
                } else {
                    Text("No destination host")
                }
            }
            .font(.subheadline)
        }
        .accessibilityElement(children: .combine)
    }

    private var targetsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel(current.isFuzzy ? "Choose what to share" : (targets.count == 1 ? "Shares" : "Shares all \(targets.count)"))
            VStack(spacing: 0) {
                ForEach(Array(targets.enumerated()), id: \.offset) { index, target in
                    if index > 0 { Hairline().padding(.leading, 16) }
                    targetRow(target)
                }
                if targets.isEmpty {
                    Text("No matching item. Deny this request.")
                        .font(.subheadline).foregroundStyle(.secondary).padding(16)
                }
            }
            .cardSurface()
        }
    }

    private func targetRow(_ target: MobileApprovalCandidate) -> some View {
        let selected = chosen == target
        return Button {
            if current.isFuzzy { chosen = target }
        } label: {
            HStack(spacing: 12) {
                if current.isFuzzy {
                    Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                        .foregroundStyle(selected ? Theme.accent : .secondary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(target.title).font(.body.weight(.medium)).foregroundStyle(.primary)
                    Text("\(target.field.fieldTitle) · \(target.vaultName)")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!current.isFuzzy || submitting)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var callerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Caller-supplied · not verified")
            ForEach(display.callerSupplied) { quote in
                CallerQuote(quote: quote)
            }
        }
    }

    private var actions: some View {
        VStack(spacing: 10) {
            Button {
                decide(allow: true, session: false)
            } label: {
                if verifying {
                    HStack(spacing: 10) { ProgressView().tint(.white); Text("Verifying…") }
                } else {
                    Label("Allow once", systemImage: "faceid")
                }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(!canAllow || submitting)
            HStack(spacing: 10) {
                Button("Allow 15 min") { decide(allow: true, session: true) }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(!canAllow || submitting)
                Button("Deny", role: .destructive) { decide(allow: false, session: false) }
                    .buttonStyle(SecondaryButtonStyle())
                    .foregroundStyle(Theme.danger)
                    .disabled(submitting)
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .background(.bar)
    }

    private func decide(allow: Bool, session: Bool) {
        guard !submitting else { return }
        let choice = allow && current.isFuzzy
            ? chosen.map { [MobileApprovalChoice(vaultId: $0.vaultId, itemId: $0.itemId, field: $0.field)] } ?? []
            : []
        let approval = current
        submitting = true
        verifying = allow
        error = nil
        Task {
            defer {
                submitting = false
                verifying = false
            }
            do {
                try await model.decide(approval, allow: allow, allowSession: session, chosen: choice)
                dismiss()
            } catch MobileError.Conflict {
                await refreshChanged(approval)
            } catch Biometrics.Failure.cancelled {
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }

    /// Rust refuses to allow a request whose targets changed since it was
    /// shown: fetch it again and show what it asks for now.
    private func refreshChanged(_ approval: MobilePendingApproval) async {
        await model.pollApprovals()
        guard let fresh = model.approvals.first(where: { $0.reqId == approval.reqId }) else {
            return dismiss()
        }
        current = fresh
        chosen = nil
        error = "This request changed since it was shown, so Deadbolt refreshed it. Review it again."
    }
}
/// A caller's own words, boxed and quoted so they never read as Deadbolt's.
struct CallerQuote: View {
    let quote: ApprovalDisplay.Quote

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(quote.label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.quoteEdge)
            Text(quote.text)
                .font(.code(.footnote))
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(12)
        .background(Theme.quoteFill, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(alignment: .leading) {
            UnevenRoundedRectangle(topLeadingRadius: 10, bottomLeadingRadius: 10)
                .fill(Theme.quoteEdge)
                .frame(width: 3)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(quote.label), supplied by the caller: \(quote.text)")
    }
}

/// A bar that drains until the request expires, then closes the sheet.
struct ApprovalCountdown: View {
    let issued: UInt64
    let expires: UInt64
    let onExpire: () -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.5)) { context in
            let total = max(1, Double(expires) - Double(issued))
            let left = max(0, Double(expires) - context.date.timeIntervalSince1970)
            VStack(alignment: .leading, spacing: 6) {
                GeometryReader { proxy in
                    ZStack(alignment: .leading) {
                        Capsule().fill(Theme.hairline)
                        Capsule().fill(left < 15 ? Theme.accent : Color.primary.opacity(0.55))
                            .frame(width: proxy.size.width * min(1, left / total))
                    }
                }
                .frame(height: 3)
                Text(left > 0 ? "Expires in \(Int(left))s" : "Expired")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .onChange(of: left <= 0) { _, expired in if expired { onExpire() } }
        }
        .accessibilityElement(children: .combine)
    }
}