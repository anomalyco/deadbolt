import SwiftUI

/// A request from another device for a secret (M4). The headline is only
/// what the vault verified; what the caller wrote is quoted under
/// "Caller-supplied · not verified". Allow (once or for 15 minutes) needs a
/// fresh Face ID check; Deny signs and sends at once. While either is in
/// flight every action and dismissing the sheet are disabled.
struct ApprovalSheetView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.isSceneCaptured) private var isCaptured
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var current: MobilePendingApproval
    @State private var chosen: MobileApprovalCandidate?
    @State private var inFlight: Decision?
    @State private var error: String?

    private enum Decision { case allowOnce, allowSession, deny }

    init(approval: MobilePendingApproval) {
        _current = State(initialValue: approval)
    }

    private var submitting: Bool { inFlight != nil }
    private var display: ApprovalDisplay { ApprovalDisplay(current) }
    /// An exact request shares every listed item; a `--match` request shows
    /// up to five ranked candidates and needs one picked.
    private var targets: [MobileApprovalCandidate] {
        current.isFuzzy ? Array(current.candidates.prefix(5)) : current.exactItems
    }
    /// Never while the screen is recorded or mirrored: what it shares is hidden then.
    private var canAllow: Bool { !targets.isEmpty && (!current.isFuzzy || chosen != nil) && !SceneCapture.hides(isCaptured) }
    /// At accessibility text sizes the three stacked actions would cover
    /// most of the screen: they scroll with the request as its last section,
    /// the way system sheets do. (Not while captured: the list is blanked
    /// then, and Deny must stay reachable.)
    private var inlineActions: Bool { dynamicTypeSize.isAccessibilitySize && !SceneCapture.hides(isCaptured) }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Destination") {
                        Text(display.destination.map(Self.breakable) ?? "None")
                            .font(.code(.body, weight: .semibold))
                            .foregroundStyle(display.destination == nil ? .secondary : .primary)
                            .multilineTextAlignment(.trailing)
                    }
                } header: {
                    header
                }
                targetsSection
                if !display.callerSupplied.isEmpty {
                    Section("Caller-supplied · not verified") {
                        ForEach(display.callerSupplied) { CallerQuote(quote: $0) }
                    }
                }
                if inlineActions {
                    Section {
                        // As wide as the cards above it. The words alone: at these
                        // sizes the glyph left "Allow once" no room in its capsule.
                        actions
                            .labelStyle(.titleOnly)
                            .padding(.vertical, 8)
                            .listRowInsets(EdgeInsets())
                            .listRowBackground(Color.clear)
                    }
                }
            }
            .hiddenWhileCaptured(.block)
            // A hard edge: what scrolls under the actions never reads
            // through or between them.
            .scrollEdgeEffectStyle(.hard, for: .bottom)
            .safeAreaBar(edge: .bottom) {
                if !inlineActions {
                    actions
                        .frame(maxWidth: 640)
                        .padding(.horizontal, 20)
                        .padding(.top, 12)
                        .padding(.bottom, 8)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Not now") { dismiss() }
                        .disabled(submitting)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .interactiveDismissDisabled(submitting)
        .trackedSheet(busy: submitting, opensItself: true)
        .sensoryFeedback(.selection, trigger: chosen)
        // Answered on another device, withdrawn or expired: nothing to decide.
        .onChange(of: model.approvals.map(\.reqId)) { _, pending in
            if !submitting, !pending.contains(current.reqId) { dismiss() }
        }
        // Expiry closes the sheet even when the header (a lazy list row) is
        // off screen, and waits for a decision in flight to finish.
        .task(id: "\(current.expiresUnix)|\(submitting)") {
            guard !submitting else { return }
            let left = Double(current.expiresUnix) - Date().timeIntervalSince1970
            if left > 0 { try? await Task.sleep(for: .seconds(left)) }
            guard !Task.isCancelled, !submitting else { return }
            dismiss()
        }
    }

    // MARK: - Header

    /// The verified headline under a ring that drains until the request
    /// expires; then the sheet closes (at once if it opened expired).
    private var header: some View {
        ExpiryCountdown(expires: current.expiresUnix, onExpire: { if !submitting { dismiss() } }) { left in
            let total = max(1, Double(current.expiresUnix) - Double(current.issuedUnix))
            VStack(spacing: 14) {
                ZStack {
                    CountdownRing(progress: left / total, lineWidth: 3)
                    Image(systemName: "key.horizontal.fill")
                        .font(.title)
                        .foregroundStyle(.tint)
                }
                .frame(width: 68, height: 68)
                .padding(.bottom, 2)
                // Concrete colors: a section header remaps the hierarchical ones.
                Text(display.headline)
                    .font(.title2.weight(.bold))
                    .foregroundStyle(Color.primary)
                Text("\(display.subheadline) · \(Self.timeLeft(left))")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(left < 15 ? Color.orange : Color.secondary)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .textCase(nil)
            .padding(.top, 4)
            .padding(.bottom, 18)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
        }
    }

    /// A host that wraps only after its dots: a line break never adds a
    /// hyphen that isn't in the verified name.
    static func breakable(_ host: String) -> String {
        host.replacingOccurrences(of: ".", with: ".\u{200B}")
    }

    /// "4:00", "0:09".
    static func timeLeft(_ seconds: Double) -> String {
        let whole = Int(seconds.rounded(.up))
        return String(format: "%d:%02d", whole / 60, whole % 60)
    }

    // MARK: - What it shares

    private var targetsSection: some View {
        Section {
            ForEach(Array(targets.enumerated()), id: \.offset) { _, target in
                targetRow(target)
            }
            if targets.isEmpty {
                Text("No matching item. Deny this request.")
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text(current.isFuzzy ? "Choose what to share" : (targets.count > 1 ? "Shares all \(targets.count)" : "Shares"))
        }
    }

    /// A candidate to pick (`--match`), or one of the items an exact request shares.
    @ViewBuilder private func targetRow(_ target: MobileApprovalCandidate) -> some View {
        if current.isFuzzy {
            let selected = chosen == target
            Button {
                chosen = target
            } label: {
                targetLabel(target, selected: selected)
            }
            .buttonStyle(.plain)
            .disabled(submitting)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(selected ? .isSelected : [])
        } else {
            targetLabel(target, selected: false)
                .accessibilityElement(children: .combine)
        }
    }

    private func targetLabel(_ target: MobileApprovalCandidate, selected: Bool) -> some View {
            HStack(spacing: 12) {
                KindTile(kind: "login", title: target.title)
                VStack(alignment: .leading, spacing: 2) {
                    Text(ApprovalDisplay.clean(target.title, limit: 120))
                        .foregroundStyle(.primary)
                    Text("\(target.field.fieldTitle) · \(ApprovalDisplay.clean(target.vaultName, limit: 80))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if current.isFuzzy {
                    Image(systemName: "checkmark")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.tint)
                        .opacity(selected ? 1 : 0)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
    }

    // MARK: - Actions

    private var actions: some View {
        VStack(spacing: 10) {
            if let error {
                InlineError(message: error)
                    .padding(.horizontal, 4)
            }
            Button {
                decide(.allowOnce)
            } label: {
                BusyLabel(busy: inFlight == .allowOnce, busyAccessibilityLabel: "Verifying") {
                    Label("Allow once", systemImage: Biometrics.symbol)
                }
            }
            .primaryAction()
            .disabled(!canAllow || submitting)
            // Side by side, or stacked when their words wouldn't fit.
            (dynamicTypeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 10))) {
                Button {
                    decide(.allowSession)
                } label: {
                    BusyLabel("Allow 15 min", busy: inFlight == .allowSession, busyAccessibilityLabel: "Verifying")
                }
                .secondaryAction()
                .disabled(!canAllow || submitting)
                Button(role: .destructive) {
                    decide(.deny)
                } label: {
                    BusyLabel("Deny", busy: inFlight == .deny, busyAccessibilityLabel: "Denying")
                }
                .secondaryAction()
                .foregroundStyle(.red)
                .disabled(submitting)
            }
        }
    }

    private func decide(_ decision: Decision) {
        guard !submitting else { return }
        let allow = decision != .deny
        let choice = allow && current.isFuzzy
            ? chosen.map { [MobileApprovalChoice(vaultId: $0.vaultId, itemId: $0.itemId, field: $0.field)] } ?? []
            : []
        let approval = current
        inFlight = decision
        error = nil
        Task {
            defer { inFlight = nil }
            do {
                try await model.decide(approval, allow: allow, allowSession: decision == .allowSession, chosen: choice)
                dismiss()
            } catch MobileError.Conflict {
                await refreshChanged(approval)
            } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }

    /// The core refuses to allow a request whose targets changed since it was
    /// shown: fetch it again and show what it asks for now.
    private func refreshChanged(_ approval: MobilePendingApproval) async {
        await model.pollApprovals()
        guard let fresh = model.approvals.first(where: { $0.reqId == approval.reqId }) else {
            return dismiss()
        }
        current = fresh
        chosen = nil
        error = "This request changed since it was shown. Review it again."
    }
}

/// A caller's own words, in monospace and quotes, so they never read as
/// Deadbolt's.
private struct CallerQuote: View {
    let quote: ApprovalDisplay.Quote

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(quote.label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text("“\(quote.text)”")
                .font(.code(.footnote))
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(quote.label), supplied by the caller: \(quote.text)")
    }
}