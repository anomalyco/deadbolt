import SwiftUI

extension Font {
    /// Tabular SF Mono for codes, fingerprints, recovery words and passwords.
    static func code(_ style: Font.TextStyle = .body, weight: Font.Weight = .regular) -> Font {
        .system(style, design: .monospaced).weight(weight).monospacedDigit()
    }
}

// MARK: - Surfaces

struct Hairline: View {
    @Environment(\.displayScale) private var scale
    var body: some View {
        Rectangle().fill(Theme.hairline).frame(height: 1 / scale)
    }
}

struct CardSurface: ViewModifier {
    func body(content: Content) -> some View {
        content
            .background(Theme.surface, in: RoundedRectangle(cornerRadius: Theme.cornerRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cornerRadius, style: .continuous)
                    .strokeBorder(Theme.hairline, lineWidth: 1)
            )
    }
}

extension View {
    func cardSurface() -> some View { modifier(CardSurface()) }
}

struct SectionLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.semibold))
            .tracking(0.8)
            .foregroundStyle(.secondary)
            .accessibilityAddTraits(.isHeader)
    }
}

/// A small capsule label: "TOTP", "Unconfirmed", "Removed by site".
struct Badge: View {
    let text: String
    var tint: Color = .secondary
    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .foregroundStyle(tint)
            .overlay(Capsule().strokeBorder(tint.opacity(0.45), lineWidth: 1))
    }
}

/// A filter chip for the vault list.
struct FilterPill: View {
    let title: String
    let selected: Bool
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(selected ? .semibold : .regular))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .foregroundStyle(selected ? Theme.onAccent : Color.primary)
                .background(selected ? Theme.accent : Theme.raised, in: Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

// MARK: - Buttons

/// A quiet outlined button for secondary actions.
struct SecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.medium))
            .frame(maxWidth: .infinity, minHeight: 50)
            .foregroundStyle(.primary)
            .background(
                Theme.raised.opacity(configuration.isPressed ? 0.6 : 1),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Theme.hairline, lineWidth: 1))
    }
}

/// A destructive confirm's button: the one place the app uses red.
struct DestructiveButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 50)
            .foregroundStyle(Color.white.opacity(isEnabled ? 1 : 0.6))
            .tint(.white)
            .background(
                Theme.red.opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.35),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
    }
}

/// A button label that keeps its size while busy: the title stays laid
/// out, hidden, under a spinner, so the button never jumps.
struct BusyLabel<Title: View>: View {
    let busy: Bool
    var busyAccessibilityLabel: String?
    @ViewBuilder let title: () -> Title

    var body: some View {
        title()
            .opacity(busy ? 0 : 1)
            .accessibilityHidden(busy)
            .overlay {
                if busy { ProgressView().accessibilityLabel(busyAccessibilityLabel ?? "Working") }
            }
    }
}

extension BusyLabel where Title == Text {
    init(_ title: String, busy: Bool, busyAccessibilityLabel: String? = nil) {
        self.init(busy: busy, busyAccessibilityLabel: busyAccessibilityLabel) { Text(title) }
    }
}

/// A checkbox for a choice a form applies when it's submitted (an instant
/// change uses a `Toggle` instead). VoiceOver reads it as a switch.
struct CheckboxRow: View {
    let title: String
    var detail: String?
    var symbol: String?
    @Binding var isOn: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button { isOn.toggle() } label: {
            HStack(alignment: detail == nil ? .center : .top, spacing: 12) {
                Image(systemName: isOn ? "checkmark.square.fill" : "square")
                    .font(.system(size: 20, weight: .regular))
                    .foregroundStyle(isOn ? Theme.accent : Color.secondary)
                    .contentTransition(reduceMotion ? .identity : .symbolEffect(.replace))
                    .animation(reduceMotion ? nil : .snappy(duration: 0.18), value: isOn)
                    .frame(width: 24, height: 24)
                VStack(alignment: .leading, spacing: 2) {
                    if let symbol {
                        Label(title, systemImage: symbol).font(.body)
                    } else {
                        Text(title).font(.body)
                    }
                    if let detail {
                        Text(detail)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .foregroundStyle(.primary)
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityRepresentation {
            Toggle(title, isOn: $isOn).accessibilityHint(detail ?? "")
        }
    }
}

/// One secret entry with a reveal toggle, for every secret the app takes.
/// `purpose` picks the content type: `.password` to unlock, `.newPassword`
/// only for a new device passphrase, and none for vault items, so iOS never
/// offers to save a vault item's password as Deadbolt's own. Revealed text
/// hides again whenever the scene stops being active.
struct SecretField: View {
    enum Purpose { case unlock, newPassphrase, item }

    let title: String
    @Binding var text: String
    var purpose = Purpose.unlock
    /// A standalone card (forms off) or a plain row (inside a `Form`).
    var framed = true
    var onSubmit: () -> Void = {}
    @State private var revealed = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            if framed {
                row.padding(.horizontal, 14).frame(minHeight: 50).cardSurface()
            } else {
                row
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = false } }
    }

    private var contentType: UITextContentType? {
        switch purpose {
        case .unlock: .password
        case .newPassphrase: .newPassword
        case .item: nil
        }
    }

    private var row: some View {
        HStack(spacing: 8) {
            Group {
                if revealed {
                    TextField(title, text: $text).font(.code())
                } else {
                    SecureField(title, text: $text)
                }
            }
            .textContentType(contentType)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .submitLabel(.go)
            .onSubmit(onSubmit)

            Button {
                revealed.toggle()
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
                    .frame(width: 32, height: 32)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(revealed ? "Hide \(title)" : "Show \(title)")
        }
    }
}

/// A multiline secret (a secure note, an SSH private key, a recovery phrase):
/// masked until revealed, and only editable while revealed.
struct SecretEditor: View {
    let title: String
    @Binding var text: String
    @State private var revealed = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                Button(revealed ? "Hide" : "Reveal") { revealed.toggle() }
                    .font(.subheadline.weight(.medium))
                    .buttonStyle(.borderless)
            }
            if revealed {
                TextField(title, text: $text, axis: .vertical)
                    .font(.code(.footnote))
                    .lineLimit(3...14)
                    .textContentType(nil)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } else {
                Text(Self.masked(text))
                    .font(.code(.footnote))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(text.isEmpty ? "Empty" : "Hidden")
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = false } }
    }

    nonisolated static func masked(_ text: String) -> String {
        guard !text.isEmpty else { return "Empty" }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).count
        return String(repeating: "•", count: 12) + (lines > 1 ? "  ·  \(lines) lines" : "")
    }
}

/// One icon action in a row: reveal, copy.
struct IconButton: View {
    let symbol: String
    let label: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 36, height: 36)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

/// Seconds left until `expires` (Unix seconds), redrawn every `tick`. Runs
/// `onExpire` once the time is up, at once if it opened already expired.
struct ExpiryCountdown<Content: View>: View {
    let expires: UInt64
    var tick: TimeInterval = 1
    var onExpire: () -> Void = {}
    @ViewBuilder let content: (_ secondsLeft: Double) -> Content

    nonisolated static func secondsLeft(until expires: UInt64, now: Date) -> Double {
        max(0, Double(expires) - now.timeIntervalSince1970)
    }

    var body: some View {
        TimelineView(CountdownSchedule(end: Date(timeIntervalSince1970: TimeInterval(expires)), tick: tick)) { context in
            let left = Self.secondsLeft(until: expires, now: context.date)
            content(left)
                .onChange(of: left <= 0, initial: true) { _, expired in if expired { onExpire() } }
        }
    }
}

/// A `dbjoin1:` link waiting for setup or unlock, which the user can drop.
struct PendingPairingNote: View {
    let message: String
    let onDismiss: @MainActor () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(Theme.accent)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button { onDismiss() } label: {
                Image(systemName: "xmark")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .frame(width: 28, height: 28)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Forget code")
        }
        .padding(14)
        .cardSurface()
    }
}

/// Redraws on whole ticks before `end` (so a ceiling-rounded countdown
/// changes exactly on the second), once at `end`, then never again: an
/// expired countdown stops re-rendering what it wraps.
struct CountdownSchedule: TimelineSchedule, Sendable {
    let end: Date
    let tick: TimeInterval

    func entries(from startDate: Date, mode: TimelineScheduleMode) -> AnyIterator<Date> {
        var first: Date? = startDate
        var steps = (end.timeIntervalSince(startDate) / tick).rounded(.down)
        if end.addingTimeInterval(-steps * tick) <= startDate { steps -= 1 }
        return AnyIterator {
            if let date = first {
                first = nil
                return date
            }
            guard steps >= 0 else { return nil }
            defer { steps -= 1 }
            return end.addingTimeInterval(-steps * tick)
        }
    }
}

/// Counts a sheet's time on screen in `AppModel.openSheets`, so the root's
/// pairing sheet and alert wait until it has fully closed. With
/// `yieldsToLinks`, it also closes when a `dbjoin1:` link arrives (unless
/// `busy`), so the pairing check isn't stuck behind it.
struct TrackedSheet: ViewModifier {
    var yieldsToLinks = true
    var busy = false
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    func body(content: Content) -> some View {
        content
            .onAppear { model.sheetAppeared() }
            .onDisappear { model.sheetDisappeared() }
            .onChange(of: model.pairingLink?.id) { _, id in
                if yieldsToLinks, !busy, id != nil { dismiss() }
            }
    }
}

extension View {
    func trackedSheet(yieldsToLinks: Bool = true, busy: Bool = false) -> some View {
        modifier(TrackedSheet(yieldsToLinks: yieldsToLinks, busy: busy))
    }
}

/// An error shown inside a sheet, where the root view's alert can't appear.
struct InlineError: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.subheadline)
            .foregroundStyle(Theme.red)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(Theme.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .accessibilityElement(children: .combine)
    }
}

extension View {
    /// Text selection on public values only: a selected secret could be
    /// copied through the edit menu, around the 30-second local-only clipboard.
    @ViewBuilder func selectable(_ enabled: Bool) -> some View {
        if enabled { textSelection(.enabled) } else { textSelection(.disabled) }
    }
}

/// Plain text entry styled to match `SecretField`.
struct PlainField: View {
    let title: String
    @Binding var text: String
    var keyboard: UIKeyboardType = .default

    var body: some View {
        TextField(title, text: $text)
            .keyboardType(keyboard)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .padding(.horizontal, 14)
            .frame(minHeight: 50)
            .cardSurface()
    }
}

/// A screen header: a title and one line of plain explanation.
struct ScreenHeader: View {
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.largeTitle.weight(.bold))
            Text(subtitle)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A row with an SF Symbol tile, title and detail, for choice lists.
struct ChoiceRow: View {
    let symbol: String
    let title: String
    let detail: String

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: symbol)
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(Theme.accent)
                .frame(width: 40, height: 40)
                .background(Theme.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.body.weight(.semibold)).foregroundStyle(.primary)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .padding(14)
        .cardSurface()
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// A word grid for a 24-word recovery kit: numbered and tabular. Not
/// selectable, and never copied: the words go on paper, not the clipboard.
struct RecoveryWordsGrid: View {
    let words: [String]

    var body: some View {
        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], alignment: .leading, spacing: 10) {
            ForEach(Array(words.enumerated()), id: \.offset) { index, word in
                HStack(spacing: 8) {
                    Text(String(format: "%2d", index + 1))
                        .font(.code(.caption))
                        .foregroundStyle(.tertiary)
                    Text(word).font(.code(.body, weight: .medium))
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel("Word \(index + 1): \(word)")
            }
        }
        .padding(16)
        .cardSurface()
    }
}

extension MobileVaultInfo: Identifiable {}
extension MobileItemSummary: Identifiable {}
extension MobilePendingApproval: Identifiable {
    public var id: String { reqId }
}