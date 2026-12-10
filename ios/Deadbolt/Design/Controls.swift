import SwiftUI

// Design rules for every screen in this app.
//
// Deadbolt on iOS is drawn by the system, the way the desktop app sticks to
// its platform's own UI:
//
// - Containers are stock: `NavigationStack`, `List` / `Form` (inset grouped),
//   `Section` headers and footers, `LabeledContent`, `Menu`,
//   `confirmationDialog`, `ContentUnavailableView`, `.searchable`, sheets with
//   detents. No custom backgrounds, cards, hairlines or row fills.
// - Colors are semantic: `.primary`, `.secondary`, `.tint`, and `.red` only
//   for destructive actions and errors. No hex colors outside `Brand`.
// - Liquid Glass belongs to the navigation layer and the system puts it
//   there: the tab bar, toolbars, sheets, menus and alerts. Custom glass is
//   only for controls that float over content: `primaryAction()` (one per
//   screen), `.buttonStyle(.glass)` for a secondary floating action, and
//   `.glassEffect()` for a floating capsule such as the toast. Never glass
//   on list rows or content, and never glass on glass.
// - Type is Dynamic Type text styles; SF Mono (`Font.code`) only for codes,
//   passwords, fingerprints and recovery words. Icons are SF Symbols.
// - Motion is the system's. Respect Reduce Motion; no decorative animation.
// - Copy is short and plain: say what a thing does once, sentence case.

extension View {
    /// The one prominent action of a full-screen step: a large Liquid Glass
    /// capsule across the width, in the app's tint.
    func primaryAction() -> some View {
        modifier(PrimaryActionLabel())
            .buttonStyle(.glassProminent)
            .controlSize(.large)
            .buttonSizing(.flexible)
    }

    /// A secondary action beside or under a `primaryAction()`.
    func secondaryAction() -> some View {
        buttonStyle(.glass)
            .controlSize(.large)
            .buttonSizing(.flexible)
    }

    /// Text selection on public values only: a selected secret could be
    /// copied through the edit menu, around the 30-second local-only clipboard.
    @ViewBuilder func selectable(_ enabled: Bool) -> some View {
        if enabled { textSelection(.enabled) } else { textSelection(.disabled) }
    }
}

/// The tint is near-black in light mode and near-white in dark, where the
/// system keeps the prominent glass label white: it goes black there.
private struct PrimaryActionLabel: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content.foregroundStyle(colorScheme == .dark ? Color.black : Color.white)
    }
}

/// A button label that keeps its size while busy: the title stays laid
/// out, hidden, under a spinner, so the button never jumps.
struct BusyLabel<Title: View>: View {
    let busy: Bool
    var busyAccessibilityLabel: LocalizedStringKey?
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
    init(_ title: LocalizedStringKey, busy: Bool, busyAccessibilityLabel: LocalizedStringKey? = nil) {
        self.init(busy: busy, busyAccessibilityLabel: busyAccessibilityLabel) { Text(title) }
    }
}

/// An error shown inside a sheet or form, where the root's alert can't appear.
struct InlineError: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.subheadline)
            .foregroundStyle(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
    }
}

// MARK: - Secrets

/// One secret entry with a reveal toggle, for every secret the app takes: a
/// plain row, for a `Form` or `List`. `purpose` picks the content type:
/// `.password` to unlock, one-time code for a new device passphrase (so iOS
/// never offers to fill a strong password the user has never seen) and none for
/// vault items (so iOS never offers to save an item's password as Deadbolt's
/// own). Revealed text hides again whenever the scene stops being active.
struct SecretField: View {
    enum Purpose {
        case unlock, newPassphrase, item

        /// No content type isn't enough for a new passphrase: iOS still
        /// guesses from the two secure fields and covers them with "Use
        /// Strong Password?". The one-time-code type keeps it out.
        var contentType: UITextContentType? {
            switch self {
            case .unlock: .password
            case .newPassphrase: .oneTimeCode
            case .item: nil
            }
        }
    }

    let title: String
    @Binding var text: String
    var purpose = Purpose.unlock
    /// Placeholder text, when it should differ from `title` (which still names the field for VoiceOver).
    var prompt: String?
    var onSubmit: () -> Void = {}
    @State private var revealed = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isSceneCaptured) private var isCaptured
    private var captured: Bool { SceneCapture.hides(isCaptured) }

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if revealed && !captured {
                    TextField(title, text: $text, prompt: prompt.map { Text($0) }).font(.code())
                } else {
                    SecureField(title, text: $text, prompt: prompt.map { Text($0) })
                }
            }
            .textContentType(purpose.contentType)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .submitLabel(.go)
            .onSubmit(onSubmit)
            // The prompt is a placeholder; VoiceOver reads the field by name.
            .accessibilityLabel(title)

            Button {
                revealed.toggle()
            } label: {
                // Grows with Dynamic Type instead of spilling over the field.
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 32, minHeight: 32)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .disabled(captured)
            .accessibilityLabel(revealed ? "Hide \(title)" : "Show \(title)")
        }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = false } }
        .onChange(of: captured) { _, now in if now { revealed = false } }
    }
}

/// A multiline secret (a secure note, an SSH private key, a recovery phrase):
/// masked until revealed, and only editable while revealed.
struct SecretEditor: View {
    let title: String
    @Binding var text: String
    @State private var revealed = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isSceneCaptured) private var isCaptured
    private var captured: Bool { SceneCapture.hides(isCaptured) }

    /// `startsRevealed` for a value the user is about to type (a new item's
    /// note), so the editor doesn't need a Reveal first.
    init(title: String, text: Binding<String>, startsRevealed: Bool = false) {
        self.title = title
        _text = text
        _revealed = State(initialValue: startsRevealed)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                Button(revealed ? "Hide" : "Reveal") { revealed.toggle() }
                    .font(.subheadline)
                    .buttonStyle(.borderless)
                    .disabled(captured)
            }
            if captured {
                CaptureNotice()
            } else if revealed {
                TextField(title, text: $text, axis: .vertical)
                    .font(.code(.footnote))
                    .lineLimit(3...14)
                    .textContentType(nil)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityLabel(title)
            } else {
                Text(Self.masked(text))
                    .font(.code(.footnote))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(text.isEmpty ? "Empty" : "Hidden")
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase != .active { revealed = false } }
        .onChange(of: captured) { _, now in if now { revealed = false } }
    }

    nonisolated static func masked(_ text: String) -> String {
        guard !text.isEmpty else { return "Empty" }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).count
        return String(repeating: "•", count: 12) + (lines > 1 ? "  ·  \(lines) lines" : "")
    }
}

/// A word grid for a 24-word recovery kit: numbered and tabular, for a
/// `List` row. Not selectable, and never copied: the words go on paper, not
/// the clipboard.
struct RecoveryWordsGrid: View {
    let words: [String]

    var body: some View {
        grid.hiddenWhileCaptured()
    }

    private var grid: some View {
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
        .padding(.vertical, 6)
    }
}

// MARK: - Countdowns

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

/// A ring that drains as a code's time runs out.
struct CountdownRing: View {
    let progress: Double
    var lineWidth: CGFloat = 2.5

    var body: some View {
        ZStack {
            Circle().stroke(.quaternary, lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: max(0, min(1, progress)))
                .stroke(progress < 0.2 ? AnyShapeStyle(.orange) : AnyShapeStyle(.tint), style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                .rotationEffect(.degrees(-90))
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Vaults

/// Switches the selected vault, for a toolbar's leading edge when there's
/// more than one. The screen's title or subtitle names the vault shown, so
/// the button is an icon.
struct VaultMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Menu {
            Picker("Vault", selection: Binding(
                get: { model.selectedVault?.id },
                set: { model.selectedVaultId = $0 }
            )) {
                ForEach(model.vaults) { vault in
                    Text(vault.name).tag(Optional(vault.id))
                }
            }
        } label: {
            Label("Vaults", systemImage: "rectangle.stack")
        }
    }
}

// MARK: - Sheets

/// Counts a sheet's time on screen in `AppModel.openSheets`, so the root's
/// pairing sheet and alert wait until it has fully closed. On iPad every
/// such sheet is a form sheet, centered, not a full page. With
/// `yieldsToLinks`, it also closes when a `dbjoin1:` link arrives (unless
/// `busy`), so the pairing check isn't stuck behind it. `opensItself` marks
/// the model's `autoSheet`: appearing confirms it's really up.
struct TrackedSheet: ViewModifier {
    var yieldsToLinks = true
    var busy = false
    var opensItself = false
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    func body(content: Content) -> some View {
        content
            .presentationSizing(.form)
            .onAppear { model.sheetAppeared(opensItself: opensItself) }
            .onDisappear { model.sheetDisappeared(opensItself: opensItself) }
            .onChange(of: model.pairingLink?.id) { _, id in
                if yieldsToLinks, !busy, id != nil { dismiss() }
            }
    }
}

extension View {
    func trackedSheet(yieldsToLinks: Bool = true, busy: Bool = false, opensItself: Bool = false) -> some View {
        modifier(TrackedSheet(yieldsToLinks: yieldsToLinks, busy: busy, opensItself: opensItself))
    }
}

/// The app's one transient confirmation ("Password copied"): a floating
/// Liquid Glass capsule at the bottom of the screen, above the tab bar and
/// its accessory, where it never covers a title or a toolbar button.
struct ToastView: View {
    let toast: Toast

    var body: some View {
        GlassEffectContainer {
            Label(toast.message, systemImage: toast.symbol)
                .font(.subheadline.weight(.medium))
                .lineLimit(2)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .glassEffect(.regular, in: .capsule)
        }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isStaticText)
    }
}

extension View {
    /// Shows `AppModel.toast` along this view's bottom edge, inside its safe
    /// area: on a tab's root, that's just above the tab bar. The root view
    /// plays the toast's haptic once, wherever it shows.
    func toastHost() -> some View {
        modifier(ToastHost())
    }
}

private struct ToastHost: ViewModifier {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content.overlay(alignment: .bottom) {
            if let toast = model.toast {
                ToastView(toast: toast)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 12)
                    // Never in the way of what's under it.
                    .allowsHitTesting(false)
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                    .id(toast.id)
            }
        }
        .animation(reduceMotion ? .easeOut(duration: 0.15) : .snappy, value: model.toast)
    }
}

extension Toast {
    /// A problem ("No website") warns; a copy or a finished change succeeds.
    var feedback: SensoryFeedback {
        symbol.hasPrefix("exclamationmark") ? .warning : .success
    }
}

// MARK: - Screen capture

/// Whether secrets step aside: the scene's `isSceneCaptured`, or, in debug
/// builds, `-demoCaptured 1` for screenshots of what a recording shows.
/// (Setting the environment value at the root doesn't stick: UIKit derives
/// it again from each hosting controller's traits.)
enum SceneCapture {
    static func hides(_ captured: Bool) -> Bool {
        #if DEBUG
        captured || UserDefaults.standard.bool(forKey: "demoCaptured")
        #else
        captured
        #endif
    }
}

/// How a secret steps aside while the screen is recorded or mirrored.
enum CaptureCover {
    /// The value's place in its row shows a one-line notice instead.
    case inline
    /// A whole screen's content goes blank under a centered notice; it stays
    /// laid out (and its timers keep running), just not drawn.
    case block
}

extension View {
    /// Hides a revealed secret, a one-time code, a recovery kit or a request
    /// to approve while the scene is captured (recorded, mirrored, AirPlayed),
    /// behind a notice that says why.
    func hiddenWhileCaptured(_ cover: CaptureCover = .inline) -> some View {
        modifier(CaptureCurtain(cover: cover))
    }
}

private struct CaptureCurtain: ViewModifier {
    let cover: CaptureCover
    @Environment(\.isSceneCaptured) private var isCaptured
    private var captured: Bool { SceneCapture.hides(isCaptured) }

    func body(content: Content) -> some View {
        switch cover {
        case .inline:
            if captured { CaptureNotice() } else { content }
        case .block:
            content
                .opacity(captured ? 0 : 1)
                .allowsHitTesting(!captured)
                .accessibilityHidden(captured)
                .overlay {
                    if captured {
                        ContentUnavailableView(CaptureNotice.message, systemImage: CaptureNotice.symbol)
                    }
                }
        }
    }
}

/// The notice in a secret's place while the screen is captured: plain text
/// in the value's place (the row already has its own eye button).
struct CaptureNotice: View {
    static let message: LocalizedStringResource = "Hidden while recording or mirroring"
    static let symbol = "eye.slash"

    var body: some View {
        Text(Self.message)
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

extension MobileVaultInfo: Identifiable {}
extension MobileItemSummary: Identifiable {}
extension MobilePendingApproval: Identifiable {
    public var id: String { reqId }
}
extension MobileDeviceInfo: Identifiable {}