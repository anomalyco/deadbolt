import SwiftUI

extension View {
    /// A full-screen `Form` or `List` step kept to a readable column on a
    /// wide screen (iPad), centered. Compact widths keep the system margins.
    func readableWidth(_ maxWidth: CGFloat = 640) -> some View {
        modifier(ReadableWidth(maxWidth: maxWidth))
    }

    /// A full-screen step's actions, in a bar at the bottom: one
    /// `primaryAction()` and, at most, a quiet fallback under it. The scroll
    /// view under them ends in the hard scroll edge effect, so what scrolls
    /// beneath the bar never reads through or between its buttons.
    func stepActions<Actions: View>(@ViewBuilder _ actions: () -> Actions) -> some View {
        scrollEdgeEffectStyle(.hard, for: .bottom)
        .safeAreaBar(edge: .bottom) {
            VStack(spacing: 10) { actions() }
                .frame(maxWidth: 480)
                .padding(.horizontal, 20)
                .padding(.top, 12)
                .padding(.bottom, 8)
                .frame(maxWidth: .infinity)
        }
    }
}

private struct ReadableWidth: ViewModifier {
    let maxWidth: CGFloat
    @State private var width: CGFloat = 0

    func body(content: Content) -> some View {
        Group {
            if width > maxWidth + 80 {
                content.contentMargins(.horizontal, (width - maxWidth) / 2, for: .scrollContent)
            } else {
                content
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }
}

/// A quiet text button under a step's `primaryAction()`: the fallback
/// ("Use passphrase"), never a second main action.
struct FallbackButton: View {
    let title: LocalizedStringKey
    let action: () -> Void

    init(_ title: LocalizedStringKey, action: @escaping () -> Void) {
        self.title = title
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.medium))
                .frame(minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
    }
}

/// A `dbjoin1:` invite waits for setup or unlock, which the user can drop.
struct PendingPairingNote: View {
    let message: LocalizedStringKey
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "qrcode")
                .accessibilityHidden(true)
            Text(message)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            Button("Forget code", systemImage: "xmark") { model.endPairing() }
                .labelStyle(.iconOnly)
                .fontWeight(.semibold)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(Rectangle())
                .buttonStyle(.borderless)
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
    }
}

/// The core's messages are lowercase fragments ("a code has 4 words, like
/// violin-garden-tiger-lamp"); shown on their own they read as sentences.
enum Sentence {
    static func of(_ message: String) -> String {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first else { return message }
        let capitalized = first.uppercased() + trimmed.dropFirst()
        return ".!?".contains(capitalized.last ?? ".") ? capitalized : capitalized + "."
    }

    static func of(_ error: Error) -> String { of(ErrorText.describe(error)) }
}

/// What this device is called in copy: "iPhone" or "iPad".
@MainActor
enum ThisDevice {
    static var kind: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }
}

/// A call that can block for minutes (a pairing wait, a join) runs on a GCD
/// thread, so it never holds one of Swift's few cooperative threads that
/// long.
enum LongCall {
    nonisolated static func run<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try work() })
            }
        }
    }
}

/// New vault… and Join a vault…, from the vault switcher on any tab.
enum VaultSheet: String, Identifiable {
    case create, join
    var id: String { rawValue }
}

/// The screens a vault can arrive through, for demo routes and pushes.
enum VaultFlow: Hashable, Identifiable {
    case join(code: String)
    case scan
    case pairingDemo
    case newVault
    case recover

    var id: Self { self }

    @MainActor @ViewBuilder var screen: some View {
        switch self {
        case let .join(code): JoinVaultView(initialCode: code)
        case .scan: JoinVaultView(startsScanning: true)
        case .pairingDemo: JoinVaultView()
        case .newVault: NewVaultView()
        case .recover: RecoverVaultView()
        }
    }

    #if DEBUG
    /// The demo route for these screens, taken once: `join[:code]`, `scan`,
    /// `pairing` (Join a vault holding a made-up Mac invite, as if scanned),
    /// `new-vault`, `recover`.
    @MainActor static func demoRoute() -> VaultFlow? {
        if Demo.takes("join") { return .join(code: Demo.routeArgument ?? "") }
        if Demo.takes("scan") { return .scan }
        if Demo.takes("pairing") { return .pairingDemo }
        if Demo.takes("new-vault") { return .newVault }
        if Demo.takes("recover") { return .recover }
        return nil
    }
    #endif
}