import SwiftUI
import UIKit

// Deadbolt's prominent buttons, for the app and the AutoFill extension (both
// compile ios/Shared). Every prominent button goes through here: the system
// keeps a `.glassProminent` label white whatever the tint, and the
// monochrome tint is near-white in dark mode.

extension View {
    /// A prominent Liquid Glass button that keeps its own size: an empty
    /// state's action, a locked screen's Face ID button.
    func prominentAction() -> some View {
        buttonStyle(ProminentActionStyle())
    }

    /// The one prominent action of a full-screen step: a large Liquid Glass
    /// capsule across the width.
    func primaryAction() -> some View {
        prominentAction()
            .controlSize(.large)
            .buttonSizing(.flexible)
    }
}

/// `.glassProminent` with its tint and its label's color set together, so
/// they never disagree: near-black under white in light mode, near-white
/// under black in dark.
struct ProminentActionStyle: PrimitiveButtonStyle {
    /// The app's AccentColor; the extension has no asset catalog.
    static let tint = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF5 / 255, green: 0xF5 / 255, blue: 0xF7 / 255, alpha: 1)
            : UIColor(red: 0x0A / 255, green: 0x0A / 255, blue: 0x0A / 255, alpha: 1)
    })
    static let label = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? .black : .white })

    func makeBody(configuration: Configuration) -> some View {
        Button(role: configuration.role, action: configuration.trigger) {
            configuration.label
                .foregroundStyle(Self.label)
                // A busy label's spinner reads on the tint too.
                .tint(Self.label)
        }
        .buttonStyle(.glassProminent)
        .tint(Self.tint)
    }
}