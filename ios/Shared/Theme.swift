import SwiftUI
import UIKit

/// Deadbolt's palette, shared with the AutoFill extension: near-black slate
/// surfaces, hairlines instead of boxes, monochrome actions, and one red, the
/// keyhole's, kept for the mark and for destructive actions and errors. Every
/// color resolves for both dark and light mode.
enum Theme {
    /// Primary actions, selection and toggles: white on dark, near-black on light.
    static let accent = dynamic(dark: 0xF5F5F7, light: 0x0A0A0A)
    /// Text and spinners on an `accent` fill.
    static let onAccent = dynamic(dark: 0x0A0A0A, light: 0xFFFFFF)
    /// The one red: the keyhole mark, Deny, Delete and errors.
    static let red = Color(uiColor: UIColor(hex: 0xFF2A2A))
    /// The mark's tile and the privacy curtain, in both modes.
    static let ink = UIColor(hex: 0x090909)
    static let background = dynamic(dark: 0x0B0D10, light: 0xF5F6F8)
    static let surface = dynamic(dark: 0x14171C, light: 0xFFFFFF)
    static let raised = dynamic(dark: 0x1C2027, light: 0xECEEF2)
    static let hairline = dynamic(dark: 0xFFFFFF, light: 0x000000, darkAlpha: 0.08, lightAlpha: 0.09)
    static let quoteFill = dynamic(dark: 0x1A1712, light: 0xFBF6EA)
    static let quoteEdge = dynamic(dark: 0xC9A453, light: 0xA67C1A)
    static let warning = dynamic(dark: 0xE5B566, light: 0xA66B00)

    static let cornerRadius: CGFloat = 14

    static func dynamic(
        dark: UInt32, light: UInt32, darkAlpha: CGFloat = 1, lightAlpha: CGFloat = 1
    ) -> Color {
        Color(uiColor: UIColor { traits in
            traits.userInterfaceStyle == .light
                ? UIColor(hex: light, alpha: lightAlpha)
                : UIColor(hex: dark, alpha: darkAlpha)
        })
    }
}

extension UIColor {
    convenience init(hex: UInt32, alpha: CGFloat = 1) {
        self.init(
            red: CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255,
            alpha: alpha
        )
    }
}

/// The one filled button on a screen, in the app and the extension:
/// monochrome, so it never reads like the red of Deny or Delete.
struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 50)
            .foregroundStyle(Theme.onAccent.opacity(isEnabled ? 1 : 0.55))
            .tint(Theme.onAccent)
            .background(
                Theme.accent.opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.3),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
    }
}
// MARK: - Kind tiles and the mark

/// The SF Symbol and display name for each built-in item kind.
enum ItemKind {
    static func symbol(_ kind: String) -> String {
        switch kind {
        case "login": "key.horizontal"
        case "card": "creditcard"
        case "note": "note.text"
        case "ssh": "terminal"
        case "identity": "person.text.rectangle"
        case "passkey": "person.badge.key"
        case "api": "curlybraces"
        case "database": "cylinder.split.1x2"
        case "server": "server.rack"
        case "wifi": "wifi"
        case "license": "doc.badge.gearshape"
        case "bank": "building.columns"
        case "document": "doc"
        case "passport": "globe"
        case "driver-license": "car"
        case "membership": "person.crop.square"
        case "crypto": "bitcoinsign.circle"
        case "id-document": "person.text.rectangle"
        default: "square.dashed"
        }
    }
}

/// A rounded tile: a monogram tinted from the title for logins and passkeys
/// (a stand-in brand mark), the kind's symbol for everything else.
struct KindTile: View {
    let kind: String
    let title: String
    var size: CGFloat = 36

    var body: some View {
        let monogram = kind == "login" || kind == "passkey"
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(monogram ? tint.opacity(0.18) : Theme.raised)
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .strokeBorder(Theme.hairline, lineWidth: 1)
            if monogram, let letter = Self.initial(of: title) {
                Text(letter)
                    .font(.system(size: size * 0.44, weight: .semibold, design: .rounded))
                    .foregroundStyle(tint)
            } else {
                Image(systemName: ItemKind.symbol(kind))
                    .font(.system(size: size * 0.42, weight: .medium))
                    .foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private var tint: Color {
        let hues: [UInt32] = [0x6FD3B5, 0x7AA7FF, 0xE58FB0, 0xE5B566, 0xA58BF0, 0x6CC6E8, 0xF08C6C]
        let hash = title.unicodeScalars.reduce(UInt32(5381)) { ($0 &* 33) &+ $1.value }
        return Color(uiColor: UIColor(hex: hues[Int(hash % UInt32(hues.count))]))
    }

    static func initial(of title: String) -> String? {
        let cleaned = title
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "www.", with: "")
        return cleaned.first { $0.isLetter || $0.isNumber }.map { String($0).uppercased() }
    }
}

/// The Deadbolt mark: the brand's red keyhole on a near-black tile, drawn in
/// code so the curtain, lock screen and extension need no image assets.
struct DeadboltMark: View {
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(Color(uiColor: Theme.ink))
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.09), lineWidth: 1)
            Keyhole()
                .fill(Theme.red)
                .frame(width: size * 0.32, height: size * 0.55)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// A keyhole: a circle over a tapered stem, the same proportions as the app icon.
struct Keyhole: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let radius = rect.width / 2
        path.addEllipse(in: CGRect(x: rect.minX, y: rect.minY, width: rect.width, height: rect.width))
        let neck = rect.minY + radius * 1.6
        path.move(to: CGPoint(x: rect.midX - rect.width * 0.19, y: neck))
        path.addLine(to: CGPoint(x: rect.midX + rect.width * 0.19, y: neck))
        path.addLine(to: CGPoint(x: rect.maxX - rect.width * 0.12, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + rect.width * 0.12, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}
