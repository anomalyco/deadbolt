import SwiftUI
import UIKit

/// Deadbolt's palette: near-black slate surfaces, hairlines instead of boxes,
/// and one accent, the brand's keyhole red. Every color resolves for both
/// dark and light mode.
enum Theme {
    static let accent = dynamic(dark: 0xFF3B30, light: 0xD91E18)
    static let brandRed = Color(uiColor: UIColor(hex: 0xFF2A2A))
    static let background = dynamic(dark: 0x0B0D10, light: 0xF5F6F8)
    static let surface = dynamic(dark: 0x14171C, light: 0xFFFFFF)
    static let raised = dynamic(dark: 0x1C2027, light: 0xECEEF2)
    static let hairline = dynamic(dark: 0xFFFFFF, light: 0x000000, darkAlpha: 0.08, lightAlpha: 0.09)
    static let quoteFill = dynamic(dark: 0x1A1712, light: 0xFBF6EA)
    static let quoteEdge = dynamic(dark: 0xC9A453, light: 0xA67C1A)
    static let danger = Color(uiColor: .systemRed)
    static let warning = dynamic(dark: 0xE5B566, light: 0xA66B00)

    static let cornerRadius: CGFloat = 14
    static let spacing: CGFloat = 16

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
                .foregroundStyle(selected ? Color.white : Color.primary)
                .background(selected ? Theme.accent : Theme.raised, in: Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

// MARK: - Kind tiles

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

// MARK: - TOTP

/// A thin countdown ring that drains as a code's period runs out.
struct CountdownRing: View {
    /// Fraction of the period left, 0...1.
    let progress: Double
    var lineWidth: CGFloat = 2.5

    var body: some View {
        ZStack {
            Circle().stroke(Theme.hairline, lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: max(0, min(1, progress)))
                .stroke(progress < 0.2 ? Theme.accent : Color.primary.opacity(0.7), style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                .rotationEffect(.degrees(-90))
        }
        .accessibilityHidden(true)
    }
}

enum TotpFormat {
    /// "123456" → "123 456"; "12345678" → "1234 5678".
    static func grouped(_ code: String) -> String {
        guard code.count == 6 || code.count == 8 else { return code }
        let size = code.count / 2
        var out = ""
        for (index, char) in code.enumerated() {
            if index > 0, index % size == 0 { out.append(" ") }
            out.append(char)
        }
        return out
    }
}

// MARK: - Privacy curtain

/// Covers the whole window whenever the scene is not active, so the app
/// switcher's snapshot never shows a title, secret, code or approval.
struct PrivacyCurtainView: View {
    var body: some View {
        ZStack {
            Color(uiColor: UIColor(hex: 0x0B0D10)).ignoresSafeArea()
            VStack(spacing: 14) {
                DeadboltMark(size: 56)
                Text("Deadbolt")
                    .font(.headline)
                    .foregroundStyle(.white.opacity(0.85))
            }
        }
        .environment(\.colorScheme, .dark)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Deadbolt is hidden")
    }
}

/// The Deadbolt mark: the brand's red keyhole on a slate tile, drawn in code
/// so the curtain, lock screen and extension need no image assets.
struct DeadboltMark: View {
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(LinearGradient(
                    colors: [Color(uiColor: UIColor(hex: 0x1A1F27)), Color(uiColor: UIColor(hex: 0x0B0D10))],
                    startPoint: .top, endPoint: .bottom
                ))
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.09), lineWidth: 1)
            Keyhole()
                .fill(Theme.brandRed)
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
