import SwiftUI
import UIKit

/// Deadbolt's brand, shared with the AutoFill extension. The app is drawn
/// with the system's own materials, colors and Liquid Glass; the mark is
/// monochrome white on a near-black tile.
enum Brand {
    /// The mark's tile and the privacy curtain, in both appearances.
    static let ink = UIColor(red: 0x09 / 255, green: 0x09 / 255, blue: 0x09 / 255, alpha: 1)
}

extension Font {
    /// Tabular SF Mono for codes, fingerprints, recovery words and passwords.
    static func code(_ style: Font.TextStyle = .body, weight: Font.Weight = .regular) -> Font {
        .system(style, design: .monospaced).weight(weight).monospacedDigit()
    }
}

// MARK: - Kind tiles and the mark

/// The SF Symbol for each built-in item kind.
enum ItemKind {
    static func symbol(_ kind: String) -> String {
        switch kind {
        case "login": "key.horizontal.fill"
        case "card": "creditcard.fill"
        case "note": "note.text"
        case "ssh": "terminal.fill"
        case "identity": "person.text.rectangle.fill"
        case "passkey": "person.badge.key.fill"
        case "api": "curlybraces"
        case "database": "cylinder.split.1x2.fill"
        case "server": "server.rack"
        case "wifi": "wifi"
        case "license": "doc.badge.gearshape.fill"
        case "bank": "building.columns.fill"
        case "document": "doc.fill"
        case "passport": "globe"
        case "driver-license": "car.fill"
        case "membership": "person.crop.square.fill"
        case "crypto": "bitcoinsign.circle.fill"
        case "id-document": "person.text.rectangle.fill"
        default: "square.dashed"
        }
    }
}

/// An item's icon, the way Settings and Passwords draw theirs: a continuous
/// rounded square in a system color with a white glyph. Logins and passkeys
/// show their title's initial, tinted from the title, as a stand-in for the
/// site's own mark; every other kind shows its symbol on gray.
struct KindTile: View {
    let kind: String
    let title: String
    var size: CGFloat = 32

    var body: some View {
        let monogram = (kind == "login" || kind == "passkey") ? Self.initial(of: title) : nil
        RoundedRectangle(cornerRadius: size * 0.25, style: .continuous)
            .fill(monogram == nil ? AnyShapeStyle(Color(.systemGray)) : AnyShapeStyle(tint.gradient))
            .frame(width: size, height: size)
            .overlay {
                if let monogram {
                    Text(monogram)
                        .font(.system(size: size * 0.5, weight: .semibold, design: .rounded))
                } else {
                    Image(systemName: ItemKind.symbol(kind))
                        .font(.system(size: size * 0.48, weight: .medium))
                }
            }
            .foregroundStyle(.white)
            .accessibilityHidden(true)
    }

    private var tint: Color {
        let colors: [Color] = [.blue, .green, .orange, .pink, .purple, .teal, .indigo, .red, .mint, .cyan]
        let hash = title.unicodeScalars.reduce(UInt32(5381)) { ($0 &* 33) &+ $1.value }
        return colors[Int(hash % UInt32(colors.count))]
    }

    static func initial(of title: String) -> String? {
        let cleaned = title
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "www.", with: "")
        return cleaned.first { $0.isLetter || $0.isNumber }.map { String($0).uppercased() }
    }
}

/// The Deadbolt mark: the monochrome white mark on a near-black tile, drawn in
/// code so the curtain, lock screen and extension need no image assets.
struct DeadboltMark: View {
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(Color(uiColor: Brand.ink))
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.09), lineWidth: 1)
            Keyhole()
                .fill(.white, style: FillStyle(eoFill: true))
                .frame(width: size, height: size)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// The Deadbolt mark from `assets/Deadbolt.icon/Assets/mark.svg` (1024-unit viewBox).
struct Keyhole: Shape {
    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 1024
        let ox = rect.midX - 512 * s
        let oy = rect.midY - 512 * s
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: ox + x * s, y: oy + y * s)
        }
        var path = Path()
        path.move(to: pt(445.33, 562.49))
        path.addCurve(to: pt(429.47, 527.41), control1: pt(449.21, 548.5), control2: pt(442.53, 533.74))
        path.addCurve(to: pt(327.5, 314.72), control1: pt(350.07, 488.95), control2: pt(307.77, 400.72))
        path.addCurve(to: pt(512, 167.77), control1: pt(347.24, 228.73), control2: pt(423.77, 167.77))
        path.addCurve(to: pt(696.5, 314.72), control1: pt(600.23, 167.77), control2: pt(676.76, 228.73))
        path.addCurve(to: pt(594.53, 527.41), control1: pt(716.23, 400.72), control2: pt(673.93, 488.95))
        path.addCurve(to: pt(578.67, 562.49), control1: pt(581.47, 533.74), control2: pt(574.79, 548.5))
        path.addLine(to: pt(644.24, 799.27))
        path.addCurve(to: pt(610.36, 843.81), control1: pt(650.44, 821.67), control2: pt(633.6, 843.81))
        path.addLine(to: pt(413.64, 843.81))
        path.addCurve(to: pt(379.76, 799.27), control1: pt(390.4, 843.81), control2: pt(373.56, 821.67))
        path.closeSubpath()
        for dx: CGFloat in [0, 154.46] {
            path.move(to: pt(dx + 400.26, 344.89))
            path.addLine(to: pt(dx + 469.27, 344.89))
            path.addCurve(to: pt(dx + 488.97, 370.64), control1: pt(dx + 483.53, 344.89), control2: pt(dx + 493.01, 355.32))
            path.addCurve(to: pt(dx + 434.77, 422.12), control1: pt(dx + 480.85, 401.49), control2: pt(dx + 459.14, 422.12))
            path.addCurve(to: pt(dx + 380.56, 370.64), control1: pt(dx + 410.41, 422.12), control2: pt(dx + 388.69, 401.49))
            path.addCurve(to: pt(dx + 400.26, 344.89), control1: pt(dx + 376.53, 355.32), control2: pt(dx + 386.01, 344.89))
            path.closeSubpath()
        }
        return path
    }
}