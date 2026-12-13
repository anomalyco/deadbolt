import SwiftUI
import UIKit

/// Deadbolt's brand, shared with the AutoFill extension. The app is drawn
/// with the system's own materials, colors and Liquid Glass; the only brand
/// colors are the mark's near-black tile and its one red, which is also the
/// system's destructive red everywhere else.
enum Brand {
    /// The mark's tile and the privacy curtain, in both appearances.
    static let ink = UIColor(red: 0x09 / 255, green: 0x09 / 255, blue: 0x09 / 255, alpha: 1)
    /// The keyhole.
    static let red = Color(red: 1, green: 0x2A / 255, blue: 0x2A / 255)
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

/// The Deadbolt mark: the brand's red keyhole on a near-black tile, drawn in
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
                .fill(Brand.red)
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