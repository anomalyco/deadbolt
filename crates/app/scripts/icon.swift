// Headless icon fallback for bundle.sh when Xcode 26's actool and Icon Composer's
// ictool are both missing: Deadbolt.icon (Obsidian, Soft Flare) drawn flat with
// AppKit on the macOS icon grid (an 824 pt squircle in a 1024 pt canvas).
import AppKit

/// `crates/app/assets/Deadbolt.icon/Assets/mark.svg`: Soft Flare, dark cut (eyes 1.20x),
/// on a 1024 canvas the tile fills.
let mark = "M443.62 604.1C447.2 586.34 438.59 572.58 422.24 564.78C334.21 522.84 286.98 425.52 308.48 330.41C329.99 235.3 414.49 167.77 512 167.77C609.51 167.77 694.01 235.3 715.52 330.41C737.02 425.52 689.78 522.84 601.76 564.78C585.41 572.58 576.8 586.34 580.38 604.1L633.89 802.5C639.65 825.26 624.44 843.81 600.98 843.81H423.02C399.56 843.81 384.35 825.26 390.11 802.5L443.62 604.1ZM390.24 357.57H466.83C482.66 357.57 493.18 369.34 488.7 386.62C479.69 421.43 455.59 444.71 428.54 444.71C401.5 444.71 377.39 421.43 368.37 386.62C363.9 369.34 374.42 357.57 390.24 357.57ZM557.17 357.57H633.75C649.58 357.57 660.1 369.34 655.63 386.62C646.61 421.43 622.51 444.71 595.46 444.71C568.41 444.71 544.31 421.43 535.29 386.62C530.82 369.34 541.34 357.57 557.17 357.57Z"

/// Absolute M/L/H/V/C/Z path data, y down, as a bezier path in a y-up canvas `height` tall.
func path(_ data: String, height: CGFloat) -> NSBezierPath {
    let tokens = data.split(whereSeparator: { $0 == " " || $0 == "," }).flatMap { word -> [String] in
        var out: [String] = [], number = ""
        for ch in word {
            if ch.isLetter { if !number.isEmpty { out.append(number); number = "" }; out.append(String(ch)) }
            else { number.append(ch) }
        }
        if !number.isEmpty { out.append(number) }
        return out
    }
    let p = NSBezierPath()
    var i = 0, cmd = "M", last = NSPoint.zero
    func num() -> CGFloat { defer { i += 1 }; return CGFloat(Double(tokens[i])!) }
    func pt() -> NSPoint { let x = num(); return NSPoint(x: x, y: height - num()) }
    while i < tokens.count {
        if Double(tokens[i]) == nil { cmd = tokens[i]; i += 1; if cmd == "Z" { p.close() }; continue }
        switch cmd {
        case "M": last = pt(); p.move(to: last); cmd = "L"
        case "L": last = pt(); p.line(to: last)
        case "H": last = NSPoint(x: num(), y: last.y); p.line(to: last)
        case "V": last = NSPoint(x: last.x, y: height - num()); p.line(to: last)
        case "C": let a = pt(), b = pt(); last = pt(); p.curve(to: last, controlPoint1: a, controlPoint2: b)
        default: fatalError("unsupported path command \(cmd)")
        }
    }
    p.windingRule = .evenOdd
    return p
}

/// Apple's continuous-corner rounded rect.
func squircle(_ r: NSRect, radius c: CGFloat) -> NSBezierPath {
    let (x, y, w, h) = (r.minX, r.minY, r.width, r.height)
    let k: [CGFloat] = [1.52866483, 1.08849299, 0.86840694, 0.63149399, 0.07491100, 0.37282383, 0.16905899].map { $0 * c }
    let p = NSBezierPath()
    func P(_ px: CGFloat, _ py: CGFloat) -> NSPoint { NSPoint(x: x + px, y: y + py) }
    // Corners as (origin, x direction, y direction), counter-clockwise from bottom right.
    let corners: [(NSPoint, CGFloat, CGFloat)] = [(P(w, 0), -1, 1), (P(w, h), -1, -1), (P(0, h), 1, -1), (P(0, 0), 1, 1)]
    for (n, (o, sx, sy)) in corners.enumerated() {
        let along = n % 2 == 0
        func Q(_ a: CGFloat, _ b: CGFloat) -> NSPoint {
            along ? NSPoint(x: o.x + sx * a, y: o.y + sy * b) : NSPoint(x: o.x + sx * b, y: o.y + sy * a)
        }
        if n == 0 { p.move(to: Q(k[0], 0)) } else { p.line(to: Q(k[0], 0)) }
        p.curve(to: Q(k[3], k[4]), controlPoint1: Q(k[1], 0), controlPoint2: Q(k[2], 0))
        p.curve(to: Q(k[4], k[3]), controlPoint1: Q(k[5], k[6]), controlPoint2: Q(k[6], k[5]))
        p.curve(to: Q(0, k[0]), controlPoint1: Q(0, k[2]), controlPoint2: Q(0, k[1]))
    }
    p.close()
    return p
}

let size = 1024
let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
let tileRect = NSRect(x: 100, y: 100, width: 824, height: 824)
let tile = squircle(tileRect, radius: 185)

// The tile's drop shadow, then its smoked obsidian fill and a thin lit rim.
NSGraphicsContext.saveGraphicsState()
let lift = NSShadow()
lift.shadowColor = NSColor(white: 0, alpha: 0.35)
lift.shadowOffset = NSSize(width: 0, height: -10)
lift.shadowBlurRadius = 24
lift.set()
NSColor.black.setFill()
tile.fill()
NSGraphicsContext.restoreGraphicsState()
NSGradient(starting: NSColor(srgbRed: 0.1686, green: 0.1725, blue: 0.1922, alpha: 1),
    ending: NSColor(srgbRed: 0.0431, green: 0.0471, blue: 0.0549, alpha: 1))!.draw(in: tile, angle: -90)
let rim = squircle(tileRect.insetBy(dx: 2, dy: 2), radius: 183)
rim.lineWidth = 4
NSColor(white: 1, alpha: 0.12).setStroke()
rim.stroke()

// Soft Flare, scaled from the 1024 layer into the tile, with a soft neutral shadow.
let flare = path(mark, height: 1024)
let place = AffineTransform(translationByX: tileRect.minX, byY: tileRect.minY)
var scale = AffineTransform(scale: tileRect.width / 1024)
scale.append(place)
flare.transform(using: scale)
NSGraphicsContext.saveGraphicsState()
let glow = NSShadow()
glow.shadowColor = NSColor(white: 0, alpha: 0.45)
glow.shadowOffset = NSSize(width: 0, height: -10)
glow.shadowBlurRadius = 14
glow.set()
NSColor.white.setFill()
flare.fill()
NSGraphicsContext.restoreGraphicsState()
NSGradient(starting: .white, ending: NSColor(srgbRed: 0.894, green: 0.898, blue: 0.914, alpha: 1))!.draw(in: flare, angle: -90)

NSGraphicsContext.restoreGraphicsState()
try bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
