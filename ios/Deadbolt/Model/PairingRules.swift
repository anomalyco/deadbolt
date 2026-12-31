import Foundation

/// A `dbjoin1:` invite that arrived as a link (the Camera app, a pasted URL)
/// and waits, in memory only, until the user has unlocked and taps Join.
struct PairingLink: Identifiable, Equatable, Sendable {
    let id: UUID
    let payload: String

    init(payload: String, id: UUID = UUID()) {
        self.payload = payload
        self.id = id
    }

    static let scheme = "dbjoin1"
    /// The core's `MAX_QR_PAYLOAD_BYTES`: far above any QR code's capacity
    /// (2,953 bytes at most), far below anything that could hurt to hold.
    static let maxLength = 8 * 1024

    /// The `dbjoin1:` payload in a link, or nil for any other scheme or a
    /// malformed body. Never logs or stores the link: it carries the
    /// invite's key.
    static func payload(from url: URL) -> String? {
        guard url.scheme?.lowercased() == scheme else { return nil }
        return normalize(url.absoluteString)
    }

    /// A scanned, pasted or linked invite as the core expects it: `dbjoin1:`
    /// (lowercase) and a non-empty base64url body, nothing else.
    /// Oversized input is refused before anything is copied.
    static func normalize(_ raw: String) -> String? {
        guard raw.utf8.count <= maxLength else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.firstIndex(of: ":"),
              trimmed[..<colon].lowercased() == scheme
        else { return nil }
        let body = trimmed[trimmed.index(after: colon)...]
        guard !body.isEmpty, body.unicodeScalars.allSatisfy(isBase64URL) else { return nil }
        return "\(scheme):\(body)"
    }

    private static func isBase64URL(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "A"..."Z", "a"..."z", "0"..."9", "-", "_": true
        default: false
        }
    }

    /// Whether the invite says to fetch over the local network (`lan-http`)
    /// or a remote store (`remote`), read without the core so a failed fetch can
    /// still say why. Nil when the payload doesn't decode or names another
    /// transport; the core stays the judge of everything else. The decoded bytes
    /// hold the invite's key, so they're wiped before returning.
    static func isLocalNetwork(_ payload: String) -> Bool? {
        guard let body = normalize(payload)?.dropFirst(scheme.count + 1) else { return nil }
        var base64 = body.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard var data = Data(base64Encoded: base64) else { return nil }
        defer { data.resetBytes(in: 0..<data.count) }
        guard let wire = try? JSONDecoder().decode(Wire.self, from: data) else { return nil }
        switch wire.t.mode {
        case "lan-http": return true
        case "remote": return false
        default: return nil
        }
    }

    private struct Wire: Decodable {
        struct Transport: Decodable { let mode: String }
        let t: Transport
    }
}

/// What a scanned or typed join code is: another device's four words
/// (`deadbolt/pair/4`, joined over iroh) or a desktop's `dbjoin1:` QR invite.
enum JoinCode: Equatable {
    case words(String)
    case invite(String)

    static let wordCount = 4

    /// Any scanned or typed text: an invite, or four words separated by
    /// spaces or hyphens, in any case. Nil for anything else.
    static func parse(_ raw: String) -> JoinCode? {
        if let invite = PairingLink.normalize(raw) { return .invite(invite) }
        guard raw.utf8.count <= 256 else { return nil }
        let words = raw.lowercased()
            .split { $0.isWhitespace || $0 == "-" }
            .map(String.init)
        guard words.count == wordCount,
              words.allSatisfy({ !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isLetter } })
        else { return nil }
        return .words(words.joined(separator: "-"))
    }

    /// The four words, spaced for reading: `violin garden tiger lamp`.
    static func spaced(_ code: String) -> String {
        code.split(separator: "-").joined(separator: " ")
    }

    /// The field while typing: lowercase letters, and each run of spaces or
    /// hyphens becomes one hyphen, so "Violin Garden" reads `violin-garden`.
    static func typing(_ raw: String) -> String {
        var shaped = ""
        for character in raw.lowercased().prefix(256) {
            if character == "-" || character.isWhitespace {
                if !shaped.isEmpty, shaped.last != "-" { shaped.append("-") }
            } else if character.isASCII, character.isLetter {
                shaped.append(character)
            }
        }
        return shaped
    }
}

/// A join failure, said plainly. A network failure may work on a second
/// try; a local-network one probably needs iOS's Local Network permission.
struct PairingIssue: Equatable {
    let message: String
    /// A network failure: the same code may work on a second try.
    let retryable: Bool
    /// Probably iOS's Local Network permission, or not the same Wi-Fi.
    let localNetworkHint: Bool

    @MainActor static var localNetworkAdvice: String {
        String(localized: "Make sure your \(ThisDevice.kind) and Mac are on the same Wi-Fi, and Local Network is enabled for Deadbolt in Settings.")
    }

    init(message: String, retryable: Bool = false, localNetworkHint: Bool = false) {
        self.message = message
        self.retryable = retryable
        self.localNetworkHint = localNetworkHint
    }

    /// `localNetwork` is the invite's transport, when known: it decides the
    /// hint, so a Remote invite that times out never blames the Wi-Fi.
    init(_ error: Error, localNetwork: Bool?) {
        message = ErrorText.describe(error)
        if case let MobileError.Network(cause) = error {
            retryable = true
            localNetworkHint = localNetwork ?? Self.looksLikeLocalNetwork(cause)
        } else {
            retryable = false
            localNetworkHint = false
        }
    }

    /// The OS causes iOS gives while the Local Network prompt is up or
    /// declined, or when the Mac isn't reachable on this network.
    static func looksLikeLocalNetwork(_ cause: String) -> Bool {
        let lower = cause.lowercased()
        return [
            "os error 65", "no route to host", "os error 51", "network is unreachable",
            "os error 61", "connection refused", "os error 60", "timed out", "error sending request",
        ].contains { lower.contains($0) }
    }
}

enum PairingSummary {
    /// The toast after joining: "Joined personal" or "Joined 3 vaults".
    static func joined(_ vaults: [MobileVaultInfo]) -> String {
        vaults.count == 1 ? String(localized: "Joined \(vaults[0].name)") : String(localized: "Joined \(vaults.count) vaults")
    }
}
