import Foundation

/// A `dbjoin1:` invite that arrived as a link (the Camera app, a pasted URL)
/// and waits, in memory only, for the user to unlock and check its code.
struct PairingLink: Identifiable, Equatable, Sendable {
    let id: UUID
    let payload: String

    init(payload: String, id: UUID = UUID()) {
        self.payload = payload
        self.id = id
    }

    static let scheme = "dbjoin1"
    /// Rust's `MAX_QR_PAYLOAD_BYTES`: far above any QR code's capacity
    /// (2,953 bytes at most), far below anything that could hurt to hold.
    static let maxLength = 8 * 1024

    /// The `dbjoin1:` payload in a link, or nil for any other scheme or a
    /// malformed body. Never logs or stores the link: it carries the
    /// invite's key.
    static func payload(from url: URL) -> String? {
        guard url.scheme?.lowercased() == scheme else { return nil }
        return normalize(url.absoluteString)
    }

    /// A scanned, pasted or linked invite as Rust expects it: `dbjoin1:`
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
    /// or a remote store (`remote`), read without Rust so a failed fetch can
    /// still say why. Nil when the payload doesn't decode or names another
    /// transport; Rust stays the judge of everything else. The decoded bytes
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

/// The invite's 8-character safety code as the Mac shows it: `A1B2-C3D4`.
enum SafetyCode {
    static func grouped(_ fingerprint: String) -> String {
        let upper = fingerprint.uppercased()
        guard upper.count == 8 else { return upper }
        return "\(upper.prefix(4))-\(upper.suffix(4))"
    }

    /// VoiceOver reads it one character at a time.
    static func spoken(_ fingerprint: String) -> String {
        fingerprint.uppercased().map(String.init).joined(separator: " ")
    }
}

/// Which offered vaults to join. Every vault not already on this iPhone
/// starts selected, so one scan and one tap pair them all; vaults already
/// here can't be selected.
struct VaultSelection: Equatable {
    let vaults: [MobilePairVaultPreview]
    private(set) var selected: Set<String>

    init(_ vaults: [MobilePairVaultPreview] = []) {
        self.vaults = vaults
        selected = Set(vaults.filter { !$0.alreadyJoined }.map(\.vaultId))
    }

    var joinable: [MobilePairVaultPreview] { vaults.filter { !$0.alreadyJoined } }
    var allAlreadyJoined: Bool { joinable.isEmpty }
    var allSelected: Bool { !joinable.isEmpty && selected.count == joinable.count }
    /// Select all / None only earns its place with a real choice to make.
    var offersBulkToggle: Bool { joinable.count > 1 }

    /// The selected ids in the Mac's order, for `acceptQrInvite`.
    var selectedIds: [String] { joinable.map(\.vaultId).filter(selected.contains) }
    var selectedVaults: [MobilePairVaultPreview] { joinable.filter { selected.contains($0.vaultId) } }

    func isSelected(_ vault: MobilePairVaultPreview) -> Bool { selected.contains(vault.vaultId) }

    mutating func toggle(_ vault: MobilePairVaultPreview) {
        guard joinable.contains(where: { $0.vaultId == vault.vaultId }) else { return }
        if selected.remove(vault.vaultId) == nil { selected.insert(vault.vaultId) }
    }

    mutating func selectAll() { selected = Set(joinable.map(\.vaultId)) }
    mutating func selectNone() { selected = [] }
    mutating func toggleAll() { allSelected ? selectNone() : selectAll() }

    /// The Join button's words for what's selected.
    var joinTitle: String {
        let chosen = selectedVaults
        switch chosen.count {
        case 0: return "Choose a vault to join"
        case 1: return "Codes match · Join \(chosen[0].name)"
        default: return "Codes match · Join \(chosen.count) vaults"
        }
    }
}

/// A pairing failure, said plainly, and what the screen offers next.
struct PairingIssue: Equatable {
    let message: String
    /// A network failure: the same invite may work on a second try.
    let retryable: Bool
    /// Probably iOS's Local Network permission, or not the same Wi-Fi.
    let localNetworkHint: Bool

    @MainActor static var localNetworkAdvice: String {
        String(localized: "Make sure your \(ThisDevice.kind) and Mac are on the same Wi-Fi, and Local Network is enabled for Deadbolt in Settings.")
    }

    init(message: String, retryable: Bool, localNetworkHint: Bool) {
        self.message = message
        self.retryable = retryable
        self.localNetworkHint = localNetworkHint
    }

    /// `localNetwork` is the invite's transport, when known: it decides the
    /// hint, so a Remote invite that times out never blames the Wi-Fi. The
    /// OS cause decides only when the transport is unknown.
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
    /// The toast after joining: "Added personal" or "Added 3 vaults".
    static func added(_ vaults: [MobileVaultInfo]) -> String {
        vaults.count == 1 ? String(localized: "Added \(vaults[0].name)") : String(localized: "Added \(vaults.count) vaults")
    }
}

extension MobilePairVaultPreview: Identifiable {
    public var id: String { vaultId }
}