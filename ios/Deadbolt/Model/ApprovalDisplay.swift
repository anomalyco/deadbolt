import Foundation

/// What an approval shows, split by trust. The headline uses only fields the
/// vault verified (origin device, vault, canonical destination host); every
/// string the caller chose goes in `callerSupplied`, rendered quoted.
struct ApprovalDisplay: Equatable {
    struct Quote: Equatable, Identifiable {
        let label: String
        let text: String
        var id: String { label }
    }

    let headline: String
    let subheadline: String
    let destination: String?
    let callerSupplied: [Quote]

    init(_ approval: MobilePendingApproval) {
        // The desktop's wording (#384), so a request reads the same everywhere.
        headline = "\(Self.clean(approval.originDeviceName, limit: 80)) is asking for a secret"
        subheadline = "\(Self.clean(approval.vaultName, limit: 80)) vault"
        let host = Self.clean(approval.destination, limit: 253)
        destination = host.isEmpty ? nil : host
        let queries = Array(Set((approval.candidates + approval.exactItems).map(\.query).filter { !$0.isEmpty })).sorted()
        callerSupplied = [
            Quote(label: "Purpose", text: Self.clean(approval.purpose)),
            Quote(label: "Command", text: Self.clean(approval.command)),
            Quote(label: "Caller", text: Self.clean(approval.caller)),
            Quote(label: "Delivered as", text: Self.clean(approval.carried)),
            Quote(label: queries.count > 1 ? "Queries" : "Query", text: Self.clean(queries.joined(separator: "\n"))),
        ].filter { !$0.text.isEmpty }
    }

    /// Defense in depth over the core's own stripping: drops control characters
    /// and bidi overrides, keeps newlines, and bounds the length.
    static func clean(_ text: String, limit: Int = 600) -> String {
        let bidi: ClosedRange<UInt32> = 0x202A...0x202E
        let isolates: ClosedRange<UInt32> = 0x2066...0x2069
        let scalars = text.unicodeScalars.filter { scalar in
            if scalar == "\n" { return true }
            if bidi.contains(scalar.value) || isolates.contains(scalar.value) { return false }
            if scalar.value == 0x200E || scalar.value == 0x200F || scalar.value == 0x061C { return false }
            return !scalar.properties.generalCategory.isControlOrFormat
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.count > limit ? String(cleaned.prefix(limit)) + "…" : cleaned
    }
}

private extension Unicode.GeneralCategory {
    var isControlOrFormat: Bool { self == .control || self == .format }
}

/// M4: a remote approval. Allow (once or for 15 minutes) needs a fresh Face
/// ID check; Deny signs and sends at once. While either is in flight every
