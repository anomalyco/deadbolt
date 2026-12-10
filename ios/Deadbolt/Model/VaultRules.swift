import Foundation

/// Vault names are slugs: 1–64 lowercase letters, digits, `-` or `_`,
/// starting with a letter (the Rust core's rule).
enum VaultName {
    static func normalize(_ typed: String) -> String {
        String(typed.lowercased().map { $0 == " " ? "-" : $0 }.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }.prefix(64))
    }

    static func isValid(_ name: String) -> Bool {
        guard let first = name.first, first.isASCII, first.isLetter, name.count <= 64 else { return false }
        return normalize(name) == name
    }
}

extension MobileVaultInfo {
    /// Leaving would delete it: this device is its only member.
    var isAlone: Bool { isMember && members <= 1 }
}

/// Leave vault… and Delete vault…'s words, as the desktop's. Leaving hands
/// this device's removal to another member first; with none reachable, the
/// vault can still be deleted here.
enum LeaveText {
    static func body(deleting: Bool, unreachable: Bool) -> String {
        if deleting { return String(localized: "Its items are gone, unless synced to a store.") }
        return unreachable
            ? String(localized: "No other device is reachable.")
            : String(localized: "Its items stay on your other devices.")
    }

    static func action(deleting: Bool, unreachable: Bool) -> String {
        if deleting { return String(localized: "Delete") }
        return unreachable ? String(localized: "Delete here anyway") : String(localized: "Leave")
    }
}

/// What the user types for a vault's remote storage, before it becomes a
/// `MobileRemoteConfig`. Secrets stay in masked fields.
struct RemoteDraft: Equatable {
    enum Kind: String, CaseIterable, Identifiable {
        case s3 = "S3", r2 = "R2", webdav = "WebDAV"
        var id: String { rawValue }
    }

    var kind: Kind = .r2
    var endpoint = ""
    var bucket = ""
    var region = ""
    var prefix = ""
    var pathStyle = false
    var accessKeyId = ""
    var secretAccessKey = ""
    var sessionToken = ""
    /// True when the saved remote already has a session token (not shown back).
    var hasSessionToken = false
    var url = ""
    var username = ""
    var password = ""

    private func clean(_ value: String) -> String { value.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// The config, or nil while a required field is empty.
    var config: MobileRemoteConfig? {
        switch kind {
        case .s3, .r2:
            guard !clean(endpoint).isEmpty, !clean(bucket).isEmpty,
                  !clean(accessKeyId).isEmpty, !secretAccessKey.isEmpty else { return nil }
            let region = clean(region).isEmpty ? (kind == .r2 ? "auto" : "us-east-1") : clean(region)
            return .s3(
                endpoint: clean(endpoint), bucket: clean(bucket), region: region, prefix: clean(prefix),
                pathStyle: pathStyle, accessKeyId: clean(accessKeyId), secretAccessKey: secretAccessKey,
                sessionToken: clean(sessionToken).isEmpty ? nil : clean(sessionToken)
            )
        case .webdav:
            guard !clean(url).isEmpty else { return nil }
            return .webdav(
                url: clean(url),
                username: clean(username).isEmpty ? nil : clean(username),
                password: password.isEmpty ? nil : password
            )
        }
    }

    /// Pre-fills the non-secret fields from a saved remote.
    init(_ info: MobileRemoteInfo? = nil) {
        guard let info else { return }
        if info.kind.lowercased().contains("webdav") {
            kind = .webdav
            url = info.url
            username = info.username ?? ""
        } else {
            kind = info.url.contains("r2.cloudflarestorage.com") ? .r2 : .s3
            endpoint = info.url
            bucket = info.bucket ?? ""
            region = info.region ?? ""
            pathStyle = info.pathStyle
            hasSessionToken = info.hasSessionToken
        }
        prefix = info.prefix
    }
}


/// `mobileCheckPassphraseStrength`'s verdict as the desktop's meter: a word
/// and how many of its three bars it fills.
struct PassphraseStrength {
    let bars: Int
    let label: LocalizedStringResource

    init(valid: Bool, score: UInt8) {
        switch (valid, score) {
        case (false, 0): (bars, label) = (0, "Too short")
        case (false, _): (bars, label) = (1, "Weak")
        case (true, 3...): (bars, label) = (3, "Strong")
        default: (bars, label) = (2, "Fair")
        }
    }
}
