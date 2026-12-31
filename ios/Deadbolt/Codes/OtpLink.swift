import AuthenticationServices
import Foundation

/// A verification-code setup link (`otpauth://totp/...`) from the Camera
/// app, a website, a scanned QR code or the clipboard. It carries the code's
/// secret, so it waits in memory only (never UserDefaults or disk) until the
/// user picks the login it belongs to. Only the shape is checked here; the core
/// judges the rest when the code is saved.
struct OtpLink: Identifiable, Equatable, Sendable {
    let id: UUID
    /// The link as the core stores it: always `otpauth://totp/...`.
    let uri: String
    let issuer: String?
    let account: String?

    init(uri: String, issuer: String?, account: String?, id: UUID = UUID()) {
        self.uri = uri
        self.issuer = issuer
        self.account = account
        self.id = id
    }

    /// Who the code is for, for titles: the issuer, else the account.
    var title: String { issuer ?? account ?? String(localized: "Verification code") }

    enum Failure: Error, Equatable {
        case hotp, malformed

        var message: String {
            switch self {
            case .hotp: String(localized: "Deadbolt supports time-based codes only. This one counts up each time it's used (HOTP).")
            case .malformed: String(localized: "That isn't a verification code link.")
            }
        }
    }

    /// `apple-otpauth:` is the same link aimed at Apple's Passwords: it's
    /// read as `otpauth:`.
    static let schemes: Set<String> = ["otpauth", "apple-otpauth"]
    /// Far above any QR code's capacity, far below anything that could hurt to hold.
    static let maxLength = 4 * 1024

    static func handles(_ url: URL) -> Bool {
        schemes.contains(url.scheme?.lowercased() ?? "")
    }

    /// Whether `raw` is meant as a setup link at all (a scanned QR code that
    /// isn't one is ignored rather than reported).
    static func looksLike(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.firstIndex(of: ":") else { return false }
        return schemes.contains(trimmed[..<colon].lowercased())
    }

    /// The link, rewritten to `otpauth:`, with its issuer and account read
    /// from the label (`Issuer:account`) and the `issuer` parameter.
    static func parse(_ raw: String) -> Result<OtpLink, Failure> {
        guard raw.utf8.count <= maxLength else { return .failure(.malformed) }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let separator = trimmed.range(of: "://"),
              schemes.contains(trimmed[..<separator.lowerBound].lowercased())
        else { return .failure(.malformed) }
        let uri = "otpauth://" + trimmed[separator.upperBound...]
        guard let parts = URLComponents(string: uri), let type = parts.host?.lowercased() else {
            return .failure(.malformed)
        }
        if type == "hotp" { return .failure(.hotp) }
        guard type == "totp" else { return .failure(.malformed) }
        let query = parts.queryItems ?? []
        func written(_ name: String) -> String? {
            query.first { $0.name.lowercased() == name }?.value
        }
        func value(_ name: String) -> String? { written(name).flatMap(clean) }
        // The secret as written: display clean-up (and its length cap) is for names only.
        guard let secret = written("secret"), isBase32(secret) else { return .failure(.malformed) }
        var label = parts.path
        if label.hasPrefix("/") { label.removeFirst() }
        let labelIssuer: String?, account: String?
        if let colon = label.firstIndex(of: ":") {
            labelIssuer = clean(String(label[..<colon]))
            account = clean(String(label[label.index(after: colon)...]))
        } else {
            labelIssuer = nil
            account = clean(label)
        }
        return .success(OtpLink(uri: uri, issuer: value("issuer") ?? labelIssuer, account: account))
    }

    /// Display text from the link: no control or direction characters,
    /// trimmed, bounded; nil when nothing is left.
    private static func clean(_ text: String) -> String? {
        let cleaned = ApprovalDisplay.clean(text, limit: 80).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    /// RFC 4648 base32, as setup keys are written: any case, spaces and
    /// padding allowed.
    private static func isBase32(_ secret: String) -> Bool {
        let body = secret.filter { $0 != " " && $0 != "=" }
        return !body.isEmpty && body.unicodeScalars.allSatisfy { scalar in
            switch scalar {
            case "A"..."Z", "a"..."z", "2"..."7": true
            default: false
            }
        }
    }

    // MARK: Building links

    /// A TOTP link for a secret that came as bytes (Credential Exchange).
    /// Names are percent-encoded down to RFC 3986's unreserved characters,
    /// so an issuer with `&`, `=`, `+` or `#` stays one value.
    static func uri(
        secret: Data, issuer: String?, account: String?, algorithm: String = "SHA1", digits: Int = 6, period: Int = 30
    ) -> String {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        func encode(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "" }
        let issuer = issuer?.trimmingCharacters(in: .whitespaces).nilIfEmpty
        let account = account?.trimmingCharacters(in: .whitespaces).nilIfEmpty
        let label = [issuer, account].compactMap { $0.map(encode) }.joined(separator: ":")
        var parts = URLComponents()
        parts.percentEncodedQueryItems = [
            URLQueryItem(name: "secret", value: base32(secret)),
            issuer.map { URLQueryItem(name: "issuer", value: encode($0)) },
            algorithm.uppercased() == "SHA1" ? nil : URLQueryItem(name: "algorithm", value: encode(algorithm.uppercased())),
            digits == 6 ? nil : URLQueryItem(name: "digits", value: String(digits)),
            period == 30 ? nil : URLQueryItem(name: "period", value: String(period)),
        ].compactMap { $0 }
        return "otpauth://totp/\(label)?\(parts.percentEncodedQuery ?? "")"
    }

    /// RFC 4648 base32 without padding.
    static func base32(_ data: Data) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var out = "", buffer = 0, bits = 0
        for byte in data {
            buffer = (buffer << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                out.append(alphabet[(buffer >> (bits - 5)) & 31])
                bits -= 5
            }
        }
        if bits > 0 { out.append(alphabet[(buffer << (5 - bits)) & 31]) }
        return out
    }
}

/// The system's own page for choosing the verification-code app
/// (Settings › General › AutoFill & Passwords › Set Up Codes In).
enum VerificationCodeSettings {
    @MainActor static func open() {
        ASSettingsHelper.openVerificationCodeAppSettings { _ in }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}