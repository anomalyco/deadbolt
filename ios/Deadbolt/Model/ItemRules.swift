import Foundation

/// The the core item schemas, read once.
enum ItemSchemas {
    static let all: [MobileItemSchema] = mobileItemSchemas()

    static func schema(_ kind: String) -> MobileItemSchema? { all.first { $0.kind == kind } }
    static func singular(_ kind: String) -> String { (schema(kind)?.singular ?? kind).capitalizedFirst }
    static func plural(_ kind: String) -> String { (schema(kind)?.plural ?? kind).capitalizedFirst }
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }

    /// "rp-id" → "Relying party"; "sign-in-with" → "Sign in with".
    var fieldTitle: String {
        let known = ["rp-id": "Relying party", "url": "Website", "otp": "One-time code", "cvv": "CVV",
                     "pin": "PIN", "ssh": "SSH", "api": "API", "id": "ID"]
        if let title = known[self] { return title }
        return replacingOccurrences(of: "-", with: " ").capitalizedFirst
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
