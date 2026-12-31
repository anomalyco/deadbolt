import Foundation

/// Raw WebAuthn fields for `MobileSession.importPasskey`: the core validates
/// the relying party, identifier lengths, PKCS#8 P-256 key and duplicates.
struct ImportPasskey: Sendable {
    var rpId: String
    var userName: String
    var userHandle: Data
    var credentialId: Data
    var privateKeyPkcs8: Data
    var displayName: String?
}

/// One item an import would create, as `createItem` (or `importPasskey`)
/// takes it. Built by the file and Credential Exchange importers; never
/// written anywhere but the vault, and dropped once imported.
struct ImportItem: Identifiable, Sendable {
    let id = UUID()
    var kind: String
    var name: String?
    var fields: [MobileFieldInput] = []
    var passkey: ImportPasskey?
    var favorite = false
    var tags: [String] = []

    init(kind: String, name: String? = nil, favorite: Bool = false, tags: [String] = []) {
        self.kind = kind
        self.name = ImportText.itemName(name)
        self.favorite = favorite
        self.tags = ImportText.tags(tags)
    }

    static func passkey(
        name: String?, rpId: String, userName: String?, userHandle: Data,
        credentialId: Data, privateKeyPkcs8: Data, displayName: String?,
        favorite: Bool = false, tags: [String] = []
    ) -> ImportItem {
        var item = ImportItem(kind: "passkey", name: name, favorite: favorite, tags: tags)
        item.passkey = ImportPasskey(
            rpId: rpId.trimmingCharacters(in: .whitespacesAndNewlines),
            userName: userName ?? "",
            userHandle: userHandle,
            credentialId: credentialId,
            privateKeyPkcs8: privateKeyPkcs8,
            displayName: displayName
        )
        return item
    }

    func value(_ name: String) -> String? { fields.first { $0.name == name }?.value }
    var isEmpty: Bool { fields.isEmpty && passkey == nil }

    /// A known field: trimmed (secrets and notes kept as typed), skipped
    /// when empty or already set.
    mutating func set(_ name: String, _ raw: String?, kind: String? = nil) {
        guard let raw, let value = ImportText.value(raw, keepsSpacing: Self.keepsSpacing(name, kind: kind)),
              !fields.contains(where: { $0.name == name }) else { return }
        fields.append(MobileFieldInput(name: name, value: value, kind: kind))
    }

    /// A field the schema doesn't know (a custom field, a second website),
    /// under a clean, unused name.
    mutating func extra(_ label: String, _ raw: String?, kind: String) {
        guard let raw, let value = ImportText.value(raw, keepsSpacing: kind == "secret" || kind == "note") else { return }
        let taken = Set(fields.map(\.name)).union((ItemSchemas.schema(self.kind)?.fields ?? []).map(\.name))
        fields.append(MobileFieldInput(name: ImportText.unique(ImportText.fieldName(label), taken: taken), value: value, kind: kind))
    }

    /// Every website after the first, as `url-2`, `url-3`, ...
    mutating func urls(_ list: [String]) {
        var seen = Set<String>()
        for url in list.compactMap({ ImportText.value($0, keepsSpacing: false) }) where seen.insert(url.lowercased()).inserted {
            if value("url") == nil { set("url", url) } else { extra("url", url, kind: "url") }
        }
    }

    /// A one-time-password value: a TOTP link or setup key goes in `otp`;
    /// anything else (HOTP, Steam) is kept as a secret extra field.
    @discardableResult
    mutating func otp(_ raw: String?) -> Bool {
        guard let raw, let value = ImportText.value(raw, keepsSpacing: false) else { return true }
        if value.contains("://") {
            if case .success = OtpLink.parse(value), self.value("otp") == nil {
                set("otp", value)
                return true
            }
        } else if ImportText.isSetupKey(value), self.value("otp") == nil {
            set("otp", value)
            return true
        }
        extra("otp", value, kind: "secret")
        return false
    }

    private static func keepsSpacing(_ name: String, kind: String?) -> Bool {
        if let kind { return kind == "secret" || kind == "note" }
        guard let field = ItemSchemas.all.lazy.flatMap(\.fields).first(where: { $0.name == name }) else { return false }
        return ItemFields.isSecret(field.kind) || field.multiline || field.kind == "note"
    }

    /// A second try for an item the core refused: values with a format (an
    /// email, a date, a card code, a one-time password) are kept as extra
    /// fields instead, so the item still comes in.
    func relaxed() -> ImportItem? {
        let schema = ItemSchemas.schema(kind)?.fields ?? []
        let formatted: Set<String> = ["otp", "email", "url", "date", "month"]
        let named: Set<String> = ["cvv", "pin", "phone", "country", "port", "routing-number"]
        var copy = self
        copy.fields = []
        var moved = false
        for field in fields {
            let known = schema.first { $0.name == field.name }
            if let known, !known.required, formatted.contains(known.kind) || named.contains(field.name) {
                copy.extra(field.name, field.value, kind: ItemFields.isSecret(known.kind) ? "secret" : "text")
                moved = true
            } else {
                copy.fields.append(field)
            }
        }
        return moved ? copy : nil
    }
}

/// A reason something was left out, singular and plural.
struct ImportReason: Error, Hashable, Comparable, Sendable {
    let one: String
    let many: String

    /// "3 empty items", whole, so each language can word and pluralize it.
    func text(_ count: Int) -> String {
        switch self {
        case .empty: String(localized: "\(count) empty items")
        case .archived: String(localized: "\(count) archived items")
        case .trashed: String(localized: "\(count) deleted items")
        case .unknownType: String(localized: "\(count) items of types Deadbolt doesn't have")
        case .column: String(localized: "\(count) unrecognized columns")
        case .badOtp: String(localized: "\(count) one-time passwords that aren't time-based codes, kept as fields")
        case .cardNumber: String(localized: "\(count) cards without a valid number")
        case .sshKey: String(localized: "\(count) SSH keys without a private key")
        case .passkeyAlgorithm: String(localized: "\(count) passkeys that aren't ECDSA P-256")
        case .passkeyInvalid: String(localized: "\(count) incomplete passkeys")
        case .passkeyDuplicate: String(localized: "\(count) duplicate passkeys")
        case .passkeyRejected: String(localized: "\(count) invalid or duplicate passkeys")
        case .linkedField: String(localized: "\(count) linked fields")
        case .history: String(localized: "\(count) items' password history")
        case .generated: String(localized: "\(count) unsaved generated passwords")
        case .neverURL: String(localized: "\(count) websites Bitwarden never fills")
        case .attachment: String(localized: "\(count) attachments")
        case .overLimit: String(localized: "\(count) items past the import limit")
        default: "\(count) \(count == 1 ? one : many)"
        }
    }
    static func < (a: Self, b: Self) -> Bool { a.one < b.one }

    static let empty = ImportReason(one: "empty item", many: "empty items")
    static let archived = ImportReason(one: "archived item", many: "archived items")
    static let trashed = ImportReason(one: "deleted item", many: "deleted items")
    static let unknownType = ImportReason(one: "item of a type Deadbolt doesn't have", many: "items of types Deadbolt doesn't have")
    static let column = ImportReason(one: "unrecognized column", many: "unrecognized columns")
    static let badOtp = ImportReason(
        one: "one-time password that isn't a time-based code, kept as a field",
        many: "one-time passwords that aren't time-based codes, kept as fields"
    )
    static let cardNumber = ImportReason(one: "card without a valid number", many: "cards without a valid number")
    static let sshKey = ImportReason(one: "SSH key without a private key", many: "SSH keys without a private key")
    static let passkeyAlgorithm = ImportReason(
        one: "passkey that isn't ECDSA P-256", many: "passkeys that aren't ECDSA P-256"
    )
    static let passkeyInvalid = ImportReason(one: "incomplete passkey", many: "incomplete passkeys")
    static let passkeyDuplicate = ImportReason(one: "duplicate passkey", many: "duplicate passkeys")
    static let passkeyRejected = ImportReason(one: "invalid or duplicate passkey", many: "invalid or duplicate passkeys")
    static let linkedField = ImportReason(one: "linked field", many: "linked fields")
    static let history = ImportReason(one: "item's password history", many: "items' password history")
    static let generated = ImportReason(one: "unsaved generated password", many: "unsaved generated passwords")
    static let neverURL = ImportReason(one: "website Bitwarden never fills", many: "websites Bitwarden never fills")
    static let attachment = ImportReason(one: "attachment", many: "attachments")
    static let overLimit = ImportReason(one: "item past the import limit", many: "items past the import limit")
}

/// What a file or another app offered: the items to create and what was
/// left out on the way.
struct ImportPlan: Sendable {
    /// Far more than any real export; what's past it is left out and counted.
    static let maxItems = 100_000

    var source: String
    var items: [ImportItem] = []
    var skipped: [ImportReason: Int] = [:]

    init(source: String) { self.source = source }

    mutating func skip(_ reason: ImportReason, _ count: Int = 1) {
        guard count > 0 else { return }
        skipped[reason, default: 0] += count
    }

    /// Kinds in the schemas' order, with how many of each.
    var kinds: [(kind: String, count: Int)] {
        let counts = Dictionary(grouping: items, by: \.kind).mapValues(\.count)
        let known = ItemSchemas.all.map(\.kind)
        return (known + counts.keys.filter { !known.contains($0) }.sorted())
            .compactMap { kind in counts[kind].map { (kind, $0) } }
    }
}

/// What a vault already holds, to spot duplicates before importing: logins
/// by site and username, passkeys by relying party and credential, other
/// items by kind and title.
struct ImportExisting: Sendable {
    var logins: Set<String> = []
    var passkeys: Set<String> = []
    var titled: Set<String> = []

    nonisolated static func load(session: MobileSession, vault: String) throws -> ImportExisting {
        var existing = ImportExisting()
        for identity in try session.listAutofillIdentities() where identity.vaultId == vault {
            if identity.kind == "passkey", let rp = identity.rpId, let credential = identity.credentialId {
                existing.passkeys.insert(passkeyKey(rp: rp, credential: ImportText.base64URL(credential)))
            } else if identity.kind == "login" {
                let user = (identity.username ?? "").lowercased()
                for site in identity.urls.compactMap(ImportText.host) + identity.domains {
                    existing.logins.insert("\(site)|\(user)")
                }
            }
        }
        for item in try session.listItems(vault: vault, query: [], kind: nil, tags: [], favoritesOnly: false, deleted: false) {
            existing.titled.insert(titledKey(kind: item.kind, title: item.label, detail: item.detail))
        }
        return existing
    }

    func contains(_ item: ImportItem) -> Bool {
        switch item.kind {
        case "passkey":
            guard let passkey = item.passkey else { return false }
            return passkeys.contains(Self.passkeyKey(rp: passkey.rpId, credential: ImportText.base64URL(passkey.credentialId)))
        case "login":
            let user = (item.value("username") ?? "").lowercased()
            if let host = item.value("url").flatMap(ImportText.host) {
                // www.github.com, github.com: the host or any parent site.
                var labels = host.split(separator: ".")
                while labels.count >= 2 {
                    if logins.contains("\(labels.joined(separator: "."))|\(user)") { return true }
                    labels.removeFirst()
                }
                return false
            }
            fallthrough
        default:
            guard let name = item.name else { return false }
            let detail = item.kind == "login" ? item.value("username") : nil
            return titled.contains(Self.titledKey(kind: item.kind, title: name, detail: detail))
        }
    }

    private static func passkeyKey(rp: String, credential: String) -> String { "\(rp.lowercased())|\(credential)" }

    private static func titledKey(kind: String, title: String, detail: String?) -> String {
        let detail = kind == "login" ? (detail ?? "").lowercased() : ""
        return "\(kind)|\(title.lowercased())|\(detail)"
    }
}

/// How an import went.
struct ImportOutcome: Sendable, Equatable {
    var imported = 0
    var skipped: [ImportReason: Int] = [:]
    var failed = 0
    var firstError: String?

    mutating func skip(_ reason: ImportReason, _ count: Int = 1) {
        guard count > 0 else { return }
        skipped[reason, default: 0] += count
    }
}

/// Creates the items, a few at a time so the screen can show progress, and
/// gives an item the core refuses one more try with its formatted values kept
/// as plain fields. Deletes and changes nothing that's already there.
enum ImportRunner {
    static let batch = 20

    @MainActor
    static func run(
        _ items: [ImportItem], vault: String, model: AppModel, progress: @MainActor (Int) -> Void
    ) async -> ImportOutcome {
        var outcome = ImportOutcome()
        var done = 0
        for start in stride(from: 0, to: items.count, by: batch) {
            let chunk = Array(items[start..<min(start + batch, items.count)])
            do {
                let result = try await model.run { session in try create(chunk, vault: vault, session: session) }
                outcome.imported += result.imported
                for (reason, count) in result.skipped { outcome.skip(reason, count) }
                outcome.failed += result.failed
                outcome.firstError = outcome.firstError ?? result.firstError
            } catch {
                // Locked, or the vault went away: stop, and say what's left.
                outcome.failed += items.count - done
                outcome.firstError = outcome.firstError ?? ErrorText.describe(error)
                break
            }
            done += chunk.count
            progress(done)
        }
        if outcome.imported > 0 {
            // Reload lists and republish AutoFill once, after the last item.
            _ = try? await model.mutate(vault: vault) { _ in () }
        }
        return outcome
    }

    nonisolated private static func create(_ items: [ImportItem], vault: String, session: MobileSession) throws -> ImportOutcome {
        var outcome = ImportOutcome()
        for item in items {
            do {
                try create(item, vault: vault, session: session)
                outcome.imported += 1
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch let MobileError.InvalidInput(message) where item.passkey != nil {
                outcome.skip(passkeySkipReason(message))
            } catch {
                if item.passkey == nil, let relaxed = item.relaxed(), (try? create(relaxed, vault: vault, session: session)) != nil {
                    outcome.imported += 1
                } else {
                    outcome.failed += 1
                    outcome.firstError = outcome.firstError ?? ErrorText.describe(error)
                }
            }
        }
        return outcome
    }

    nonisolated private static func create(_ item: ImportItem, vault: String, session: MobileSession) throws {
        if let passkey = item.passkey {
            _ = try session.importPasskey(
                vault: vault,
                rpId: passkey.rpId,
                userName: passkey.userName,
                userHandle: passkey.userHandle,
                credentialId: passkey.credentialId,
                privateKeyPkcs8: passkey.privateKeyPkcs8,
                displayName: passkey.displayName,
                title: item.name
            )
            return
        }
        _ = try session.createItem(
            vault: vault, kind: item.kind, name: item.name, fields: item.fields, favorite: item.favorite, tags: item.tags
        )
    }

    /// Maps the core's `importPasskey` validation error onto an import skip reason.
    nonisolated private static func passkeySkipReason(_ message: String) -> ImportReason {
        let lower = message.lowercased()
        let hasDuplicate = lower.contains("duplicate")
        let hasInvalid = lower.contains("invalid") || lower.contains("key") || lower.contains("algorithm") || lower.contains("p-256")
        if hasDuplicate && !hasInvalid { return .passkeyDuplicate }
        if hasInvalid && !hasDuplicate { return .passkeyInvalid }
        return .passkeyRejected
    }
}

/// Text clean-up shared by the importers, matching the CLI importer's rules.
enum ImportText {
    /// Trimmed, or as typed for secrets and notes; nil when empty.
    static func value(_ raw: String, keepsSpacing: Bool) -> String? {
        if raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return nil }
        return keepsSpacing ? raw : raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Direction controls, which could make a name or tag read as another.
    static let bidi: Set<Unicode.Scalar> = ["\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",
                                            "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}", "\u{200E}", "\u{200F}", "\u{061C}"]

    /// An item name: no direction controls, control characters as spaces,
    /// at most 128 characters.
    static func itemName(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var scalars = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars where !bidi.contains(scalar) {
            scalars.append(CharacterSet.controlCharacters.contains(scalar) ? " " : scalar)
        }
        let name = String(String(scalars).prefix(128)).trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }

    /// Tags as the core takes them: no `#`, no direction controls, single
    /// spaces, no empty segments.
    static func tags(_ raw: [String]) -> [String] {
        var seen = Set<String>()
        return raw.compactMap { tag -> String? in
            let visible = String(String.UnicodeScalarView(tag.unicodeScalars.filter { !bidi.contains($0) }))
            var body = visible.trimmingCharacters(in: .whitespacesAndNewlines)
            while body.hasPrefix("#") { body.removeFirst() }
            let segments = body.split(separator: "/").map {
                $0.split(whereSeparator: { $0.isWhitespace || $0.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) })
                    .joined(separator: " ")
            }.filter { !$0.isEmpty }
            let clean = segments.joined(separator: "/")
            guard !clean.isEmpty, clean.count <= 128, seen.insert(clean.lowercased()).inserted else { return nil }
            return clean
        }
    }

    /// A field name from another app: lowercase letters, digits, `-` and
    /// `_`, starting with a letter, at most 64 characters.
    static func fieldName(_ raw: String) -> String {
        var out = ""
        for char in raw.lowercased() {
            if char.isASCII, char.isLetter || char.isNumber || char == "_" {
                out.append(char)
            } else if (char.isWhitespace || char.isPunctuation || char.isSymbol), !out.hasSuffix("-") {
                out.append("-")
            }
        }
        out = out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        if out.isEmpty { out = "field" } else if !(out.first?.isLetter ?? false) { out = "field-" + out }
        return String(out.prefix(64)).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
    }

    /// `base`, else `base-2`, `base-3`, ... whichever is free.
    static func unique(_ base: String, taken: Set<String>) -> String {
        guard taken.contains(base) else { return base }
        var n = 2
        while true {
            let suffix = "-\(n)"
            let name = String(base.prefix(64 - suffix.count)) + suffix
            if !taken.contains(name) { return name }
            n += 1
        }
    }

    /// A site's host, lowercase, without `www.`: from a URL or a bare domain.
    static func host(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        let url = URL(string: trimmed).flatMap { $0.host() != nil ? $0 : nil } ?? URL(string: "https://\(trimmed)")
        guard var host = url?.host()?.lowercased(), host.contains(".") else { return nil }
        if host.hasPrefix("www.") { host.removeFirst(4) }
        return host
    }

    /// A base32 setup key, as other apps store a code's secret.
    static func isSetupKey(_ raw: String) -> Bool {
        let body = raw.filter { $0 != " " && $0 != "=" && $0 != "-" }
        return body.count >= 16 && body.unicodeScalars.allSatisfy {
            ("A"..."Z").contains($0) || ("a"..."z").contains($0) || ("2"..."7").contains($0)
        }
    }

    /// `2026-03-01` (or a longer timestamp starting with it) as a day.
    static func day(_ raw: String) -> String? {
        let day = String(raw.trimmingCharacters(in: .whitespaces).prefix(10))
        return ItemFields.date(day) != nil && day.count == 10 ? day : nil
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Base64url or base64, padded or not.
    static func data(base64: String) -> Data? {
        var text = base64.trimmingCharacters(in: .whitespaces)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        text = text.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: text)
    }

    /// A PKCS#8 key as PEM, the way SSH keys are stored.
    static func pem(_ der: Data) -> String {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN PRIVATE KEY-----\n\(body)\n-----END PRIVATE KEY-----\n"
    }

    /// `true`, `1`, `yes`, `x`.
    static func flag(_ raw: String?) -> Bool {
        ["true", "1", "yes", "y", "x", "on"].contains(raw?.trimmingCharacters(in: .whitespaces).lowercased() ?? "")
    }
}

/// A Credential Exchange hand-off waiting for unlock: the system's
/// one-time token for reading what another app exported.
struct CredentialImportRequest: Identifiable, Equatable, Sendable {
    let id = UUID()
    let token: UUID
}