import Foundation

/// Reads an export file into an import plan, in memory: Apple Passwords,
/// 1Password, Chrome, Firefox and Bitwarden CSV, Bitwarden JSON, or any CSV
/// whose header names its columns. Nothing here logs or keeps the file.
enum FileImport {
    /// Bigger than any real password export.
    static let maxBytes = 50 * 1024 * 1024

    enum Failure: Error, Equatable {
        case empty, tooBig, unreadable, encrypted, unknownJSON, noColumns

        var message: String {
            switch self {
            case .empty: String(localized: "That file is empty.")
            case .tooBig: String(localized: "That file is too big to be a password export.")
            case .unreadable: String(localized: "That file isn't text Deadbolt can read.")
            case .encrypted: String(localized: "That Bitwarden export is encrypted. Export it again as JSON or CSV without a password.")
            case .unknownJSON: String(localized: "Deadbolt can read Bitwarden JSON exports. For other apps, export a CSV file.")
            case .noColumns: String(localized: "That CSV file has no header row naming its columns.")
            }
        }
    }

    /// Reads a file the user picked (security-scoped) and maps it. At most
    /// one byte past the limit is ever read, whatever size the file claims.
    nonisolated static func plan(at url: URL) -> Result<ImportPlan, Failure> {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return .failure(.unreadable) }
        defer { try? handle.close() }
        // Nil at the end of the file: an empty one.
        let data: Data?
        do { data = try handle.read(upToCount: maxBytes + 1) } catch { return .failure(.unreadable) }
        return plan(data ?? Data())
    }

    nonisolated static func plan(_ data: Data) -> Result<ImportPlan, Failure> {
        guard data.count <= maxBytes else { return .failure(.tooBig) }
        // JSON or CSV, told from the bytes: JSON is never decoded as text first.
        switch firstSignificantByte(data) {
        case nil: return .failure(.empty)
        case UInt8(ascii: "{"), UInt8(ascii: "["): return BitwardenImport.plan(json: data)
        default: break
        }
        guard let decoded = text(data) else { return .failure(.unreadable) }
        let text = decoded.hasPrefix("\u{FEFF}") ? String(decoded.dropFirst()) : decoded
        return CsvImport.plan(text)
    }

    /// The first byte after a byte-order mark that isn't whitespace or a
    /// UTF-16 zero byte; nil for a blank file.
    private static func firstSignificantByte(_ data: Data) -> UInt8? {
        let bom = data.starts(with: [0xEF, 0xBB, 0xBF]) ? 3
            : data.starts(with: [0xFF, 0xFE]) || data.starts(with: [0xFE, 0xFF]) ? 2 : 0
        let blank: Set<UInt8> = [0x00, 0x09, 0x0A, 0x0D, 0x20]
        return data.dropFirst(bom).first { !blank.contains($0) }
    }

    private static func text(_ data: Data) -> String? {
        if data.starts(with: [0xFF, 0xFE]) || data.starts(with: [0xFE, 0xFF]) {
            return String(data: data, encoding: .utf16)
        }
        return String(data: data, encoding: .utf8) ?? String(data: data, encoding: .windowsCP1252)
    }
}

// MARK: - CSV

/// RFC 4180 rows: quoted fields, doubled quotes, line breaks inside quotes,
/// CRLF or LF, and a `;` or tab separator when the header uses one.
enum Csv {
    static func rows(_ text: String) -> [[String]] {
        let headerLine = text.prefix { $0 != "\n" && $0 != "\r" && $0 != "\r\n" }
        let counts: [(Character, Int)] = [",", ";", "\t"].map { separator in
            (separator, headerLine.filter { $0 == separator }.count)
        }
        let separator = counts.reduce(counts[0]) { $1.1 > $0.1 ? $1 : $0 }.0
        var rows: [[String]] = []
        var row: [String] = []
        var field = ""
        var quoted = false
        var iterator = text.makeIterator()
        var pending: Character?
        func endRow() {
            row.append(field)
            field = ""
            if !(row.count == 1 && row[0].isEmpty) { rows.append(row) }
            row = []
        }
        while let char = pending ?? iterator.next() {
            pending = nil
            if quoted {
                if char == "\"" {
                    if let next = iterator.next() {
                        if next == "\"" { field.append("\"") } else { quoted = false; pending = next }
                    } else {
                        quoted = false
                    }
                } else {
                    field.append(char)
                }
            } else if char == "\"" && field.isEmpty {
                quoted = true
            } else if char == separator {
                row.append(field)
                field = ""
            } else if char == "\n" || char == "\r\n" || char == "\r" {
                endRow()
            } else {
                field.append(char)
            }
        }
        if !field.isEmpty || !row.isEmpty { endRow() }
        return rows
    }
}

/// CSV exports, each app's columns found by name.
enum CsvImport {
    /// Logical columns and the header names apps use for them.
    enum Column: CaseIterable {
        case title, url, username, password, notes, otp, favorite, tags, folder, archived, type, fields

        var names: [String] {
            switch self {
            case .title: ["title", "name", "account", "item", "entry", "service", "item name"]
            case .url: ["url", "urls", "website", "web site", "login_uri", "login uri", "uri", "login url", "site", "address"]
            case .username: ["username", "login_username", "user", "user name", "login", "login name", "email", "e-mail", "email address"]
            case .password: ["password", "login_password", "pass", "passwd"]
            case .notes: ["notes", "note", "comments", "comment", "extra"]
            case .otp: ["otpauth", "otp", "totp", "login_totp", "one-time password", "2fa", "mfa", "authenticator"]
            case .favorite: ["favorite", "favourite", "fav"]
            case .tags: ["tags", "tag", "labels"]
            case .folder: ["folder", "grouping", "group", "category", "collection"]
            case .archived: ["archived"]
            case .type: ["type"]
            case .fields: ["fields"]
            }
        }
    }

    /// Columns no app needs back, ignored without a word (Firefox's and
    /// Bitwarden's bookkeeping).
    static let ignored: Set<String> = [
        "httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged",
        "reprompt", "id", "created", "modified", "lastmodified", "last modified", "last used",
    ]

    static func plan(_ text: String) -> Result<ImportPlan, FileImport.Failure> {
        var rows = Csv.rows(text)
        guard !rows.isEmpty else { return .failure(.empty) }
        let header = rows.removeFirst().map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        var columns: [Column: Int] = [:]
        for column in Column.allCases {
            // The column's likeliest name wins: "username" over "email".
            let taken = Set(columns.values)
            if let index = column.names.lazy.compactMap({ name in
                header.indices.first { header[$0] == name && !taken.contains($0) }
            }).first {
                columns[column] = index
            }
        }
        guard columns[.password] != nil || columns[.username] != nil || columns[.otp] != nil else {
            return .failure(.noColumns)
        }
        var plan = ImportPlan(source: source(header))
        let used = Set(columns.values)
        let unknown = header.indices.filter { !used.contains($0) && !header[$0].isEmpty && !ignored.contains(header[$0]) }
        plan.skip(.column, unknown.filter { index in rows.contains { $0.indices.contains(index) && !$0[index].isEmpty } }.count)
        let bitwarden = header.contains("login_uri")
        for row in rows {
            func cell(_ column: Column) -> String? {
                guard let index = columns[column], row.indices.contains(index) else { return nil }
                return ImportText.value(row[index], keepsSpacing: column == .password || column == .notes)
            }
            if ImportText.flag(cell(.archived)) {
                plan.skip(.archived)
                continue
            }
            let type = cell(.type)?.lowercased()
            let tags = (cell(.tags).map { $0.split(whereSeparator: { $0 == "," || $0 == ";" }).map(String.init) } ?? [])
                + [cell(.folder)].compactMap { $0 }
            let urls = cell(.url).map { bitwarden ? $0.split(separator: ",").map(String.init) : [$0] } ?? []
            var item: ImportItem
            if type == "note" || type == "securenote" || type == "secure note" {
                item = ImportItem(kind: "note", name: cell(.title), favorite: ImportText.flag(cell(.favorite)), tags: tags)
                item.set("notes", cell(.notes))
            } else if let type, !["login", ""].contains(type) {
                plan.skip(.unknownType)
                continue
            } else {
                let name = cell(.title) ?? urls.first.flatMap(ImportText.host) ?? cell(.username)
                item = ImportItem(kind: "login", name: name, favorite: ImportText.flag(cell(.favorite)), tags: tags)
                item.set("username", cell(.username))
                item.set("password", cell(.password))
                item.urls(urls)
                if !item.otp(cell(.otp)) { plan.skip(.badOtp) }
                item.set("notes", cell(.notes))
            }
            // Bitwarden's custom fields: "name: value", one per line.
            if let fields = cell(.fields) {
                for line in fields.split(whereSeparator: \.isNewline) {
                    let parts = line.split(separator: ":", maxSplits: 1)
                    guard parts.count == 2 else { continue }
                    item.extra(String(parts[0]), String(parts[1]).trimmingCharacters(in: .whitespaces), kind: "text")
                }
            }
            if item.isEmpty && item.name == nil {
                plan.skip(.empty)
            } else {
                plan.items.append(item)
            }
        }
        return .success(plan)
    }

    /// Which app the columns say made the file.
    static func source(_ header: [String]) -> String {
        if header.contains("login_uri") { return "Bitwarden CSV" }
        if header.contains("formactionorigin") { return "Firefox CSV" }
        if header == ["title", "url", "username", "password", "notes", "otpauth"] { return "Apple Passwords CSV" }
        if header.contains("otpauth") && (header.contains("archived") || header.contains("tags")) { return "1Password CSV" }
        if header.first == "name" && header.contains("url") && header.contains("password") { return "Chrome CSV" }
        return "CSV file"
    }
}

// MARK: - Bitwarden JSON

/// A Bitwarden JSON export (unencrypted): logins with their passkeys,
/// secure notes, cards, identities and SSH keys, folders as tags. Read
/// untyped, so a malformed value never shows up in an error message.
enum BitwardenImport {
    static func plan(json data: Data) -> Result<ImportPlan, FileImport.Failure> {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failure(.unknownJSON)
        }
        if root["encrypted"] as? Bool == true || root["encKeyValidation_DO_NOT_EDIT"] != nil {
            return .failure(.encrypted)
        }
        guard let items = root["items"] as? [[String: Any]] else { return .failure(.unknownJSON) }
        var folders: [String: String] = [:]
        for folder in root["folders"] as? [[String: Any]] ?? [] {
            if let id = folder["id"] as? String, let name = folder["name"] as? String { folders[id] = name }
        }
        var plan = ImportPlan(source: "Bitwarden JSON")
        for raw in items {
            if let deleted = raw["deletedDate"], !(deleted is NSNull) {
                plan.skip(.trashed)
                continue
            }
            let name = text(raw, "name")
            let favorite = raw["favorite"] as? Bool ?? false
            let tags = (raw["folderId"] as? String).flatMap { folders[$0] }.map { [$0] } ?? []
            var made: [ImportItem] = []
            switch raw["type"] as? Int {
            case 1:
                let login = raw["login"] as? [String: Any] ?? [:]
                var item = ImportItem(kind: "login", name: name, favorite: favorite, tags: tags)
                item.set("username", text(login, "username"))
                item.set("password", text(login, "password"))
                let uris = login["uris"] as? [[String: Any]] ?? []
                let fillable = uris.filter { ![4, 5].contains($0["match"] as? Int ?? -1) }
                plan.skip(.neverURL, uris.count - fillable.count)
                item.urls(fillable.compactMap { text($0, "uri") })
                if !item.otp(text(login, "totp")) { plan.skip(.badOtp) }
                item.set("notes", text(raw, "notes"))
                fields(raw, into: &item, plan: &plan)
                let passkeys = login["fido2Credentials"] as? [[String: Any]] ?? []
                for key in passkeys {
                    switch passkey(key, name: name, favorite: favorite, tags: tags) {
                    case let .success(passkey): made.append(passkey)
                    case let .failure(reason): plan.skip(reason)
                    }
                }
                // A passkey-only item becomes just its passkeys.
                if !(item.isEmpty && !passkeys.isEmpty) { made.insert(item, at: 0) }
                if (raw["passwordHistory"] as? [Any])?.isEmpty == false { plan.skip(.history) }
            case 2:
                var item = ImportItem(kind: "note", name: name, favorite: favorite, tags: tags)
                item.set("notes", text(raw, "notes"))
                fields(raw, into: &item, plan: &plan)
                made.append(item)
            case 3:
                let card = raw["card"] as? [String: Any] ?? [:]
                let number = text(card, "number")?.filter { !$0.isWhitespace && $0 != "-" }
                guard let number, (12...19).contains(number.count), number.allSatisfy(\.isNumber) else {
                    plan.skip(.cardNumber)
                    continue
                }
                var item = ImportItem(kind: "card", name: name, favorite: favorite, tags: tags)
                item.set("number", number)
                item.set("cardholder", text(card, "cardholderName"))
                item.set("brand", text(card, "brand"))
                item.set("cvv", text(card, "code"))
                if let month = text(card, "expMonth").flatMap({ Int($0) }), let year = text(card, "expYear").flatMap({ Int($0) }) {
                    item.set("expiry", String(format: "%04d-%02d", year < 100 ? 2000 + year : year, month))
                }
                item.set("notes", text(raw, "notes"))
                fields(raw, into: &item, plan: &plan)
                made.append(item)
            case 4:
                let identity = raw["identity"] as? [String: Any] ?? [:]
                var item = ImportItem(kind: "identity", name: name, favorite: favorite, tags: tags)
                for (from, to) in [
                    ("title", "honorific"), ("firstName", "given-name"), ("middleName", "additional-name"),
                    ("lastName", "family-name"), ("company", "organization"), ("email", "email"), ("phone", "phone"),
                    ("address1", "address-line1"), ("address2", "address-line2"), ("address3", "address-line3"),
                    ("city", "city"), ("state", "region"), ("postalCode", "postal-code"), ("country", "country"),
                    ("ssn", "national-id"), ("passportNumber", "passport"), ("licenseNumber", "license"),
                ] {
                    item.set(to, text(identity, from))
                }
                item.extra("username", text(identity, "username"), kind: "text")
                item.set("notes", text(raw, "notes"))
                fields(raw, into: &item, plan: &plan)
                made.append(item)
            case 5:
                let key = raw["sshKey"] as? [String: Any] ?? [:]
                guard let privateKey = text(key, "privateKey") else {
                    plan.skip(.sshKey)
                    continue
                }
                var item = ImportItem(kind: "ssh", name: name, favorite: favorite, tags: tags)
                item.set("private-key", privateKey)
                item.set("public-key", text(key, "publicKey"))
                item.set("fingerprint", text(key, "keyFingerprint"))
                item.set("notes", text(raw, "notes"))
                fields(raw, into: &item, plan: &plan)
                made.append(item)
            default:
                plan.skip(.unknownType)
                continue
            }
            if (raw["attachments"] as? [Any])?.isEmpty == false { plan.skip(.attachment, (raw["attachments"] as? [Any])?.count ?? 0) }
            let kept = made.filter { !$0.isEmpty || $0.name != nil }
            plan.skip(.empty, made.count - kept.count)
            plan.items += kept
        }
        return .success(plan)
    }

    /// Custom fields: hidden ones as secrets, linked ones dropped.
    private static func fields(_ raw: [String: Any], into item: inout ImportItem, plan: inout ImportPlan) {
        for field in raw["fields"] as? [[String: Any]] ?? [] {
            let type = field["type"] as? Int ?? 0
            guard type != 3 else {
                plan.skip(.linkedField)
                continue
            }
            item.extra(text(field, "name") ?? "field", text(field, "value"), kind: type == 1 ? "secret" : "text")
        }
    }

    private static func passkey(_ key: [String: Any], name: String?, favorite: Bool, tags: [String]) -> Result<ImportItem, ImportReason> {
        guard text(key, "keyType") == "public-key", text(key, "keyAlgorithm") == "ECDSA", text(key, "keyCurve") == "P-256" else {
            return .failure(.passkeyAlgorithm)
        }
        guard let rp = text(key, "rpId"), let credential = text(key, "credentialId").flatMap(credentialId),
              let handle = text(key, "userHandle").flatMap(ImportText.data(base64:)),
              let der = text(key, "keyValue").flatMap(ImportText.data(base64:))
        else { return .failure(.passkeyInvalid) }
        return .success(ImportItem.passkey(
            name: name, rpId: rp, userName: text(key, "userName"), userHandle: handle,
            credentialId: credential, privateKeyPkcs8: der, displayName: text(key, "userDisplayName"),
            favorite: favorite, tags: tags
        ))
    }

    /// Bitwarden writes credential ids as a UUID or `b64.`-prefixed base64url.
    private static func credentialId(_ raw: String) -> Data? {
        if raw.hasPrefix("b64.") { return ImportText.data(base64: String(raw.dropFirst(4))) }
        if let uuid = UUID(uuidString: raw) { return withUnsafeBytes(of: uuid.uuid) { Data($0) } }
        return ImportText.data(base64: raw)
    }

    private static func text(_ object: [String: Any], _ key: String) -> String? {
        switch object[key] {
        case let string as String: string.isEmpty ? nil : string
        // A JSON true or false reads as such, not as "1" or "0".
        case let number as NSNumber:
            CFGetTypeID(number) == CFBooleanGetTypeID() ? (number.boolValue ? "true" : "false") : number.stringValue
        default: nil
        }
    }
}