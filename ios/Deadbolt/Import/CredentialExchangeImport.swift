import AuthenticationServices
import Foundation

/// Maps what another app exported through Credential Exchange onto
/// Deadbolt's item kinds: logins (with their code and notes), passkeys,
/// cards, identities, SSH keys, Wi-Fi, API keys and documents. Collections
/// become tags. Lives in memory only, for as long as the review is open.
enum CredentialExchangeImport {
    /// Collections nested deeper than this become tags of their ancestor at
    /// this depth; nothing a real app exports goes near it.
    static let maxDepth = 16

    static func plan(_ data: ASExportedCredentialData) -> ImportPlan {
        var plan = ImportPlan(source: ImportText.itemName(data.exporterDisplayName) ?? "Another app")
        for account in data.accounts {
            var collectionTags: [Data: [String]] = [:]
            func walk(_ collections: [ASImportableCollection], path: String?, depth: Int) {
                guard depth < maxDepth else { return }
                for collection in collections {
                    let title = collection.title.replacingOccurrences(of: "/", with: " ")
                    let tag = path.map { "\($0)/\(title)" } ?? title
                    for linked in collection.items { collectionTags[linked.item, default: []].append(tag) }
                    walk(collection.subcollections, path: tag, depth: depth + 1)
                }
            }
            walk(account.collections, path: nil, depth: 0)
            for (index, item) in account.items.enumerated() {
                guard plan.items.count < ImportPlan.maxItems else {
                    plan.skip(.overLimit, account.items.count - index)
                    break
                }
                map(item, tags: item.tags + (collectionTags[item.id] ?? []), into: &plan)
            }
        }
        return plan
    }

    private static func map(_ source: ASImportableItem, tags: [String], into plan: inout ImportPlan) {
        let title = source.title
        func make(_ kind: String) -> ImportItem { ImportItem(kind: kind, name: title, favorite: source.favorite, tags: tags) }
        let urls = source.scope?.urls.map(\.absoluteString) ?? []
        var login: ImportItem?
        var others: [ImportItem] = []
        var notes: [String] = []
        var custom: [ASImportableEditableField] = []
        var identity: ImportItem?
        var passkeys: [ASImportableCredential.Passkey] = []

        for credential in source.credentials {
            switch credential {
            case let .basicAuthentication(basic):
                var item = login ?? make("login")
                if item.value("username") == nil, item.value("password") == nil {
                    item.set("username", value(basic.userName))
                    item.set("password", value(basic.password))
                } else {
                    item.extra("username", value(basic.userName), kind: "text")
                    item.extra("password", value(basic.password), kind: "secret")
                }
                login = item
            case let .totp(totp):
                var item = login ?? make("login")
                item.set("username", totp.userName)
                let uri = OtpLink.uri(
                    secret: totp.secret, issuer: totp.issuer ?? title, account: totp.userName,
                    algorithm: totp.algorithm.rawValue, digits: Int(totp.digits), period: Int(totp.period)
                )
                if !item.otp(uri) { plan.skip(.badOtp) }
                login = item
            case let .passkey(passkey):
                passkeys.append(passkey)
                others.append(ImportItem.passkey(
                    name: title, rpId: passkey.relyingPartyIdentifier, userName: passkey.userName,
                    userHandle: passkey.userHandle, credentialId: passkey.credentialID,
                    privateKeyPkcs8: passkey.key, displayName: passkey.userDisplayName,
                    favorite: source.favorite, tags: tags
                ))
            case let .note(note):
                if let text = value(note.content) { notes.append(text) }
            case let .creditCard(card):
                let number = value(card.number)?.filter { !$0.isWhitespace && $0 != "-" }
                guard let number, (12...19).contains(number.count), number.allSatisfy(\.isNumber) else {
                    plan.skip(.cardNumber)
                    continue
                }
                var item = make("card")
                item.set("number", number)
                item.set("cardholder", value(card.fullName))
                item.set("brand", value(card.cardType))
                item.set("cvv", value(card.verificationNumber))
                item.set("pin", value(card.pin))
                item.set("expiry", value(card.expiryDate).map { String($0.prefix(7)) })
                item.extra("valid-from", value(card.validFrom), kind: "text")
                others.append(item)
            case let .address(address):
                var item = identity ?? make("identity")
                let lines = (value(address.streetAddress) ?? "").split(whereSeparator: \.isNewline).map(String.init)
                for (index, line) in lines.prefix(3).enumerated() { item.set("address-line\(index + 1)", line) }
                item.set("postal-code", value(address.postalCode))
                item.set("city", value(address.city))
                item.set("region", value(address.territory))
                item.set("country", value(address.country))
                item.set("phone", value(address.telephone))
                identity = item
            case let .personName(name):
                var item = identity ?? make("identity")
                item.set("honorific", value(name.title))
                item.set("given-name", value(name.given))
                item.set("nickname", value(name.givenInformal))
                item.set("additional-name", value(name.given2))
                let family = [value(name.surnamePrefix), value(name.surname), value(name.surname2)].compactMap { $0 }
                item.set("family-name", family.isEmpty ? nil : family.joined(separator: " "))
                item.extra("credentials", value(name.credentials), kind: "text")
                item.extra("generation", value(name.generation), kind: "text")
                identity = item
            case let .sshKey(key):
                guard !key.privateKey.isEmpty else {
                    plan.skip(.sshKey)
                    continue
                }
                var item = make("ssh")
                item.set("private-key", ImportText.pem(key.privateKey))
                item.set("comment", key.keyComment)
                item.extra("created", value(key.creationDate), kind: "text")
                item.extra("expires", value(key.expiryDate), kind: "text")
                others.append(item)
            case let .wifi(wifi):
                var item = make("wifi")
                item.set("ssid", value(wifi.ssid))
                item.set("password", value(wifi.passphrase))
                item.set("security", value(wifi.networkSecurityType))
                if value(wifi.hidden) == "true" { item.extra("hidden", "Yes", kind: "text") }
                others.append(item)
            case let .apiKey(api):
                var item = make("api")
                item.set("credential", value(api.key))
                item.set("username", value(api.userName))
                item.set("type", value(api.keyType))
                item.set("url", value(api.url))
                item.set("expires", value(api.expiryDate).flatMap(ImportText.day))
                item.extra("valid-from", value(api.validFrom), kind: "text")
                others.append(item)
            case let .driversLicense(license):
                var item = make("driver-license")
                item.set("full-name", value(license.fullName))
                item.set("number", value(license.licenseNumber))
                item.set("class", value(license.licenseClass))
                item.set("state", value(license.territory))
                item.set("country", value(license.country))
                item.set("birthday", value(license.birthDate).flatMap(ImportText.day))
                item.set("expires", value(license.expiryDate).map { String($0.prefix(7)) })
                item.extra("issued", value(license.issueDate), kind: "text")
                item.extra("issuing-authority", value(license.issuingAuthority), kind: "text")
                others.append(item)
            case let .passport(passport):
                var item = make("passport")
                item.set("full-name", value(passport.fullName))
                item.set("number", value(passport.passportNumber))
                item.set("type", value(passport.passportType))
                item.set("issuing-country", value(passport.issuingCountry))
                item.set("issuing-authority", value(passport.issuingAuthority))
                item.set("nationality", value(passport.nationality))
                item.set("sex", value(passport.sex))
                item.set("birthday", value(passport.birthDate).flatMap(ImportText.day))
                item.set("birthplace", value(passport.birthPlace))
                item.set("issued", value(passport.issueDate).flatMap(ImportText.day))
                item.set("expires", value(passport.expiryDate).flatMap(ImportText.day))
                item.extra("national-id", value(passport.nationalIdentificationNumber), kind: "secret")
                others.append(item)
            case let .identityDocument(document):
                var item = make("id-document")
                item.set("full-name", value(document.fullName))
                item.set("number", value(document.documentNumber))
                item.set("country", value(document.issuingCountry))
                item.set("issued", value(document.issueDate).flatMap(ImportText.day))
                item.set("expires", value(document.expiryDate).flatMap(ImportText.day))
                item.extra("identification-number", value(document.identificationNumber), kind: "secret")
                item.extra("nationality", value(document.nationality), kind: "text")
                item.extra("birthday", value(document.birthDate), kind: "text")
                item.extra("birthplace", value(document.birthPlace), kind: "text")
                item.extra("sex", value(document.sex), kind: "text")
                item.extra("issuing-authority", value(document.issuingAuthority), kind: "text")
                others.append(item)
            case let .customFields(fields):
                custom += fields.fields
            case .generatedPassword:
                plan.skip(.generated)
            case .itemReference:
                break
            @unknown default:
                plan.skip(.unknownType)
            }
        }

        if let item = login, notes.isEmpty, custom.isEmpty, Self.onlyNamesAPasskeyUser(item, passkeys) {
            login = nil
        }
        if var item = login {
            item.urls(urls.isEmpty ? Self.sitesWithoutScope(passkeys, title: title) : urls)
            login = item
        }
        // Notes and custom fields go with the item's main credential, or
        // make a secure note of their own.
        var items = [login, identity].compactMap { $0 } + others
        if items.isEmpty, !(notes.isEmpty && custom.isEmpty) {
            var note = make("note")
            if !urls.isEmpty { note.extra("url", urls.first, kind: "url") }
            items.append(note)
        }
        if let index = items.firstIndex(where: { $0.kind != "passkey" }) {
            if !notes.isEmpty { items[index].set("notes", notes.joined(separator: "\n\n")) }
            for field in custom {
                items[index].extra(field.label ?? "field", field.value, kind: field.fieldType == .concealedString ? "secret" : "text")
            }
        }
        plan.items += items.filter { !$0.isEmpty }
        plan.skip(.empty, items.filter(\.isEmpty).count)
    }

    /// Apple Passwords exports items without a scope, so a login's website
    /// comes from its passkeys' relying parties, else a title that is a bare host.
    private static func sitesWithoutScope(_ passkeys: [ASImportableCredential.Passkey], title: String) -> [String] {
        let relyingParties = passkeys.map { $0.relyingPartyIdentifier.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        if !relyingParties.isEmpty { return relyingParties.map { "https://\($0)" } }
        let title = title.trimmingCharacters(in: .whitespaces)
        guard title.contains("."), !title.contains(where: \.isWhitespace),
              let url = URL(string: "https://\(title)"), url.host()?.lowercased() == title.lowercased(), url.path().isEmpty
        else { return [] }
        return ["https://\(title)"]
    }

    private static func onlyNamesAPasskeyUser(_ login: ImportItem, _ passkeys: [ASImportableCredential.Passkey]) -> Bool {
        guard let user = login.value("username")?.lowercased(), login.fields.allSatisfy({ $0.name == "username" }) else { return false }
        return passkeys.contains { $0.userName.lowercased() == user }
    }

    private static func value(_ field: ASImportableEditableField?) -> String? {
        guard let value = field?.value else { return nil }
        return ImportText.value(value, keepsSpacing: field?.fieldType == .concealedString)
    }

    private static func day(_ date: Date) -> String {
        ItemFields.storage(date)
    }
}