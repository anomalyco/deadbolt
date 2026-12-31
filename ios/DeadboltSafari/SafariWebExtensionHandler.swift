import Foundation
import os
import SafariServices

/// Box for forwarding `NSExtensionContext` into an async task under Swift 6
/// complete concurrency checking.
private final class RequestContextBox: @unchecked Sendable {
    let context: NSExtensionContext
    init(_ context: NSExtensionContext) { self.context = context }
}

/// Native message handler for Deadbolt's iOS/iPadOS Safari Web Extension.
///
/// Receives `lookup_site` and `fill` dictionaries sent via
/// `browser.runtime.sendNativeMessage`, authenticates with Face ID through
/// `SafariVaultLoader`, reads only the viewer pack (DeadboltCore's viewer calls),
/// and completes the request without holding any session state.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private static let log = Logger(subsystem: "anomaly.deadbolt.ios.safari", category: "handler")

    private static let allowedWant: Set<String> = ["username", "password", "totp"]

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let rawMessage = item?.userInfo?[SFExtensionMessageKey]
        let parsed = Self.parseRequest(rawMessage)
        Self.respond(to: parsed, in: RequestContextBox(context))
    }

    private static func respond(to request: Request, in box: RequestContextBox) {
        Task.detached {
            let reply = await handle(request)
            finish(box.context, with: reply)
        }
    }

    // MARK: - Request parsing

    private enum Request: Sendable {
        case lookupSite(origin: String, host: String)
        case fill(origin: String, host: String, vaultId: String, itemId: String, want: Set<String>)
        case invalid(String)
    }

    private static func parseRequest(_ raw: Any?) -> Request {
        guard let dict = raw as? [String: Any], let type = dict["type"] as? String else {
            return .invalid("Missing request type.")
        }
        switch type {
        case "lookup_site":
            guard let rawOrigin = dict["origin"] as? String,
                  let (origin, host) = parseFillableOrigin(rawOrigin)
            else {
                return .invalid("A secure page origin is required.")
            }
            return .lookupSite(origin: origin, host: host)

        case "fill":
            guard let rawOrigin = dict["origin"] as? String,
                  let (origin, host) = parseFillableOrigin(rawOrigin)
            else {
                return .invalid("A secure page origin is required.")
            }
            guard let ref = dict["ref"] as? String,
                  let (vaultId, itemId) = parseRef(ref)
            else {
                return .invalid("Invalid login reference.")
            }
            guard let list = dict["want"] as? [String],
                  !list.isEmpty,
                  list.allSatisfy({ allowedWant.contains($0) })
            else {
                return .invalid("A valid list of fill fields is required.")
            }
            let want = Set(list)
            return .fill(origin: origin, host: host, vaultId: vaultId, itemId: itemId, want: want)

        default:
            return .invalid("Unsupported request type.")
        }
    }

    /// Accepts only a bare origin (`https://host[:port]`, or `http://` on
    /// local development hosts) with no path, query, fragment or userinfo.
    private static func parseFillableOrigin(_ raw: String) -> (origin: String, host: String)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 512,
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let rawHost = components.host, !rawHost.isEmpty,
              components.user == nil, components.password == nil,
              components.path.isEmpty, components.query == nil, components.fragment == nil
        else {
            return nil
        }
        let host = rawHost.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return nil }
        switch scheme {
        case "https":
            break
        case "http":
            guard isLocalHost(host) else { return nil }
        default:
            return nil
        }
        let authorityHost = (host.contains(":") && !(host.hasPrefix("[") && host.hasSuffix("]")))
            ? "[\(host)]"
            : host
        let port = components.port.map { ":\($0)" } ?? ""
        return ("\(scheme)://\(authorityHost)\(port)", host)
    }

    private static func isLocalHost(_ host: String) -> Bool {
        host == "localhost"
            || host == "127.0.0.1"
            || host.hasSuffix(".localhost")
            || host.hasSuffix(".test")
    }

    /// Parses `"<64 lowercase hex vaultId>:<32 lowercase hex itemId>"`.
    private static func parseRef(_ ref: String) -> (vaultId: String, itemId: String)? {
        let parts = ref.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let vaultId = String(parts[0])
        let itemId = String(parts[1])
        guard isLowerHex(vaultId, length: 64), isLowerHex(itemId, length: 32) else { return nil }
        return (vaultId, itemId)
    }

    private static func isLowerHex(_ s: String, length: Int) -> Bool {
        guard s.count == length else { return false }
        return s.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
        }
    }

    // MARK: - Dispatch

    private enum Reply: Sendable {
        case lookupSite(site: String, accounts: [AccountPayload])
        case fill(username: String?, password: String?, totp: String?)
        case error(code: String, message: String)

        func dictionary() -> [String: Any] {
            switch self {
            case let .lookupSite(site, accounts):
                return [
                    "type": "lookup_site",
                    "site": site,
                    "accounts": accounts.map { $0.dictionary() },
                ]
            case let .fill(username, password, totp):
                var out: [String: Any] = ["type": "fill"]
                if let username { out["username"] = username }
                if let password { out["password"] = password }
                if let totp { out["totp"] = totp }
                return out
            case let .error(code, message):
                return [
                    "type": "error",
                    "code": code,
                    "message": message,
                ]
            }
        }
    }

    private struct AccountPayload: Sendable {
        let ref: String
        let vault: String
        let title: String
        let username: String?
        let hasPassword: Bool
        let hasTotp: Bool
        let urls: [String]

        func dictionary() -> [String: Any] {
            var out: [String: Any] = [
                "ref": ref,
                "vault": vault,
                "title": title,
                "hasPassword": hasPassword,
                "hasTotp": hasTotp,
                "urls": urls,
            ]
            if let username, !username.isEmpty {
                out["username"] = username
            }
            return out
        }
    }

    private static func handle(_ request: Request) async -> Reply {
        switch request {
        case let .invalid(message):
            return .error(code: "bad_request", message: message)

        case let .lookupSite(origin, host):
            do {
                let accounts = try await SafariVaultLoader.withVaults(
                    reason: String(localized: "Show logins for \(host)")
                ) { vaults in
                    var seen = Set<String>()
                    var list: [AccountPayload] = []
                    for vault in vaults {
                        let hits: [ViewerHit]
                        do {
                            hits = try vault.handle.lookupSite(query: origin)
                        } catch ViewerError.InvalidInput {
                            continue
                        }
                        for hit in hits where hit.passkeyRpId == nil && (hit.hasPassword || hit.hasTotp) {
                            let ref = "\(vault.entry.id):\(hit.itemId)"
                            guard seen.insert(ref).inserted else { continue }
                            list.append(AccountPayload(
                                ref: ref,
                                vault: vault.entry.name,
                                title: hit.title,
                                username: hit.username,
                                hasPassword: hit.hasPassword,
                                hasTotp: hit.hasTotp,
                                urls: hit.urls
                            ))
                        }
                    }
                    return list
                }
                return .lookupSite(site: host, accounts: accounts)
            } catch {
                log.notice("lookup_site failed: \(error.code, privacy: .public)")
                return .error(code: error.code, message: error.message)
            }

        case let .fill(origin, host, vaultId, itemId, want):
            do {
                let filled = try await SafariVaultLoader.withVaults(
                    reason: String(localized: "Fill login for \(host)"),
                    vaultId: vaultId
                ) { vaults -> (String?, String?, String?) in
                    guard let vault = vaults.first else {
                        throw SafariVaultError.notFound(String(localized: "That vault isn't available on this device."))
                    }
                    let hits = try vault.handle.lookupSite(query: origin)
                    guard let hit = hits.first(where: { $0.itemId == itemId && $0.passkeyRpId == nil }) else {
                        if try vault.handle.lookupItem(itemId: itemId) != nil {
                            throw SafariVaultError.domainMismatch(String(localized: "That login doesn't belong to this site."))
                        }
                        throw SafariVaultError.notFound(String(localized: "That login is no longer in this vault."))
                    }

                    let username: String? = want.contains("username")
                        ? hit.username.flatMap { $0.isEmpty ? nil : $0 }
                        : nil

                    var password: String?
                    if want.contains("password"), hit.hasPassword {
                        let secret = try vault.handle.fillSecret(itemId: itemId)
                        password = secret.password()
                    }

                    let nowMs = SafariVaultLoader.nowMs
                    let nowUnix = nowMs / 1000
                    var totp: String?
                    if want.contains("totp"), hit.hasTotp {
                        totp = try vault.handle.totpCode(itemId: itemId, nowUnix: nowUnix)?.code
                    }

                    _ = try? vault.handle.touchUsed(itemId: itemId, usedUnix: nowUnix, nowMs: nowMs)
                    return (username, password, totp)
                }
                return .fill(username: filled.0, password: filled.1, totp: filled.2)
            } catch {
                log.notice("fill failed: \(error.code, privacy: .public)")
                return .error(code: error.code, message: error.message)
            }
        }
    }

    private static func finish(_ context: NSExtensionContext, with reply: Reply) {
        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: reply.dictionary()]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
