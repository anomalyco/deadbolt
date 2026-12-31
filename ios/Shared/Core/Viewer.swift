import Foundation

/// The AutoFill and Safari extensions' read-only view of one vault: the app's last
/// viewer pack, opened with the key bundle the app left in the shared Keychain. No KDF,
/// no network; new logins go to the vault's outbox for the app to merge.
final class ViewerHandle: @unchecked Sendable {
    private let handle: String

    private init(handle: String) { self.handle = handle }

    deinit { try? Core.run("viewer_close", ["viewer": handle]) }

    private struct Opened: Decodable { let viewer: String }

    static func open(vaultDir: String, bundle: Data, nowUnix: UInt64) throws -> ViewerHandle {
        try viewerCore {
            do {
                let opened = try Core.call(
                    "viewer_open", ["vault_dir": vaultDir, "bundle": Core.hex(bundle), "now": nowUnix], as: Opened.self
                )
                return ViewerHandle(handle: opened.viewer)
            } catch let failure as CoreFailure where failure.code == "not_found" || failure.code == "io" {
                throw ViewerError.PackNotFound
            } catch let failure as CoreFailure where failure.code == "invalid_input" {
                throw ViewerError.InvalidBundle
            }
        }
    }

    private func call<T: Decodable>(_ op: String, _ args: [String: Any] = [:], as type: T.Type = T.self) throws -> T {
        try viewerCore {
            var body = args
            body["viewer"] = handle
            return try Core.call(op, body, as: type)
        }
    }

    private struct Hit: Decodable {
        let itemId: String
        let title: String
        let username: String?
        let urls: [String]
        let hasPassword: Bool
        let hasTotp: Bool

        var viewerHit: ViewerHit {
            ViewerHit(
                itemId: itemId, title: title, username: username, urls: urls, passkeyRpId: nil,
                passkeyCredentialId: nil, passkeyUserHandle: nil, hasPassword: hasPassword, hasTotp: hasTotp
            )
        }
    }

    func list() throws -> [ViewerHit] { try lookupSite(query: "") }

    func lookupSite(query: String) throws -> [ViewerHit] {
        try call("viewer_lookup", ["query": query], as: [Hit].self).map(\.viewerHit)
    }

    func lookupRp(rpId: String) throws -> [ViewerHit] { [] }

    func lookupItem(itemId: String) throws -> ViewerHit? {
        do { return try call("viewer_item", ["id": itemId], as: Hit.self).viewerHit } catch ViewerError.NotFound {
            return nil
        }
    }

    struct Fill: Decodable {
        let username: String
        let password: String
        let totp: MobileTotp?
        let notes: String
    }

    fileprivate func fill(itemId: String, nowMs: UInt64) throws -> Fill {
        try call("viewer_fill", ["id": itemId, "now_ms": nowMs], as: Fill.self)
    }

    func fillSecret(itemId: String) throws -> ViewerSecret {
        let fill = try fill(itemId: itemId, nowMs: Core.nowMs())
        return ViewerSecret(viewer: self, itemId: itemId, password: fill.password.isEmpty ? nil : fill.password, hasTotp: fill.totp != nil)
    }

    func totpCode(itemId: String, nowUnix: UInt64) throws -> ViewerTotp? {
        try fill(itemId: itemId, nowMs: nowUnix * 1000).totp.map(ViewerTotp.init)
    }

    func touchUsed(itemId: String, usedUnix: UInt64, nowMs: UInt64) throws -> String { "" }

    func signPasskey(itemId: String, rpId: String, clientDataHash: Data, verified: Bool, nowMs: UInt64) throws -> ViewerPasskeyAssertion {
        throw ViewerError.InvalidInput(message: String(localized: "Passkeys aren't available in this version of Deadbolt yet."))
    }

    func createPasskey(req: OutboxPasskeyRequest, verified: Bool, nowMs: UInt64) throws -> ViewerPasskeyCreated {
        throw ViewerError.InvalidInput(message: String(localized: "Passkeys aren't available in this version of Deadbolt yet."))
    }

    /// Queues a new or updated login for the app to merge on its next unlock.
    func queueLoginWithItemId(login: OutboxLogin, nowMs: UInt64) throws -> QueuedLogin {
        try viewerCore {
            try Core.run("viewer_queue_login", [
                "viewer": handle,
                "login": [
                    "title": login.title ?? "", "username": login.username, "password": login.password,
                    "url": login.url, "item_id": login.targetItemId ?? "",
                ] as [String: Any],
            ])
        }
        return QueuedLogin(entryName: "", createdItemId: login.targetItemId ?? "")
    }
}

/// One item's secrets, read from the viewer pack when the user picks it.
final class ViewerSecret: @unchecked Sendable {
    let itemId: String
    private let viewer: ViewerHandle
    private let secret: String?
    private let hasTotp: Bool

    fileprivate init(viewer: ViewerHandle, itemId: String, password: String?, hasTotp: Bool) {
        self.viewer = viewer
        self.itemId = itemId
        self.secret = password
        self.hasTotp = hasTotp
    }

    func password() -> String? { secret }

    func totp(nowUnix: UInt64) throws -> ViewerTotp? {
        guard hasTotp else { return nil }
        return try viewer.totpCode(itemId: itemId, nowUnix: nowUnix)
    }

    func totpCode(nowUnix: UInt64) throws -> String? { try totp(nowUnix: nowUnix)?.code }
}

extension ViewerTotp {
    init(_ totp: MobileTotp) {
        self.init(code: totp.code, period: totp.period, remainingSecs: UInt32((totp.remainingMs + 999) / 1000))
    }
}

func viewerBundleUsable(bundle: Data, nowUnix: UInt64) -> Bool {
    (try? Core.call("bundle_usable", ["bundle": Core.hex(bundle), "now": nowUnix], as: Bool.self)) ?? false
}

func viewerGeneratePassword(length: UInt32, symbols: Bool, url: String?) throws -> String {
    try viewerCore { try Core.call("gen_password", ["length": length, "symbols": symbols], as: String.self) }
}

/// Strong, alphanumeric and passphrase candidates for the system's password prompt.
/// Site password rules aren't applied yet; every candidate uses the default classes.
func viewerGeneratePasswordCandidates(req: PasswordGenerationRequest) throws -> [GeneratedPasswordCandidate] {
    try viewerCore {
        [
            GeneratedPasswordCandidate(kind: .strong, value: try Core.call("gen_password", ["length": 20], as: String.self)),
            GeneratedPasswordCandidate(
                kind: .alphanumeric, value: try Core.call("gen_password", ["length": 20, "symbols": false], as: String.self)
            ),
            GeneratedPasswordCandidate(kind: .passphrase, value: try Core.call("gen_password", ["words": 5], as: String.self)),
        ]
    }
}