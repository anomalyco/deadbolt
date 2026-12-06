import Foundation

struct RefreshOutcome: Sendable {
    var status: SyncStatus
    var records: [CredentialRecord]
    var drained: UInt32
}

/// Hands each vault to AutoFill: sync (when asked and a remote is set),
/// drain the extension's outbox, repack `gen-<n>.pack`, store the fresh
/// `ViewerKeyBundle` in the shared Keychain, write the secret-free manifest,
/// and collect identities for `ASCredentialIdentityStore`.
/// Blocking: call it off the main actor.
enum AutoFillPublisher {
    static func refresh(
        session: MobileSession, vaults: [MobileVaultInfo], dataDir: URL, syncRemote: Bool
    ) throws -> RefreshOutcome {
        let now = UInt64(Date().timeIntervalSince1970)
        let manifestURL = dataDir.appending(path: "vaults.json")
        var manifest = (try? VaultManifest.load(from: manifestURL)) ?? VaultManifest()
        var status = SyncStatus(
            finishedAt: Date(), drained: 0, rejected: 0, pulled: 0, pushed: 0,
            anomalies: [], failures: [], packExpiry: nil
        )
        var records: [CredentialRecord] = []

        for vault in vaults where vault.isMember && vault.error == nil {
            do {
                let repack: MobileRepackResult
                if syncRemote, vault.hasRemote {
                    let report = try session.syncAndRepack(vault: vault.id, nowUnix: 0)
                    status.drained += report.drainedOutbox
                    status.rejected += report.rejectedOutbox
                    status.pulled += report.pulled
                    status.pushed += report.pushed
                    status.anomalies += report.anomalies.map { "\(vault.name): \($0)" }
                    repack = try report.repack ?? session.repackForAutofill(vault: vault.id, nowUnix: 0)
                } else {
                    repack = try session.repackForAutofill(vault: vault.id, nowUnix: 0)
                }
                try KeychainStore.save(repack.bundle, account: KeychainStore.Account.viewerBundle(vault.id))
                manifest.upsert(
                    VaultManifest.Entry(
                        id: vault.id, name: vault.name,
                        path: VaultManifest.relativePath(of: repack.vaultDir, in: dataDir),
                        generation: repack.generation, itemCount: repack.itemCount,
                        expiresUnix: repack.expiresUnix, isDefault: vault.isDefault
                    ),
                    now: now
                )
                let expiry = Date(timeIntervalSince1970: TimeInterval(repack.expiresUnix))
                status.packExpiry = min(status.packExpiry ?? expiry, expiry)
                records += try credentialRecords(session: session, vault: vault.id)
            } catch {
                status.failures.append("\(vault.name): \(ErrorText.describe(error))")
            }
        }
        manifest.retain(ids: Set(vaults.map(\.id)))
        try manifest.save(to: manifestURL)
        status.finishedAt = Date()
        return RefreshOutcome(status: status, records: records, drained: status.drained)
    }

    /// Every login and passkey in `vault` as secret-free AutoFill identities.
    static func credentialRecords(session: MobileSession, vault: String) throws -> [CredentialRecord] {
        var records: [CredentialRecord] = []
        for kind in ["login", "passkey"] {
            let items = try session.listItems(
                vault: vault, query: [], kind: kind, tags: [], favoritesOnly: false, deleted: false
            )
            for item in items {
                guard let detail = try? session.getItem(vault: vault, itemIdOrQuery: item.id, deleted: false) else {
                    continue
                }
                records += Self.records(for: detail)
            }
        }
        return records
    }

    /// The identities one item offers: a password (and a one-time code) per
    /// URL for a login, one passkey for a passkey. Only names leave here.
    static func records(for detail: MobileItemDetail) -> [CredentialRecord] {
        func field(_ name: String) -> String? {
            detail.fields.first { $0.name == name && !$0.value.isEmpty }?.value
        }
        switch detail.kind {
        case "login":
            let user = field("username") ?? ""
            let hasPassword = field("password") != nil
            let sites = detail.fields.filter { $0.kind == "url" && !$0.value.isEmpty }.map(\.value)
            return sites.flatMap { site -> [CredentialRecord] in
                var out: [CredentialRecord] = []
                if hasPassword { out.append(CredentialRecord(itemId: detail.id, kind: .password(site: site, user: user))) }
                if detail.hasTotp {
                    let label = user.isEmpty ? detail.label : user
                    out.append(CredentialRecord(itemId: detail.id, kind: .oneTimeCode(site: site, label: label)))
                }
                return out
            }
        case "passkey":
            guard let rpId = field("rp-id"),
                  let credentialId = field("credential-id").flatMap(Base64URL.decode),
                  let userHandle = field("user-handle").flatMap(Base64URL.decode)
            else { return [] }
            let userName = field("username") ?? field("display-name") ?? detail.label
            return [CredentialRecord(
                itemId: detail.id,
                kind: .passkey(rpId: rpId, userName: userName, credentialId: credentialId, userHandle: userHandle)
            )]
        default:
            return []
        }
    }
}