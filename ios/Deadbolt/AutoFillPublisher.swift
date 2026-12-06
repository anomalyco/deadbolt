import Foundation

struct RefreshOutcome: Sendable {
    var status: SyncStatus
    var records: [CredentialRecord]
    var drained: UInt32
    /// False when any vault failed. Replacing iOS's identities from a partial
    /// list would wipe QuickType suggestions over a transient error.
    var complete: Bool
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
        var gone: Set<String> = []

        for vault in vaults {
            guard vault.isMember else {
                gone.insert(vault.id)
                continue
            }
            if let error = vault.error {
                status.failures.append("\(vault.name): \(error)")
                continue
            }
            do {
                let repack: MobileRepackResult
                if syncRemote, vault.hasRemote {
                    let report = try session.syncAndRepack(vault: vault.id, nowUnix: 0)
                    status.drained += report.drainedOutbox
                    status.rejected += report.rejectedOutbox
                    status.pulled += report.pulled
                    status.pushed += report.pushed
                    status.anomalies += report.anomalies.map { "\(vault.name): \($0)" }
                    // No repack: this device was removed or the vault is parked,
                    // which repackForAutofill confirms with Forbidden.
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
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch MobileError.Forbidden {
                gone.insert(vault.id)
                status.anomalies.append("\(vault.name): this iPhone can no longer open it; AutoFill dropped it")
            } catch {
                status.failures.append("\(vault.name): \(ErrorText.describe(error))")
            }
        }

        // Vaults this device lost or no longer holds take their bundles with them.
        let kept = Set(vaults.map(\.id)).subtracting(gone)
        for id in manifest.retain(ids: kept).union(gone) {
            try? KeychainStore.delete(account: KeychainStore.Account.viewerBundle(id))
        }
        try manifest.save(to: manifestURL)

        let records = try session.listAutofillIdentities().flatMap(Self.records(for:))
        status.finishedAt = Date()
        return RefreshOutcome(status: status, records: records, drained: status.drained, complete: status.failures.isEmpty)
    }

    /// The identities one item offers: a password (and a one-time code) per
    /// site for a login, one passkey for a passkey. Rust hands over names and
    /// ids only; no password, seed or key ever reaches Swift here.
    static func records(for identity: MobileAutofillIdentity) -> [CredentialRecord] {
        switch identity.kind {
        case "login":
            let user = identity.username ?? ""
            return identity.urls.flatMap { site -> [CredentialRecord] in
                var out = [CredentialRecord(itemId: identity.itemId, kind: .password(site: site, user: user))]
                if identity.hasTotp {
                    let label = user.isEmpty ? identity.title : user
                    out.append(CredentialRecord(itemId: identity.itemId, kind: .oneTimeCode(site: site, label: label)))
                }
                return out
            }
        case "passkey":
            guard let rpId = identity.rpId, let credentialId = identity.credentialId,
                  let userHandle = identity.userHandle
            else { return [] }
            return [CredentialRecord(
                itemId: identity.itemId,
                kind: .passkey(rpId: rpId, userName: identity.username ?? identity.title,
                               credentialId: credentialId, userHandle: userHandle)
            )]
        default:
            return []
        }
    }
}