import Foundation

struct RefreshOutcome: Sendable {
    var status: SyncStatus
    var records: [CredentialRecord]
    /// False when any vault failed. Replacing iOS's identities from a partial
    /// list would wipe QuickType suggestions over a transient error.
    var complete: Bool
}

/// Hands vaults to AutoFill: sync (when asked: with other devices directly,
/// and with a remote when one is set), drain
/// the extension's outbox, repack `gen-<n>.pack`, store the fresh
/// `ViewerKeyBundle` in the shared Keychain, write the secret-free manifest,
/// and collect identities for `ASCredentialIdentityStore`.
/// Blocking: call it off the main actor.
enum AutoFillPublisher {
    /// `only` limits the sync and repack to those vaults (an edit touches one);
    /// nil does every vault. Identities always cover every vault.
    static func refresh(
        session: MobileSession, vaults: [MobileVaultInfo], dataDir: URL, syncRemote: Bool, only: Set<String>? = nil
    ) throws -> RefreshOutcome {
        let now = UInt64(Date().timeIntervalSince1970)
        let manifestURL = AppGroup.manifestURL(in: dataDir)
        var manifest = (try? VaultManifest.load(from: manifestURL)) ?? VaultManifest()
        var status = SyncStatus(
            finishedAt: Date(), drained: 0, rejected: 0, pulled: 0, pushed: 0,
            anomalies: [], failures: [], packExpiry: nil
        )
        var gone = Set(vaults.filter { !$0.isMember }.map(\.id))

        // Vaults joined with a code sync with their other devices directly.
        if syncRemote, vaults.contains(where: { $0.isMember && $0.members > 1 }),
           let peers = try? session.syncPeers()
        {
            status.pulled += peers.reduce(0) { $0 + $1.received }
        }

        for vault in vaults where vault.isMember && (only?.contains(vault.id) ?? true) {
            if let error = vault.error {
                status.failures.append("\(vault.name): \(error)")
                continue
            }
            do {
                var repack: MobileRepackResult
                if syncRemote, vault.hasRemote {
                    let report = try session.syncAndRepack(vault: vault.id, nowUnix: 0)
                    status.drained += report.drainedOutbox
                    status.rejected += report.rejectedOutbox
                    status.pulled += report.pulled
                    status.pushed += report.pushed
                    status.anomalies += report.anomalies.map { "\(vault.name): \($0)" }
                    // Never sign new frames or repack after self-rollback; drop
                    // the vault from AutoFill consistently with Forbidden.
                    if report.selfRolledBack {
                        gone.insert(vault.id)
                        continue
                    }
                    if let built = report.repack {
                        repack = built
                    } else {
                        // No repack: this device was removed or the vault is parked,
                        // which repackForAutofill confirms with Forbidden.
                        let built = try session.repackForAutofill(vault: vault.id, nowUnix: 0)
                        status.drained += built.drainedOutbox
                        status.rejected += built.rejectedOutbox
                        repack = built
                    }
                } else {
                    let built = try session.repackForAutofill(vault: vault.id, nowUnix: 0)
                    status.drained += built.drainedOutbox
                    status.rejected += built.rejectedOutbox
                    repack = built
                }
                defer {
                    if !repack.bundle.isEmpty {
                        repack.bundle.resetBytes(in: 0..<repack.bundle.count)
                    }
                }
                try KeychainStore.save(
                    repack.bundle,
                    account: KeychainStore.Account.viewerBundle(vault.id),
                    scope: .shared
                )
                manifest.upsert(
                    VaultManifest.Entry(
                        id: vault.id, name: vault.name,
                        path: VaultManifest.relativePath(of: repack.vaultDir, in: dataDir),
                        generation: repack.generation, itemCount: repack.itemCount,
                        expiresUnix: repack.expiresUnix, isDefault: vault.isDefault
                    ),
                    now: now
                )
            } catch MobileError.Locked {
                throw MobileError.Locked
            } catch let MobileError.Forbidden(message) {
                gone.insert(vault.id)
                status.anomalies.append("\(vault.name): \(message)")
            } catch {
                status.failures.append("\(vault.name): \(ErrorText.describe(error))")
            }
        }

        // Vaults this device lost or no longer holds take their bundles with them.
        let kept = Set(vaults.map(\.id)).subtracting(gone)
        for id in manifest.retain(ids: kept).union(gone) {
            try? KeychainStore.delete(account: KeychainStore.Account.viewerBundle(id), scope: .shared)
        }
        try manifest.save(to: manifestURL)
        AppGroup.protectDirectoryRecursively(at: dataDir)

        let records = try session.listAutofillIdentities().flatMap(Self.records(for:))
        status.packExpiry = manifest.vaults.map(\.expiresUnix).min().map { Date(timeIntervalSince1970: TimeInterval($0)) }
        status.finishedAt = Date()
        return RefreshOutcome(status: status, records: records, complete: status.failures.isEmpty)
    }

    /// The identities one item offers. A login gets one per domain Rust
    /// derives from its URLs (\`login_domains\`: each URL's site plus the sites
    /// sharing its credentials, so \`twitter.com\` also covers \`x.com\`): a
    /// password identity only when it has a password, and a one-time code
    /// when it has TOTP. A passkey gets one. Rust hands over names and ids
    /// only; no password, seed or key ever reaches Swift here.
    static func records(for identity: MobileAutofillIdentity) -> [CredentialRecord] {
        switch identity.kind {
        case "login":
            let user = identity.username ?? ""
            let label = user.isEmpty ? identity.title : user
            return identity.domains.flatMap { host -> [CredentialRecord] in
                var out: [CredentialRecord] = []
                if identity.hasPassword {
                    out.append(CredentialRecord(itemId: identity.itemId, kind: .password(host: host, user: user)))
                }
                if identity.hasTotp {
                    out.append(CredentialRecord(itemId: identity.itemId, kind: .oneTimeCode(host: host, label: label)))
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