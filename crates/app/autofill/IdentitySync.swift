// Synchronizes non-secret credential lookup metadata into macOS's
// `ASCredentialIdentityStore` (`docs/autofill.md`).
//
// Passwords, OTP seeds/codes, passkey private keys, notes, and custom fields
// never enter `ASCredentialIdentityStore`.

import AuthenticationServices
import Darwin
import Foundation

public protocol IdentityStoreProviding: Sendable {
    func isEnabled() async -> Bool
    func replaceIdentities(_ snapshot: AutofillIdentitiesReply) async throws
    func removeAllIdentities() async throws
}

public struct SystemIdentityStoreAdapter: IdentityStoreProviding {
    public init() {}

    public func isEnabled() async -> Bool {
        let state = await ASCredentialIdentityStore.shared.state()
        return state.isEnabled
    }

    public func replaceIdentities(_ snapshot: AutofillIdentitiesReply) async throws {
        var entries: [any ASCredentialIdentity] = snapshot.passwords.map { item in
            let service = ASCredentialServiceIdentifier(
                identifier: item.domain,
                type: .domain
            )
            let identity = ASPasswordCredentialIdentity(
                serviceIdentifier: service,
                user: item.username,
                recordIdentifier: item.recordId
            )
            identity.rank = Int(clamping: item.rank)
            return identity
        }
        for item in snapshot.passkeys {
            guard let credential = Data(base64URL: item.credentialId),
                  let handle = Data(base64URL: item.userHandle) else { continue }
            let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: item.rpId,
                userName: item.username, credentialID: credential, userHandle: handle,
                recordIdentifier: item.recordId)
            identity.rank = Int(clamping: item.rank)
            entries.append(identity)
        }
        if #available(macOS 15.0, *) {
            for item in snapshot.oneTimeCodes {
                let identity = ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: item.domain, type: .domain),
                    label: item.label, recordIdentifier: item.recordId)
                identity.rank = Int(clamping: item.rank)
                entries.append(identity)
            }
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            ASCredentialIdentityStore.shared.replaceCredentialIdentities(entries) { ok, error in
                if ok {
                    cont.resume(returning: ())
                } else {
                    cont.resume(
                        throwing: error ?? NSError(
                            domain: ASCredentialIdentityStoreErrorDomain,
                            code: ASCredentialIdentityStoreError.internalError.rawValue
                        )
                    )
                }
            }
        }
    }

    public func removeAllIdentities() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            ASCredentialIdentityStore.shared.removeAllCredentialIdentities { ok, error in
                if ok {
                    cont.resume(returning: ())
                } else {
                    cont.resume(
                        throwing: error ?? NSError(
                            domain: ASCredentialIdentityStoreErrorDomain,
                            code: ASCredentialIdentityStoreError.internalError.rawValue
                        )
                    )
                }
            }
        }
    }
}

public protocol IdentityHashPersisting: Sendable {
    func readHash() -> String?
    func writeHash(_ hash: String)
    func clearHash()
}

public struct FileIdentityHashStore: IdentityHashPersisting {
    public let fileURL: URL?

    public init(fileURL: URL?) {
        self.fileURL = fileURL
    }

    public static func live() -> FileIdentityHashStore {
        let url = AppGroupContainer.socketURL()?.deletingLastPathComponent()
            .appendingPathComponent("identities-v2.hash", isDirectory: false)
        return FileIdentityHashStore(fileURL: url)
    }

    public func readHash() -> String? {
        guard let fileURL,
              let data = try? Data(contentsOf: fileURL),
              let raw = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public func writeHash(_ hash: String) {
        guard let fileURL else { return }
        let data = Data((hash + "\n").utf8)
        try? data.write(to: fileURL, options: .atomic)
        _ = fileURL.path.withCString { Darwin.chmod($0, mode_t(0o600)) }
    }

    public func clearHash() {
        guard let fileURL else { return }
        try? FileManager.default.removeItem(at: fileURL)
    }
}

public final class IdentitySyncer: @unchecked Sendable {
    public let store: any IdentityStoreProviding
    public let hashStore: any IdentityHashPersisting

    /// Guards `state`, and is never held across an `await`.
    private let lock = NSLock()
    private var state = State()

    private struct State {
        /// The last sync queued: the next one waits for it, so two can't
        /// interleave their reads and writes (or their hashes).
        var tail: Task<Bool, Never>?
        /// Every sync still running or queued, by id: a dismissal ends all of
        /// them, not only the last one queued.
        var active: [UUID: Task<Bool, Never>] = [:]
        /// Bumped by `cancelInFlightWork`: a sync that began before it writes
        /// nothing.
        var generation = 0
    }

    public init(
        store: any IdentityStoreProviding = SystemIdentityStoreAdapter(),
        hashStore: any IdentityHashPersisting = FileIdentityHashStore.live()
    ) {
        self.store = store
        self.hashStore = hashStore
    }

    private func withState<T>(_ body: (inout State) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&state)
    }

    /// Whether this sync may still write: its task is alive and no dismissal
    /// ended it.
    private func isCurrent(_ generation: Int) -> Bool {
        !Task.isCancelled && withState { $0.generation == generation }
    }

    /// Syncs `ASCredentialIdentityStore` from `autofill-identities` when the
    /// store is enabled and `reportedHash` differs from the last synced hash.
    /// Pass `reportedHash: nil` to force a check against the daemon.
    ///
    /// One sync at a time: a call that arrives while one runs waits for it,
    /// then checks its own hash, so an older snapshot can never write its
    /// hash over a newer one.
    @discardableResult
    public func syncIfNeeded(
        client: any AutofillDaemonClient,
        reportedHash: String? = nil,
        timeout: TimeInterval = 5.0
    ) async -> Bool {
        let id = UUID()
        let task = withState { state -> Task<Bool, Never> in
            let previous = state.tail
            let generation = state.generation
            let task = Task { [weak self] in
                // Queued behind the last sync: its read and its write are
                // both done before this one looks at the store.
                _ = await previous?.value
                guard let self, self.isCurrent(generation) else { return false }
                return await self.sync(
                    client: client,
                    reportedHash: reportedHash,
                    timeout: timeout,
                    generation: generation
                )
            }
            state.tail = task
            state.active[id] = task
            return task
        }
        // Forget this sync once it ends, so a long-lived extension's list of
        // in-flight work stays bounded. The last one out leaves no tail.
        defer {
            withState { state in
                state.active[id] = nil
                if state.active.isEmpty {
                    state.tail = nil
                }
            }
        }
        // A caller that is cancelled (the view went away) ends its own sync
        // too, not only a dismissal.
        return await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
    }

    /// Ends the sync running now and every one queued: a dismissed picker
    /// must not write an identity hash that the next screen already replaced.
    public func cancelInFlightWork() {
        withState { state in
            state.generation += 1
            for task in state.active.values {
                task.cancel()
            }
        }
    }

    private func sync(
        client: any AutofillDaemonClient,
        reportedHash: String?,
        timeout: TimeInterval,
        generation: Int
    ) async -> Bool {
        guard await store.isEnabled() else {
            hashStore.clearHash()
            return false
        }
        if let reportedHash, hashStore.readHash() == reportedHash {
            return false
        }
        guard let reply = try? await client.send(
            .autofillIdentities,
            timeout: timeout,
            handle: nil
        ),
            case let .autofillIdentities(snapshot) = reply,
            isCurrent(generation)
        else {
            return false
        }
        if hashStore.readHash() == snapshot.identitiesHash {
            return false
        }
        do {
            try await store.replaceIdentities(snapshot)
            // The write can take a while: if a dismissal or a newer sync
            // happened meanwhile, that snapshot owns the hash, not this one.
            guard isCurrent(generation) else { return false }
            hashStore.writeHash(snapshot.identitiesHash)
            return true
        } catch {
            return false
        }
    }
}
