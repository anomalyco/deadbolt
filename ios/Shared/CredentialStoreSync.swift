import AuthenticationServices
import CryptoKit
import Foundation
import os

/// One secret-free AutoFill identity: what iOS shows in the QuickType bar
/// before the user picks it. Never a password, private key or code.
struct CredentialRecord: Codable, Equatable, Sendable {
    enum Kind: Codable, Equatable, Sendable {
        /// \`host\` is a bare domain from the core's \`login_domains\`.
        case password(host: String, user: String)
        case passkey(rpId: String, userName: String, credentialId: Data, userHandle: Data)
        case oneTimeCode(host: String, label: String)
    }

    /// The item's 32-hex-digit id: the identity's record identifier.
    var itemId: String
    var kind: Kind
}

/// Publishes Deadbolt's identities to \`ASCredentialIdentityStore\` after each
/// repack, so iOS can suggest a login before the extension ever runs.
enum CredentialStoreSync {
    static func identities(for records: [CredentialRecord]) -> [any ASCredentialIdentity] {
        records.compactMap { record -> (any ASCredentialIdentity)? in
            switch record.kind {
            case let .password(host, user):
                guard !host.isEmpty, !user.isEmpty else { return nil }
                return ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                    user: user,
                    recordIdentifier: record.itemId
                )
            case let .passkey(rpId, userName, credentialId, userHandle):
                guard !rpId.isEmpty, !credentialId.isEmpty, !userHandle.isEmpty else { return nil }
                return ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId,
                    userName: userName,
                    credentialID: credentialId,
                    userHandle: userHandle,
                    recordIdentifier: record.itemId
                )
            case let .oneTimeCode(host, label):
                guard !host.isEmpty else { return nil }
                return ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                    label: label,
                    recordIdentifier: record.itemId
                )
            }
        }
    }

    /// SHA-256 over the records, in order: equal digests, equal identity sets.
    static func digest(_ records: [CredentialRecord]) -> SHA256.Digest {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return SHA256.hash(data: (try? encoder.encode(records)) ?? Data())
    }

    /// The digest of what iOS last accepted in this launch, so an unchanged
    /// set skips the replace (the macOS app's \`syncIfNeeded\`, #382). Memory
    /// only: the first sync after a launch always republishes.
    private static let published = OSAllocatedUnfairLock<SHA256.Digest?>(initialState: nil)

    private struct StoreUnavailableError: Error, Sendable {
        let message: String
    }

    /// Replaces every identity iOS holds for Deadbolt when they changed. A
    /// no-op until the user turns Deadbolt on in Settings › General ›
    /// AutoFill & Passwords.
    static func publish(_ records: [CredentialRecord]) async throws {
        guard await isEnabled() else {
            // Turning AutoFill off clears iOS's copy; republish when it's back.
            published.withLock { $0 = nil }
            return
        }
        let digest = digest(records)
        guard published.withLock({ $0 }) != digest else { return }
        let errorMessage: String? = await awaitingStore(fallback: "Credential store unavailable") { finish in
            ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities(for: records)) { success, error in
                finish(success ? nil : (error?.localizedDescription ?? "Credential store update failed"))
            }
        }
        if let errorMessage {
            throw StoreUnavailableError(message: errorMessage)
        }
        published.withLock { $0 = digest }
    }

    static func isEnabled() async -> Bool {
        await awaitingStore(fallback: false) { finish in
            ASCredentialIdentityStore.shared.getState { state in
                finish(state.isEnabled)
            }
        }
    }

    private struct Gate<Value: Sendable> {
        var cancelled = false
        weak var once: Once<Value>?
    }

    /// Calls an `ASCredentialIdentityStore` completion-handler API safely.
    ///
    /// When `com.apple.SafariFoundation.CredentialProviderExtensionHelper`
    /// cannot be reached over XPC (e.g. error 4099), `AuthenticationServices`
    /// drops the completion block without invoking it; Swift's generated async
    /// bridge leaks its continuation and leaves callers like `AppModel.syncNow`
    /// suspended forever. `Once` resumes with `fallback` as soon as the block
    /// is released uncalled, on task cancellation, or after `timeout`.
    private static func awaitingStore<Value: Sendable>(
        fallback: Value,
        timeout: Duration = .seconds(5),
        _ start: @escaping @Sendable (@escaping @Sendable (Value) -> Void) -> Void
    ) async -> Value {
        guard !Task.isCancelled else { return fallback }
        let gate = OSAllocatedUnfairLock(initialState: Gate<Value>())
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let once = Once(continuation, fallback: fallback)
                let alreadyCancelled = gate.withLock { state -> Bool in
                    if state.cancelled { return true }
                    state.once = once
                    return false
                }
                if alreadyCancelled {
                    once.resume(fallback)
                    return
                }
                let timer = Task { [weak once] in
                    try? await Task.sleep(for: timeout)
                    once?.resume(fallback)
                }
                once.setTimer(timer)
                start { value in
                    once.resume(value)
                }
            }
        } onCancel: {
            let once = gate.withLock { state -> Once<Value>? in
                state.cancelled = true
                return state.once
            }
            once?.resume(fallback)
        }
    }
}

/// Resumes a `CheckedContinuation` at most once; if the framework drops the
/// completion closure that owns it without calling it, `deinit` resumes with
/// `fallback` immediately instead of leaking the continuation.
private final class Once<Value: Sendable>: @unchecked Sendable {
    private struct Slot {
        var continuation: CheckedContinuation<Value, Never>?
        var timer: Task<Void, Never>?
    }

    private let slot: OSAllocatedUnfairLock<Slot>
    private let fallback: Value

    init(_ continuation: CheckedContinuation<Value, Never>, fallback: Value) {
        self.slot = OSAllocatedUnfairLock(initialState: Slot(continuation: continuation, timer: nil))
        self.fallback = fallback
    }

    func setTimer(_ timer: Task<Void, Never>) {
        let shouldCancel = slot.withLock { state -> Bool in
            if state.continuation == nil { return true }
            state.timer = timer
            return false
        }
        if shouldCancel { timer.cancel() }
    }

    func resume(_ value: Value) {
        let taken = slot.withLock { state -> Slot in
            defer { state = Slot(continuation: nil, timer: nil) }
            return state
        }
        taken.timer?.cancel()
        taken.continuation?.resume(returning: value)
    }

    deinit {
        resume(fallback)
    }
}