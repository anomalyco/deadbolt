import Darwin
import Foundation
import LocalAuthentication
import os
import Security

/// A Keychain call that failed, with Security's own message for the status.
/// `LocalizedError`, so the app and the extension show it the same way.
struct KeychainError: LocalizedError, Equatable, CustomStringConvertible {
    let status: OSStatus
    let operation: String

    var description: String {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return "Keychain \(operation) failed: \(message)"
    }

    var errorDescription: String? { description }
}

/// Thread-safe holder for sensitive raw secret bytes backed by a privately
/// owned heap buffer, scrubbed in place with `memset_s` without Swift `Data`
/// copy-on-write leaks.
final class ScrubbedData: Sendable {
    private struct Storage: @unchecked Sendable {
        var buffer: UnsafeMutableRawBufferPointer?
    }

    private let state: OSAllocatedUnfairLock<Storage>

    init(_ source: Data) {
        if source.isEmpty {
            state = OSAllocatedUnfairLock(initialState: Storage(buffer: nil))
            return
        }
        let buf = UnsafeMutableRawBufferPointer.allocate(
            byteCount: source.count,
            alignment: MemoryLayout<UInt8>.alignment
        )
        source.copyBytes(to: buf)
        state = OSAllocatedUnfairLock(initialState: Storage(buffer: buf))
    }

    var count: Int {
        state.withLock { $0.buffer?.count ?? 0 }
    }

    var isEmpty: Bool {
        count == 0
    }

    /// Borrows the privately owned buffer as a non-owning `Data` strictly
    /// within `body` while holding the lock, preventing concurrent `scrub()`
    /// races and COW clones. Do not escape the `Data` argument beyond `body`.
    func withData<R>(_ body: (Data) throws -> R) rethrows -> R {
        try state.withLockUnchecked { storage in
            guard let buf = storage.buffer, let base = buf.baseAddress else {
                return try body(Data())
            }
            let view = Data(bytesNoCopy: base, count: buf.count, deallocator: .none)
            return try body(view)
        }
    }

    static func zeroize(_ buf: UnsafeMutableRawBufferPointer) {
        guard let base = buf.baseAddress, buf.count > 0 else { return }
        _ = memset_s(base, buf.count, 0, buf.count)
    }

    func scrub() {
        state.withLock { storage in
            guard let buf = storage.buffer else { return }
            Self.zeroize(buf)
            buf.deallocate()
            storage.buffer = nil
        }
    }

    deinit {
        scrub()
    }
}

/// Deadbolt's Keychain items, split across two access groups:
/// - `.appPrivate`: `biometric-wrapping-key` (`Deadbolt.app` only; never
///   accessible to `DeadboltAutoFill.appex`).
/// - `.shared`: one `ViewerKeyBundle` per vault (`viewer-bundle.<vaultId>`),
///   shared with `DeadboltAutoFill.appex`.
///
/// Every item is this-device-only and requires the currently enrolled biometry
/// (`.biometryCurrentSet`): enrolling a new face or finger invalidates them all.
enum KeychainStore {
    static let service = "anomaly.deadbolt.ios"

    enum Scope: Equatable, Sendable {
        /// `Deadbolt.app`'s private Keychain group (`anomaly.deadbolt.ios`).
        case appPrivate
        /// Group shared with `DeadboltAutoFill.appex` (`anomaly.deadbolt.ios.shared`).
        case shared
    }

    enum Account {
        static let biometricKey = "biometric-wrapping-key"
        static func viewerBundle(_ vaultId: String) -> String { "viewer-bundle." + vaultId }
    }

    /// `$(AppIdentifierPrefix)anomaly.deadbolt.ios.shared`, or nil on unsigned Simulator builds.
    static let sharedAccessGroup: String? = {
        guard let prefix = AppGroup.infoString("AppIdentifierPrefix"),
              let suffix = AppGroup.infoString("KeychainAccessGroupSuffix")
        else { return nil }
        return prefix + suffix
    }()

    /// `$(AppIdentifierPrefix)anomaly.deadbolt.ios`, or nil on unsigned Simulator builds.
    static let privateAccessGroup: String? = {
        guard let prefix = AppGroup.infoString("AppIdentifierPrefix"),
              let suffix = AppGroup.infoString("PrivateKeychainAccessGroupSuffix")
        else { return nil }
        return prefix + suffix
    }()

    static func accessGroup(for scope: Scope) -> String? {
        switch scope {
        case .appPrivate: privateAccessGroup
        case .shared: sharedAccessGroup
        }
    }

    /// True only when both private and shared Keychain access groups are
    /// configured and distinct; migration MUST NOT delete the shared entry when
    /// either is nil (e.g. unsigned Simulator builds or missing plist keys).
    static var hasDistinctKeychainGroups: Bool {
        guard let priv = privateAccessGroup, let shared = sharedAccessGroup else { return false }
        return priv != shared
    }

    /// Stores `data` as `account`'s item in `scope`, protected by Face ID.
    /// `read` prefers a `.pending` copy, so the account's value only ever
    /// changes at one step: before it a failed or interrupted save leaves the
    /// old value, after it the new one, and the account is never empty.
    /// `save` returns once reads serve the new value and throws while they
    /// still serve the old one.
    /// - A `.pending` left by a replace that was cut short stays until the
    ///   new value is the primary item (`replaceBehindPending`).
    /// - Otherwise the new item is added, and an existing one is replaced on
    ///   `errSecDuplicateItem`: with `context` (just evaluated) in place by
    ///   `SecItemUpdate`, falling back to the staged replace if the existing
    ///   item's biometric ACL was invalidated (`errSecAuthFailed`) or it
    ///   vanished (`errSecItemNotFound`); without one, updating would prompt
    ///   for Face ID, so the new value is staged as `.pending` first
    ///   (`stagedReplace`).
    static func save(_ data: Data, account: String, scope: Scope, context: LAContext? = nil) throws {
        if existsOne(account: pending(account), scope: scope) {
            return try replaceBehindPending(data, account: account, scope: scope, context: context)
        }
        var status = try add(data, account: account, scope: scope)
        if status == errSecDuplicateItem {
            if let context {
                var match = base(account, scope: scope)
                match[kSecUseAuthenticationContext as String] = context
                let update: [String: Any] = [kSecValueData as String: data]
                status = SecItemUpdate(match as CFDictionary, update as CFDictionary)
            }
            if context == nil || status == errSecAuthFailed || status == errSecItemNotFound {
                return try stagedReplace(data, account: account, scope: scope, context: context)
            }
        }
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "save") }
        // A `.pending` the check above missed would still be read first.
        try retirePending(data, account: account, scope: scope, context: context)
    }

    /// Replaces an existing primary item without Face ID: the new value goes
    /// to `.pending`, which reads serve from then on (the save has taken),
    /// then the primary item is swapped for a fresh `.biometryCurrentSet` one
    /// and `.pending` goes. Whatever of that tidying fails, reads keep
    /// serving the new value and the next save finishes it.
    private static func stagedReplace(_ data: Data, account: String, scope: Scope, context: LAContext?) throws {
        let staged = pending(account)
        let stagedStatus = try add(data, account: staged, scope: scope)
        if stagedStatus == errSecDuplicateItem {
            // A `.pending` after all: it's what reads serve, so it stays.
            return try replaceBehindPending(data, account: account, scope: scope, context: context)
        }
        guard stagedStatus == errSecSuccess else { throw KeychainError(status: stagedStatus, operation: "save") }
        // The save has taken; the rest only tidies up.
        guard (try? deleteOne(account: account, scope: scope)) != nil,
              (try? add(data, account: account, scope: scope)) == errSecSuccess
        else { return }
        try? deleteOne(account: staged, scope: scope)
    }

    /// A replace was cut short and left `.pending`: the value reads serve, and
    /// possibly the only copy. The primary item beside it is never read, so
    /// it makes way for the new value first; `.pending` goes only once that's
    /// in place.
    private static func replaceBehindPending(_ data: Data, account: String, scope: Scope, context: LAContext?) throws {
        try deleteOne(account: account, scope: scope)
        let status = try add(data, account: account, scope: scope)
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "save") }
        try retirePending(data, account: account, scope: scope, context: context)
    }

    /// The new value is the primary item: `.pending`, which reads would still
    /// prefer, is deleted, or failing that given the new value itself (with
    /// `context`, or without prompting). Throws when neither works: reads
    /// still serve the old value, and the next save retires it.
    private static func retirePending(_ data: Data, account: String, scope: Scope, context: LAContext?) throws {
        let staged = base(pending(account), scope: scope)
        let deleted = SecItemDelete(staged as CFDictionary)
        guard deleted != errSecSuccess, deleted != errSecItemNotFound else { return }
        var match = staged
        match[kSecUseAuthenticationContext as String] = context ?? {
            let quiet = LAContext()
            quiet.interactionNotAllowed = true
            return quiet
        }()
        let update: [String: Any] = [kSecValueData as String: data]
        guard SecItemUpdate(match as CFDictionary, update as CFDictionary) == errSecSuccess else {
            throw KeychainError(status: deleted, operation: "save")
        }
    }

    /// Adds `data` as a new Face ID-protected item; the status says whether it was there.
    private static func add(_ data: Data, account: String, scope: Scope) throws -> OSStatus {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
        ) else {
            throw KeychainError(status: errSecParam, operation: "access control")
        }
        var query = base(account, scope: scope)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        return SecItemAdd(query as CFDictionary, nil)
    }

    /// Where `save` stages a replacement while the old item is swapped out.
    private static func pending(_ account: String) -> String { account + ".pending" }

    /// Reads `account`'s item from `scope` with a context the caller already
    /// evaluated for biometrics, so one Face ID prompt covers every read.
    /// Checks `.pending` first: when there, it's the account's value (see
    /// `save`), and the primary item beside it is older or a save that
    /// didn't finish.
    static func read(account: String, scope: Scope, context: LAContext) throws -> Data? {
        if let data = try readOne(account: pending(account), scope: scope, context: context) { return data }
        return try readOne(account: account, scope: scope, context: context)
    }

    private static func readOne(account: String, scope: Scope, context: LAContext) throws -> Data? {
        var query = base(account, scope: scope)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        default: throw KeychainError(status: status, operation: "read")
        }
    }

    /// Reads `account` directly into a privately owned `ScrubbedData` buffer
    /// so callers never hold a lingering `Data` reference that defeats wiping.
    static func readScrubbed(account: String, scope: Scope, context: LAContext) throws -> ScrubbedData? {
        guard let raw = try read(account: account, scope: scope, context: context) else { return nil }
        return ScrubbedData(raw)
    }

    /// Whether `account` has an item in `scope` (or a staged replacement),
    /// without prompting for Face ID.
    static func exists(account: String, scope: Scope) -> Bool {
        existsOne(account: pending(account), scope: scope) || existsOne(account: account, scope: scope)
    }

    private static func existsOne(account: String, scope: Scope) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = base(account, scope: scope)
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Deletes `account`'s primary item and any staged replacement, attempting
    /// both even if the first fails and rethrowing the first error. Deletes the
    /// primary item first so an interrupted delete never exposes a stale primary
    /// behind a newer `.pending` copy.
    static func delete(account: String, scope: Scope) throws {
        var firstError: Error?
        do {
            try deleteOne(account: account, scope: scope)
        } catch {
            firstError = error
        }
        do {
            try deleteOne(account: pending(account), scope: scope)
        } catch {
            if firstError == nil { firstError = error }
        }
        if let firstError { throw firstError }
    }

    private static func deleteOne(account: String, scope: Scope) throws {
        let status = SecItemDelete(base(account, scope: scope) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status, operation: "delete")
        }
    }

    /// Whether the biometric wrapping key exists in the private group or (prior
    /// to first Face ID unlock after upgrading) the legacy shared group.
    static func biometricKeyExists() -> Bool {
        if exists(account: Account.biometricKey, scope: .appPrivate) { return true }
        return hasDistinctKeychainGroups && exists(account: Account.biometricKey, scope: .shared)
    }

    /// Crash-safe, idempotent launch-time migration for `biometric-wrapping-key`.
    /// Removes any leftover legacy shared copy when the private copy is already
    /// present, and copies without prompting if the shared item is readable
    /// non-interactively; otherwise defers copying to `readBiometricKeyMigrating`.
    static func migrateBiometricKeyOnLaunch() {
        _ = try? migrateBiometricKey(
            hasDistinctGroups: hasDistinctKeychainGroups,
            privateExists: { exists(account: Account.biometricKey, scope: .appPrivate) },
            sharedExists: { exists(account: Account.biometricKey, scope: .shared) },
            readShared: {
                let context = LAContext()
                context.interactionNotAllowed = true
                do {
                    return try read(account: Account.biometricKey, scope: .shared, context: context)
                } catch let error as KeychainError where error.status == errSecInteractionNotAllowed {
                    return nil
                }
            },
            savePrivate: { try save($0, account: Account.biometricKey, scope: .appPrivate) },
            deleteShared: { try delete(account: Account.biometricKey, scope: .shared) }
        )
    }

    /// Reads `biometric-wrapping-key` from `.appPrivate`, or migrates a legacy
    /// copy from `.shared` (copy -> verify saved -> delete shared) using the
    /// already-evaluated biometric `context`. Caller must call `scrub()` on exit.
    static func readBiometricKeyMigrating(context: LAContext) throws -> ScrubbedData? {
        if let key = try readScrubbed(account: Account.biometricKey, scope: .appPrivate, context: context) {
            deleteLegacySharedBiometricKey()
            return key
        }
        guard hasDistinctKeychainGroups else { return nil }
        guard let legacy = try readScrubbed(account: Account.biometricKey, scope: .shared, context: context) else {
            return nil
        }
        do {
            try legacy.withData { data in
                try save(data, account: Account.biometricKey, scope: .appPrivate, context: context)
            }
            if exists(account: Account.biometricKey, scope: .appPrivate) {
                try? delete(account: Account.biometricKey, scope: .shared)
            }
        } catch {
            // Keep the shared copy intact if saving to the private group fails;
            // still let this unlock proceed and scrub on caller exit.
        }
        return legacy
    }

    /// Removes any legacy shared `biometric-wrapping-key` once `.appPrivate`
    /// is verified present.
    static func deleteLegacySharedBiometricKey() {
        guard hasDistinctKeychainGroups,
              exists(account: Account.biometricKey, scope: .appPrivate)
        else { return }
        try? delete(account: Account.biometricKey, scope: .shared)
    }

    /// Deletes `biometric-wrapping-key` from `.appPrivate` and (when distinct)
    /// any legacy copy in `.shared`.
    static func deleteBiometricKey() throws {
        try delete(account: Account.biometricKey, scope: .appPrivate)
        if hasDistinctKeychainGroups {
            try delete(account: Account.biometricKey, scope: .shared)
        }
    }

    /// Pure, testable crash-safe migration state machine: copies shared ->
    /// private, verifies private exists, and only then deletes shared.
    @discardableResult
    static func migrateBiometricKey(
        hasDistinctGroups: Bool,
        privateExists: () -> Bool,
        sharedExists: () -> Bool,
        readShared: () throws -> Data?,
        savePrivate: (Data) throws -> Void,
        deleteShared: () throws -> Void
    ) throws -> Bool {
        guard hasDistinctGroups, sharedExists() else { return false }
        if privateExists() {
            try deleteShared()
            return true
        }
        guard var legacy = try readShared() else { return false }
        defer {
            if !legacy.isEmpty { legacy.resetBytes(in: 0..<legacy.count) }
        }
        try savePrivate(legacy)
        guard privateExists() else { return false }
        try deleteShared()
        return true
    }

    private static func base(_ account: String, scope: Scope) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        if let group = accessGroup(for: scope) {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}

/// An evaluated `LAContext`, handed to the thread that reads the Keychain
/// with it. Nothing changes it after Face ID; Keychain calls are thread-safe.
final class EvaluatedContext: @unchecked Sendable {
    let context: LAContext
    init(_ context: LAContext) { self.context = context }
}

/// A fresh Face ID check. Every call makes a new `LAContext`, so no earlier
/// success is ever reused, and the passcode fallback is hidden: approvals and
/// fills need the enrolled face, not just the device passcode.
enum Biometrics {
    enum Failure: LocalizedError, Equatable, CustomStringConvertible {
        case unavailable(String)
        /// The user cancelled the prompt.
        case cancelled
        /// iOS or the app cancelled it (a call, the app leaving): not a choice.
        case interrupted
        /// LocalAuthentication refused UI because the extension isn't on screen yet.
        case notInteractive
        case failed(String)

        var description: String {
            switch self {
            case .unavailable(let message), .failed(let message): message
            case .cancelled: "Cancelled."
            case .interrupted: "Interrupted."
            case .notInteractive: "User interaction is required."
            }
        }

        var errorDescription: String? { description }
    }

    static func available() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// The hardware's biometry, read once: iOS sets `biometryType` after
    /// `canEvaluatePolicy` even when nothing is enrolled.
    private static let isTouchID: Bool = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .touchID
    }()

    /// "Face ID", or "Touch ID" on a Home-button iPhone.
    static var label: String { isTouchID ? "Touch ID" : "Face ID" }
    static var symbol: String { isTouchID ? "touchid" : "faceid" }

    /// How a failed evaluation reads: the user's cancel, an interruption, or an error.
    static func failure(code: LAError.Code?, message: String?) -> Failure {
        switch code {
        case .userCancel: .cancelled
        case .appCancel, .systemCancel: .interrupted
        case .notInteractive: .notInteractive
        default: .failed(message ?? "\(label) failed.")
        }
    }

    /// Runs Face ID on a new context and returns it, evaluated, for Keychain reads.
    @MainActor
    static func verify(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            throw Failure.unavailable(error?.localizedDescription ?? "\(label) is not available.")
        }
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
                if ok { return done.resume() }
                done.resume(throwing: failure(code: (error as? LAError)?.code, message: error?.localizedDescription))
            }
        }
        return context
    }
}