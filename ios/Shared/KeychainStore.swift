import Foundation
import LocalAuthentication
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

/// Reference-counted holder for sensitive raw `Data` buffers passed across
/// async/actor boundaries, ensuring in-place zeroization without COW clones.
final class ScrubbedData: @unchecked Sendable {
    var bytes: Data

    init(_ bytes: Data) {
        self.bytes = bytes
    }

    func scrub() {
        if !bytes.isEmpty {
            bytes.resetBytes(in: 0..<bytes.count)
            bytes = Data()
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

    /// False on unsigned Simulator builds where both scopes resolve to the
    /// default group (`nil`); migration MUST NOT delete the shared entry then.
    static var hasDistinctKeychainGroups: Bool {
        privateAccessGroup != sharedAccessGroup
    }

    /// Stores `data` as `account`'s item in `scope`, protected by Face ID.
    /// The new item is added first; only a duplicate is deleted and re-added,
    /// so a failed save never leaves the account empty.
    static func save(_ data: Data, account: String, scope: Scope) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
        ) else {
            throw KeychainError(status: errSecParam, operation: "access control")
        }
        var query = base(account, scope: scope)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            // Updating a biometry-protected item would prompt for Face ID;
            // replacing it does not.
            try delete(account: account, scope: scope)
            status = SecItemAdd(query as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "save") }
    }

    /// Reads `account`'s item from `scope` with a context the caller already
    /// evaluated for biometrics, so one Face ID prompt covers every read.
    static func read(account: String, scope: Scope, context: LAContext) throws -> Data? {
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

    /// Whether `account` has an item in `scope`, without prompting for Face ID.
    static func exists(account: String, scope: Scope) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = base(account, scope: scope)
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    static func delete(account: String, scope: Scope) throws {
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
    /// already-evaluated biometric `context`. Caller must scrub the returned `Data`.
    static func readBiometricKeyMigrating(context: LAContext) throws -> Data? {
        if let key = try read(account: Account.biometricKey, scope: .appPrivate, context: context) {
            deleteLegacySharedBiometricKey()
            return key
        }
        guard hasDistinctKeychainGroups else { return nil }
        guard let legacy = try read(account: Account.biometricKey, scope: .shared, context: context) else {
            return nil
        }
        do {
            try save(legacy, account: Account.biometricKey, scope: .appPrivate)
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
        case failed(String)

        var description: String {
            switch self {
            case .unavailable(let message), .failed(let message): message
            case .cancelled: "Cancelled."
            case .interrupted: "Interrupted."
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