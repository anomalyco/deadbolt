import Foundation
import LocalAuthentication
import Security

/// A Keychain call that failed, with Security's own message for the status.
struct KeychainError: Error, Equatable, CustomStringConvertible {
    let status: OSStatus
    let operation: String

    var description: String {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return "Keychain \(operation) failed: \(message)"
    }

    /// The user cancelled Face ID, or biometry changed and the item is gone.
    var isAuthenticationFailure: Bool {
        status == errSecUserCanceled || status == errSecAuthFailed || status == errSecItemNotFound
    }
}

/// Deadbolt's shared Keychain items: the Face ID unlock wrapping key and one
/// `ViewerKeyBundle` per vault. Every item is this-device-only and requires
/// the currently enrolled biometry (`.biometryCurrentSet`): enrolling a new
/// face or finger invalidates them all.
enum KeychainStore {
    static let service = "anomaly.deadbolt.ios"

    enum Account {
        static let biometricKey = "biometric-wrapping-key"
        static func viewerBundle(_ vaultId: String) -> String { "viewer-bundle." + vaultId }
    }

    /// `$(AppIdentifierPrefix)anomaly.deadbolt.ios.shared`, or nil for an
    /// unsigned Simulator build (which uses the app's default group).
    static let accessGroup: String? = {
        guard let prefix = AppGroup.infoString("AppIdentifierPrefix"),
              let suffix = AppGroup.infoString("KeychainAccessGroupSuffix")
        else { return nil }
        return prefix + suffix
    }()

    /// Stores `data` as `account`'s item, protected by Face ID. The new item
    /// is added first; only a duplicate is deleted and re-added, so a failed
    /// save never leaves the account empty.
    static func save(_ data: Data, account: String) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error
        ) else {
            throw KeychainError(status: errSecParam, operation: "access control")
        }
        var query = base(account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            // Updating a biometry-protected item would prompt for Face ID;
            // replacing it does not.
            try delete(account: account)
            status = SecItemAdd(query as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "save") }
    }

    /// Reads `account`'s item with a context the caller already evaluated for
    /// biometrics, so one Face ID prompt covers every read. Nil if absent.
    static func read(account: String, context: LAContext) throws -> Data? {
        var query = base(account)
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

    /// Whether `account` has an item, without prompting for Face ID.
    static func exists(account: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = base(account)
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    static func delete(account: String) throws {
        let status = SecItemDelete(base(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status, operation: "delete")
        }
    }

    private static func base(_ account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }
}

/// A fresh Face ID check. Every call makes a new `LAContext`, so no earlier
/// success is ever reused, and the passcode fallback is hidden: approvals and
/// fills need the enrolled face, not just the device passcode.
enum Biometrics {
    enum Failure: Error, Equatable, CustomStringConvertible {
        case unavailable(String)
        case cancelled
        case failed(String)

        var description: String {
            switch self {
            case .unavailable(let message), .failed(let message): message
            case .cancelled: "Cancelled."
            }
        }
    }

    static func available() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Runs Face ID on a new context and returns it, evaluated, for Keychain reads.
    @MainActor
    static func verify(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            throw Failure.unavailable(error?.localizedDescription ?? "Face ID is not available.")
        }
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
                if ok { return done.resume() }
                let code = (error as? LAError)?.code
                if code == .userCancel || code == .appCancel || code == .systemCancel {
                    done.resume(throwing: Failure.cancelled)
                } else {
                    done.resume(throwing: Failure.failed(error?.localizedDescription ?? "Face ID failed."))
                }
            }
        }
        return context
    }
}