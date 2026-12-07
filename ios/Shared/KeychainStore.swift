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