import Foundation
import Security

/// The push relay's registration secret: a Keychain item in the app's
/// private group, this device only, without Face ID, readable after the
/// first unlock so a changed APNs token can be re-registered at launch. It
/// only lets this iPhone change its own route at the relay; it opens no vault.
enum PushSecretStore {
    static let account = "push-registration-secret"

    #if DEBUG
    /// Demo mode: the secret stays in memory, never in the real Keychain.
    nonisolated(unsafe) static var inMemory = false
    nonisolated(unsafe) private static var memorySecret: String?
    #endif

    static func save(_ secret: String) throws {
        #if DEBUG
        if inMemory { return memorySecret = secret }
        #endif
        let data = Data(secret.utf8)
        var add = query()
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let update: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            status = SecItemUpdate(query() as CFDictionary, update as CFDictionary)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "save") }
    }

    static func read() throws -> String? {
        #if DEBUG
        if inMemory { return memorySecret }
        #endif
        var match = query()
        match[kSecReturnData as String] = true
        match[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(match as CFDictionary, &result)
        switch status {
        case errSecSuccess: return (result as? Data).flatMap { String(data: $0, encoding: .utf8) }
        case errSecItemNotFound: return nil
        default: throw KeychainError(status: status, operation: "read")
        }
    }

    static func delete() throws {
        #if DEBUG
        if inMemory { return memorySecret = nil }
        #endif
        let status = SecItemDelete(query() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status, operation: "delete")
        }
    }

    private static func query() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: KeychainStore.service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        if let group = KeychainStore.accessGroup(for: .appPrivate) {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}