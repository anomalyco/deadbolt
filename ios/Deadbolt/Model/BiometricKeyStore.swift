import Foundation
import LocalAuthentication

/// Where the Face ID wrapping key lives: the app's private Keychain group,
/// or, for demo mode, memory, so a demo never reads, replaces or deletes the
/// real key.
struct BiometricKeyStore: Sendable {
    var migrateOnLaunch: @MainActor @Sendable () -> Void
    var exists: @MainActor @Sendable () -> Bool
    /// Needs a context Face ID has just evaluated.
    var read: @MainActor @Sendable (LAContext) throws -> ScrubbedData?
    var save: @MainActor @Sendable (Data, LAContext) throws -> Void
    var delete: @MainActor @Sendable () throws -> Void
    var deleteLegacyShared: @MainActor @Sendable () -> Void

    static let keychain = BiometricKeyStore(
        migrateOnLaunch: { KeychainStore.migrateBiometricKeyOnLaunch() },
        exists: { KeychainStore.biometricKeyExists() },
        read: { try KeychainStore.readBiometricKeyMigrating(context: $0) },
        save: { data, context in
            try KeychainStore.save(data, account: KeychainStore.Account.biometricKey, scope: .appPrivate, context: context)
        },
        delete: { try KeychainStore.deleteBiometricKey() },
        deleteLegacyShared: { KeychainStore.deleteLegacySharedBiometricKey() }
    )

    #if DEBUG
    /// Demo mode: the key lives as long as the demo's process.
    @MainActor static func memory() -> BiometricKeyStore {
        let slot = MemorySlot()
        return BiometricKeyStore(
            migrateOnLaunch: {},
            exists: { slot.data != nil },
            read: { _ in slot.data.map(ScrubbedData.init) },
            save: { data, _ in slot.data = data },
            delete: { slot.data = nil },
            deleteLegacyShared: {}
        )
    }

    @MainActor private final class MemorySlot {
        var data: Data?
    }
    #endif
}
