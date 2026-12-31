import Foundation

// Value types the app and its extensions share with the Blood mobile core. Names and
// shapes follow the earlier UniFFI bindings so the views did not have to change.

enum MobileError: Error, Equatable, Hashable, Sendable {
    case Locked
    case NotInitialized
    case AlreadyInitialized
    case WrongPassphrase
    case InvalidBiometric
    case VerificationRequired
    case NotFound(message: String)
    case InvalidInput(message: String)
    case Forbidden(message: String)
    case Conflict(message: String)
    case Expired(message: String)
    case Network(message: String)
    case Corrupt(message: String)
    case Io(message: String)
}

enum ViewerError: Error, Equatable, Hashable, Sendable {
    case Expired(expiresUnix: UInt64)
    case InvalidBundle
    case PackNotFound
    case WrongKey
    case Corrupt(message: String)
    case NotFound
    case InvalidInput(message: String)
    case Io(message: String)
}

struct MobilePassphraseCheck: Decodable, Equatable, Hashable, Sendable {
    var valid: Bool
    var score: UInt8
    var summary: String
}

struct MobileBiometricEnrollment: Equatable, Hashable, Sendable {
    var slotId: UInt64
    var wrappingKey: Data
    var token: Data
}

struct MobileVaultInfo: Decodable, Equatable, Hashable, Sendable {
    var id: String
    var name: String
    var vaultDir: String
    var isDefault: Bool
    var members: UInt32
    var isMember: Bool
    var generation: UInt64?
    var hasRemote: Bool
    var parkedReasons: [String]
    var error: String?
}

struct MobileVaultCreated: Decodable, Equatable, Hashable, Sendable {
    var vault: MobileVaultInfo
    var recoveryKit: String
}

struct MobileDeviceInfo: Decodable, Equatable, Hashable, Sendable {
    var id: String
    var name: String?
    var isThisDevice: Bool
    var lastSeen: UInt64?
}

struct MobileNetworkStatus: Equatable, Hashable, Sendable {
    var running: Bool
    var endpointId: String?
    var relayUrl: String?
    var directAddrs: [String]
    var connectedPeers: UInt32
    var knownPeers: UInt32
    var pendingApprovals: UInt32
    var pendingReceived: UInt64
    var receivedSeq: UInt64
}

struct MobilePeerSyncResult: Equatable, Hashable, Sendable {
    var deviceId: String
    var deviceName: String?
    var sent: UInt32
    var received: UInt32
    var error: String?
}

struct MobileField: Decodable, Equatable, Hashable, Sendable {
    var name: String
    var kind: String
    var value: String
}

struct MobileFieldInput: Equatable, Hashable, Sendable {
    var name: String
    var value: String
    var kind: String? = nil
}

struct MobileItemSummary: Decodable, Equatable, Hashable, Sendable {
    var id: String
    var shortId: String
    var vaultId: String
    var kind: String
    var label: String
    var detail: String?
    var favorite: Bool
    var tags: [String]
    var deletedAt: UInt64?
    var hasTotp: Bool
    var unconfirmed: Bool
    var rpUnknown: Bool
}

struct MobileAutofillIdentity: Equatable, Hashable, Sendable {
    var vaultId: String
    var itemId: String
    var kind: String
    var title: String
    var username: String?
    var urls: [String]
    var hasTotp: Bool
    var rpId: String?
    var credentialId: Data?
    var userHandle: Data?
    var hasPassword: Bool = true
    var domains: [String] = []
}

struct MobileItemDetail: Decodable, Equatable, Hashable, Sendable {
    var id: String
    var shortId: String
    var vaultId: String
    var kind: String
    var name: String?
    var label: String
    var detail: String?
    var fields: [MobileField]
    var favorite: Bool
    var tags: [String]
    var hasTotp: Bool
    var passwordChanged: String?
    var deletedAt: UInt64?
}

struct MobileTagCount: Equatable, Hashable, Sendable {
    var tag: String
    var count: UInt32
}

struct MobileTotp: Decodable, Equatable, Hashable, Sendable {
    var code: String
    var period: UInt32
    var validUntil: UInt64
    var remainingMs: UInt64
}

struct MobileFieldSchema: Decodable, Equatable, Hashable, Sendable {
    var name: String
    var kind: String
    var required: Bool
    var multiline: Bool
}

struct MobileItemSchema: Decodable, Equatable, Hashable, Sendable {
    var kind: String
    var singular: String
    var plural: String
    var primaryField: String?
    var fields: [MobileFieldSchema]
}

enum MobileRemoteConfig: Equatable, Hashable, Sendable {
    case s3(
        endpoint: String, bucket: String, region: String, prefix: String, pathStyle: Bool,
        accessKeyId: String, secretAccessKey: String, sessionToken: String?
    )
    case webdav(url: String, username: String?, password: String?)
}

struct MobileRemoteInfo: Equatable, Hashable, Sendable {
    var vaultId: String
    var kind: String
    var url: String
    var bucket: String?
    var region: String?
    var prefix: String
    var username: String?
    var hasCredentials: Bool
    var pathStyle: Bool
    var hasSessionToken: Bool
    var anchoredStreams: UInt32
    var lastSync: UInt64?
}

struct MobileRepackResult: Equatable, Hashable, Sendable {
    var vaultId: String
    var vaultDir: String
    var generation: UInt64
    var itemCount: UInt64
    var expiresUnix: UInt64
    var drainedOutbox: UInt32
    var rejectedOutbox: UInt32
    var bundle: Data
}

struct MobileSyncReport: Equatable, Hashable, Sendable {
    var vaultId: String
    var drainedOutbox: UInt32
    var rejectedOutbox: UInt32
    var pulled: UInt32
    var pushed: UInt32
    var checkpoints: UInt32
    var collected: UInt32
    var selfRolledBack: Bool
    var anomalies: [String]
    var repack: MobileRepackResult?
}

struct MobileHealthCounts: Equatable, Hashable, Sendable {
    var riskItems: UInt32 = 0
    var breached: UInt32 = 0
    var siteBreach: UInt32 = 0
    var reused: UInt32 = 0
    var weak: UInt32 = 0
    var missingTwoFactor: UInt32 = 0
    var passkeysAvailable: UInt32 = 0
    var ignored: UInt32 = 0
}

struct MobileHealthFinding: Equatable, Hashable, Sendable {
    var kind: String
    var summary: String
    var isRisk: Bool
    var docUrl: String?
}

struct MobileHealthItem: Equatable, Hashable, Sendable {
    var vaultId: String
    var vaultName: String
    var itemId: String
    var kind: String
    var label: String
    var detail: String?
    var siteUrl: String?
    var changeUrl: String?
    var passwordChanged: String?
    var risk: String?
    var findings: [MobileHealthFinding]
    var ignored: [MobileHealthFinding]
}

struct MobileHealthReport: Equatable, Hashable, Sendable {
    var vaultId: String?
    var counts: MobileHealthCounts
    var items: [MobileHealthItem]
}

struct MobilePairVaultPreview: Equatable, Hashable, Sendable {
    var vaultId: String
    var name: String
    var alreadyJoined: Bool
    var hasRemote: Bool
}

struct MobilePendingJoinInfo: Equatable, Hashable, Sendable {
    var vaults: [String]
    var inviterName: String
}

struct MobilePairPreview: Equatable, Hashable, Sendable {
    var vaults: [MobilePairVaultPreview]
    var inviterDevice: String
    var inviterName: String
    var fingerprint: String
    var expiresUnix: UInt64
    var transport: String
}

struct MobileApprovalCandidate: Equatable, Hashable, Sendable {
    var vaultId: String
    var vaultName: String
    var itemId: String
    var field: String
    var title: String
    var query: String
}

struct MobileApprovalChoice: Equatable, Hashable, Sendable {
    var vaultId: String
    var itemId: String
    var field: String
}

struct MobilePendingApproval: Equatable, Hashable, Sendable {
    var reqId: String
    var vaultId: String
    var vaultName: String
    var originDeviceId: String
    var originDeviceName: String
    var caller: String
    var destination: String
    var carried: String
    var command: String
    var purpose: String
    var isFuzzy: Bool
    var candidates: [MobileApprovalCandidate]
    var exactItems: [MobileApprovalCandidate]
    var issuedUnix: UInt64
    var expiresUnix: UInt64
    var viaP2p: Bool = false
}

// AutoFill viewer values.

struct ViewerHit: Equatable, Hashable, Sendable {
    var itemId: String
    var title: String
    var username: String?
    var urls: [String]
    var passkeyRpId: String?
    var passkeyCredentialId: Data?
    var passkeyUserHandle: Data?
    var hasPassword: Bool
    var hasTotp: Bool
}

struct ViewerTotp: Equatable, Hashable, Sendable {
    var code: String
    var period: UInt32
    var remainingSecs: UInt32
}

struct ViewerPasskeyAssertion: Equatable, Hashable, Sendable {
    var credentialId: Data
    var userHandle: Data
    var authenticatorData: Data
    var signature: Data
}

struct ViewerPasskeyCreated: Equatable, Hashable, Sendable {
    var credentialId: Data
    var attestationObject: Data
    var itemId: String
}

struct OutboxLogin: Equatable, Hashable, Sendable {
    var url: String
    var username: String
    var password: String
    var title: String?
    var targetItemId: String?
}

struct QueuedLogin: Equatable, Hashable, Sendable {
    var entryName: String
    var createdItemId: String
}

struct OutboxPasskeyRequest: Equatable, Hashable, Sendable {
    var rpId: String
    var username: String
    var userHandle: Data
    var clientDataHash: Data
    var displayName: String?
    var title: String?
    var excludeCredentials: [Data]
}

enum GeneratedPasswordKind: Equatable, Hashable, Sendable {
    case strong
    case alphanumeric
    case passphrase
}

struct GeneratedPasswordCandidate: Equatable, Hashable, Sendable {
    var kind: GeneratedPasswordKind
    var value: String
}

struct PasswordGenerationRequest: Equatable, Hashable, Sendable {
    var url: String?
    var passwordFieldRules: String?
    var confirmPasswordFieldRules: String?
    var passwordRulesFromQuirks: String?
}