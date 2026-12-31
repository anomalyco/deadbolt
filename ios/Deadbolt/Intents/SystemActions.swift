import AppIntents

/// Something the system asked Deadbolt to do from outside the app: Shortcuts
/// and Siri, a Home Screen quick action, a control, or a notification.
/// Compiled into the app and into the Controls extension, so it never
/// touches the session, the core or anything from the vault.
enum SystemAction: String, Sendable, Hashable {
    case lock
    case search
    case newItem = "new-item"
    case generator
    case scanCode = "scan-code"
    case reviewApprovals = "review-approvals"
}

/// Where intents hand their action to the app. The app sets `handler` at
/// launch; until then (an intent that launched it) actions wait here. The
/// Controls extension never sets it: its intents run in the app's process.
@MainActor
enum SystemActionInbox {
    static var handler: ((SystemAction) -> Void)? {
        didSet {
            guard let handler else { return }
            let queued = waiting
            waiting = []
            queued.forEach(handler)
        }
    }

    private static var waiting: [SystemAction] = []

    static func deliver(_ action: SystemAction) {
        if let handler { handler(action) } else { waiting.append(action) }
    }
}

// MARK: - Intents the controls run

/// Locks without opening the app: it runs in the app's process, where the
/// unlocked session lives (`LiveActivityIntent` on iOS 26, and explicitly on
/// iOS 27). If the app isn't running there's nothing to lock.
struct LockDeadboltIntent: LiveActivityIntent {
    static let title: LocalizedStringResource = "Lock Deadbolt"
    static let description: IntentDescription? = IntentDescription("Locks your vaults on this device.")
    static let supportedModes: IntentModes = .background
    static let authenticationPolicy: IntentAuthenticationPolicy = .alwaysAllowed

    #if compiler(>=6.4)
    @available(iOS 27.0, *)
    static var allowedExecutionTargets: IntentExecutionTargets { .main }
    #endif

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        SystemActionInbox.deliver(.lock)
        return .result(dialog: "Deadbolt is locked.")
    }
}

/// Opens Deadbolt on its search tab, once unlocked.
struct SearchDeadboltIntent: AppIntent {
    static let title: LocalizedStringResource = "Search Deadbolt"
    static let description: IntentDescription? = IntentDescription("Opens Deadbolt to search your items.")
    static let supportedModes: IntentModes = .foreground(.immediate)

    #if compiler(>=6.4)
    @available(iOS 27.0, *)
    static var allowedExecutionTargets: IntentExecutionTargets { .main }
    #endif

    @MainActor
    func perform() async throws -> some IntentResult {
        SystemActionInbox.deliver(.search)
        return .result()
    }
}

/// Opens the password generator in Deadbolt, once unlocked. Shortcuts has
/// Generate Password, which returns one without opening the app.
struct OpenGeneratorIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Password Generator"
    static let description: IntentDescription? = IntentDescription("Opens the password generator in Deadbolt.")
    static let supportedModes: IntentModes = .foreground(.immediate)
    static let isDiscoverable = false

    #if compiler(>=6.4)
    @available(iOS 27.0, *)
    static var allowedExecutionTargets: IntentExecutionTargets { .main }
    #endif

    @MainActor
    func perform() async throws -> some IntentResult {
        SystemActionInbox.deliver(.generator)
        return .result()
    }
}
/// Opens Deadbolt's verification-code scanner, once unlocked: the camera, a
/// photo or a pasted link, then the login the code belongs to.
struct ScanVerificationCodeIntent: AppIntent {
    static let title: LocalizedStringResource = "Scan Verification Code"
    static let description: IntentDescription? = IntentDescription("Opens Deadbolt's scanner to add a verification code to a login.")
    static let supportedModes: IntentModes = .foreground(.immediate)

    #if compiler(>=6.4)
    @available(iOS 27.0, *)
    static var allowedExecutionTargets: IntentExecutionTargets { .main }
    #endif

    @MainActor
    func perform() async throws -> some IntentResult {
        SystemActionInbox.deliver(.scanCode)
        return .result()
    }
}
