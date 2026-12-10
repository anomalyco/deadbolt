import Darwin
import Foundation

/// How long Deadbolt stays unlocked while it's in the background on an
/// unlocked iPhone. Locking the iPhone always locks Deadbolt at once.
enum AutoLockTimeout: Int, CaseIterable, Identifiable, Codable, Sendable {
    case immediately = 0
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900

    static let standard = AutoLockTimeout.oneMinute

    var id: Int { rawValue }
    var seconds: TimeInterval { TimeInterval(rawValue) }

    var title: String {
        switch self {
        case .immediately: String(localized: "Immediately")
        case .oneMinute: String(localized: "1 minute")
        case .fiveMinutes: String(localized: "5 minutes")
        case .fifteenMinutes: String(localized: "15 minutes")
        }
    }

    /// The Locking section's footer for this choice: only what the picker
    /// can't say. iOS suspends the app about 30 seconds after it leaves, so
    /// a device lock after that is caught by the timeout on return; the
    /// footer promises only the lock while Deadbolt is open.
    func footer(device: String = "iPhone") -> String {
        switch self {
        case .immediately:
            return String(localized: "Locks as soon as you leave Deadbolt.")
        default:
            return String(localized: "Stays unlocked for \(title) after you leave Deadbolt. Locks at once if this \(device) locks while Deadbolt is open.")
        }
    }

    /// A stored value read back: anything missing, mistyped or unknown is
    /// the standard one minute.
    init(stored: Any?) {
        self = (stored as? Int).flatMap(AutoLockTimeout.init(rawValue:)) ?? .standard
    }
}

enum AutoLock {
    /// Whether coming back to the foreground must lock first. Fails closed:
    /// a missing or non-positive reading on either side, or a clock that
    /// went backwards (a reboot), locks.
    static func shouldLockOnForeground(
        backgroundedAt: TimeInterval?, nowUptime: TimeInterval?, timeout: AutoLockTimeout
    ) -> Bool {
        guard timeout != .immediately, let backgroundedAt, let nowUptime,
              backgroundedAt > 0, nowUptime > 0, nowUptime >= backgroundedAt
        else { return true }
        return nowUptime - backgroundedAt >= timeout.seconds
    }

    /// Seconds on a monotonic clock that keeps counting while the iPhone
    /// sleeps (`CLOCK_MONOTONIC_RAW`, unlike `systemUptime`) and that
    /// changing the date and time in Settings can't move. Nil if the clock
    /// can't be read (`clock_gettime_nsec_np` returns 0), which locks.
    static func now() -> TimeInterval? {
        let nanoseconds = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        return nanoseconds == 0 ? nil : TimeInterval(nanoseconds) / 1_000_000_000
    }
}

/// When to offer turning on Face ID with a passphrase unlock.
enum FaceIDOffer {
    /// Shown whenever biometrics work here and aren't enrolled yet.
    static func shows(available: Bool, enrolled: Bool) -> Bool {
        available && !enrolled
    }

    /// Checked until the user turns Face ID off or unchecks the offer, so it
    /// never comes back checked behind their back.
    static func defaultOffer(available: Bool, enrolled: Bool, optedOut: Bool) -> Bool {
        shows(available: available, enrolled: enrolled) && !optedOut
    }

    /// Only the user's own cancel of an offered enrollment opts out; an
    /// interruption (a call, the app leaving) or an error doesn't.
    static func optsOut(after change: FaceIDChange) -> Bool {
        change == .cancelled
    }
}

/// Where the app keeps its other non-secret settings (generator choices,
/// notification routes): `.standard`, or in demo mode its throwaway suite,
/// so a demo never changes the real ones. Set once, at launch.
enum AppDefaults {
    nonisolated(unsafe) static var store: UserDefaults = .standard
}

/// The non-secret security choices and state, kept in `UserDefaults`.
struct SecurityPreferences: @unchecked Sendable {
    static let autoLockKey = "deadbolt.autoLockSeconds"
    static let faceIDOptedOutKey = "deadbolt.faceIdOptedOut"
    static let unsavedRecoveryKitsKey = "deadbolt.unsavedRecoveryKits"
    static let autofillOfferedKey = "deadbolt.autofillOffered"
    static let standard = SecurityPreferences(defaults: .standard)

    let defaults: UserDefaults

    var autoLock: AutoLockTimeout {
        get { AutoLockTimeout(stored: defaults.object(forKey: Self.autoLockKey)) }
        nonmutating set { defaults.set(newValue.rawValue, forKey: Self.autoLockKey) }
    }

    var faceIDOptedOut: Bool {
        get { defaults.bool(forKey: Self.faceIDOptedOutKey) }
        nonmutating set { defaults.set(newValue, forKey: Self.faceIDOptedOutKey) }
    }

    /// The first-run AutoFill offer was answered, or wasn't needed: it
    /// never shows again.
    var autofillOffered: Bool {
        get { defaults.bool(forKey: Self.autofillOfferedKey) }
        nonmutating set { defaults.set(newValue, forKey: Self.autofillOfferedKey) }
    }

    /// Vaults created here whose recovery kit was never confirmed stored:
    /// vault ids only, never a word of the kit.
    var unsavedRecoveryKits: Set<String> {
        get { Set(defaults.stringArray(forKey: Self.unsavedRecoveryKitsKey) ?? []) }
        nonmutating set {
            if newValue.isEmpty {
                defaults.removeObject(forKey: Self.unsavedRecoveryKitsKey)
            } else {
                defaults.set(newValue.sorted(), forKey: Self.unsavedRecoveryKitsKey)
            }
        }
    }
}