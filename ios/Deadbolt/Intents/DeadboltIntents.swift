import AppIntents
import SwiftUI

// Shortcuts and Siri actions that live only in the app. None of them reads
// the vault: the generators need no session, and the rest open the app,
// which waits for unlock before it acts (`AppModel.perform`).

/// A new password from Rust's generator, returned to the shortcut.
struct GeneratePasswordIntent: AppIntent {
    static let title: LocalizedStringResource = "Generate Password"
    static let description: IntentDescription? = IntentDescription("Makes a random password. Nothing is saved.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Length", default: 24, inclusiveRange: (8, 64))
    var length: Int

    @Parameter(title: "Symbols", default: true)
    var symbols: Bool

    static var parameterSummary: some ParameterSummary {
        Summary("Generate a \(\.$length)-character password") {
            \.$symbols
        }
    }

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ShowsSnippetView {
        let password = try mobileGeneratePassword(length: UInt32(min(max(length, 8), 64)), symbols: symbols, url: nil)
        return .result(value: password, view: GeneratedValueSnippet(value: password))
    }
}

/// Pronounceable words from the system CSPRNG, returned to the shortcut.
struct GeneratePassphraseIntent: AppIntent {
    static let title: LocalizedStringResource = "Generate Passphrase"
    static let description: IntentDescription? = IntentDescription("Makes a random passphrase. Nothing is saved.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Words", default: 5, inclusiveRange: (3, 10))
    var words: Int

    static var parameterSummary: some ParameterSummary {
        Summary("Generate a \(\.$words)-word passphrase")
    }

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ShowsSnippetView {
        let passphrase = PassphraseGenerator.generate(words: min(max(words, 3), 10))
        return .result(value: passphrase, view: GeneratedValueSnippet(value: passphrase))
    }
}

/// Opens a new item in Deadbolt, once unlocked.
struct NewItemIntent: AppIntent {
    static let title: LocalizedStringResource = "New Item"
    static let description: IntentDescription? = IntentDescription("Opens a new item in Deadbolt.")
    static let supportedModes: IntentModes = .foreground(.immediate)

    @MainActor
    func perform() async throws -> some IntentResult {
        SystemActionInbox.deliver(.newItem)
        return .result()
    }
}

/// There's no verification-code scanner yet: this opens Deadbolt's items,
/// once unlocked, where a code's setup key can be pasted into an item.
struct ScanVerificationCodeIntent: AppIntent {
    static let title: LocalizedStringResource = "Scan Verification Code"
    static let description: IntentDescription? = IntentDescription("Opens Deadbolt to add a verification code to an item.")
    static let supportedModes: IntentModes = .foreground(.immediate)

    @MainActor
    func perform() async throws -> some IntentResult {
        SystemActionInbox.deliver(.scanCode)
        return .result()
    }
}

/// What Siri and Spotlight show for a generated value: the value alone,
/// in the code font. It is new, not from the vault, and never saved.
struct GeneratedValueSnippet: View {
    let value: String

    var body: some View {
        Text(value)
            .font(.code(.title3, weight: .medium))
            .privacySensitive()
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
            .padding()
    }
}

/// Siri phrases and Spotlight actions. Every phrase names the app.
struct DeadboltShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: GeneratePasswordIntent(),
            phrases: [
                "Generate a password with \(.applicationName)",
                "Make a new password in \(.applicationName)",
            ],
            shortTitle: "Generate Password",
            systemImageName: "key"
        )
        AppShortcut(
            intent: GeneratePassphraseIntent(),
            phrases: ["Generate a passphrase with \(.applicationName)"],
            shortTitle: "Generate Passphrase",
            systemImageName: "text.word.spacing"
        )
        AppShortcut(
            intent: SearchDeadboltIntent(),
            phrases: ["Search \(.applicationName)", "Find a password in \(.applicationName)"],
            shortTitle: "Search",
            systemImageName: "magnifyingglass"
        )
        AppShortcut(
            intent: NewItemIntent(),
            phrases: ["New \(.applicationName) item", "Add an item to \(.applicationName)"],
            shortTitle: "New Item",
            systemImageName: "plus"
        )
        AppShortcut(
            intent: LockDeadboltIntent(),
            phrases: ["Lock \(.applicationName)"],
            shortTitle: "Lock",
            systemImageName: "lock"
        )
    }
}