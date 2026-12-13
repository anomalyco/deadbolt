#if DEBUG
import Foundation

/// Debug builds only: a throwaway device with a seeded vault, so every
/// screen can be opened and photographed in the Simulator without tapping
/// through setup. Nothing here touches the real App Group, Keychain or
/// UserDefaults data: the Face ID key and the push secret stay in memory,
/// and every setting goes to the demo's own suite.
///
///     xcrun simctl launch <sim> anomaly.deadbolt.ios -demo unlocked -demoTab devices
///
/// - `-demo welcome | locked | empty | unlocked`: first run, the lock
///   screen, unlocked with no vault yet, or unlocked with the demo vault.
/// - `-demoTab items | devices | settings | search`: the tab to start on.
/// - `-demoRoute <name>`: a screen for its owner to open once, e.g.
///   `item:GitHub`, `new-item`, `trash`, `add-device`, `join`, `pairing`,
///   `storage`, `leave-vault`, `security`, `approval`, `approval-two`, and with
///   `-demo welcome` `welcome-create`, `welcome-join[:code]`, `welcome-recover`.
///   Each screen documents its own.
enum Demo {
    static let passphrase = "correct horse battery staple"
    private static let demoDefaults = "anomaly.deadbolt.demo"

    static var mode: String? { UserDefaults.standard.string(forKey: "demo") }
    static var route: String? { UserDefaults.standard.string(forKey: "demoRoute") }

    static var tab: AppTab? {
        switch UserDefaults.standard.string(forKey: "demoTab") {
        case "items": .items
        case "devices": .devices
        case "settings": .settings
        case "search": .search
        default: nil
        }
    }

    /// True once: a screen calls it with its route name to learn whether to open.
    @MainActor private static var consumed = Set<String>()
    @MainActor static func takes(_ name: String) -> Bool {
        guard let route, route == name || route.hasPrefix(name + ":"), !consumed.contains(name) else { return false }
        consumed.insert(name)
        return true
    }

    /// What follows the colon in `-demoRoute item:GitHub`.
    static var routeArgument: String? {
        route?.split(separator: ":", maxSplits: 1).dropFirst().first.map(String.init)
    }

    @MainActor static func model() -> AppModel? {
        guard let mode else { return nil }
        let dir = FileManager.default.temporaryDirectory.appending(path: "deadbolt-demo-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Its own preferences, emptied each launch: the demo's Face ID and
        // auto-lock choices never reach the real ones.
        UserDefaults.standard.removePersistentDomain(forName: demoDefaults)
        let suite = UserDefaults(suiteName: demoDefaults)!
        AppDefaults.store = suite
        PushSecretStore.inMemory = true
        let preferences = SecurityPreferences(defaults: suite)
        // `-demoRoute autofill-offer[:on]` shows the first-run AutoFill offer;
        // it stays out of every other screenshot.
        preferences.autofillOffered = route?.hasPrefix("autofill-offer") != true
        let model = AppModel(
            dataDir: dir, preferences: preferences, publishesAutoFill: false, biometricKeys: .memory()
        )
        guard mode != "welcome" else { return model }
        Task { await seed(model, mode: mode) }
        return model
    }

    @MainActor private static func seed(_ model: AppModel, mode: String) async {
        guard await model.createDevice(passphrase: passphrase, deviceName: "iPhone", enableFaceID: false) else { return }
        guard mode != "empty" else { return }
        do {
            let vault = try await model.run { session in
                let created = try session.createVault(name: "personal")
                let id = created.vault.id
                for item in items {
                    _ = try session.createItem(
                        vault: id, kind: item.kind, name: item.name,
                        fields: item.fields.map { MobileFieldInput(name: $0.0, value: $0.1, kind: nil) },
                        favorite: item.favorite, tags: item.tags
                    )
                }
                _ = try session.createVault(name: "work")
                return created.vault
            }
            await model.vaultAdded(vault)
        } catch {
            model.report(error)
        }
        // As after a recovery kit was lost unconfirmed: `kit-unsaved` (Settings'
        // vault group).
        if route == "kit-unsaved", let id = model.selectedVault?.id {
            model.preferences.unsavedRecoveryKits.insert(id)
        }
        if mode == "locked" { model.lock(animated: false) }
        if route == "approval" { model.demoSetApprovals([approval(vault: model.selectedVault)]) }
        if route == "approval-two" {
            // Newest first, as polling sorts them.
            model.demoSetApprovals([
                approval(vault: model.selectedVault),
                approval(vault: model.vaults.first { $0.name == "work" }, id: 3, device: "build-server", age: 40),
            ])
        }
    }

    private struct Item {
        var kind: String
        var name: String
        var fields: [(String, String)]
        var favorite = false
        var tags: [String] = []
    }

    private static let items: [Item] = [
        Item(kind: "login", name: "GitHub", fields: [
            ("username", "ryan@example.com"), ("password", "vX9!qLm2#Tz7pRw4"), ("url", "https://github.com"),
            ("otp", "otpauth://totp/GitHub:ryan?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
        ], favorite: true, tags: ["work", "dev"]),
        Item(kind: "login", name: "Cloudflare", fields: [
            ("username", "ryan@example.com"), ("password", "hunter2-hunter2-hunter2"), ("url", "https://dash.cloudflare.com"),
        ], favorite: true, tags: ["work"]),
        Item(kind: "login", name: "Apple", fields: [
            ("username", "ryan@example.com"), ("password", "Tr0ub4dor&3-long-enough"), ("url", "https://appleid.apple.com"),
        ]),
        Item(kind: "login", name: "Fastmail", fields: [
            ("username", "ryan@example.com"), ("password", "password123"), ("url", "https://app.fastmail.com"),
            ("notes", "Recovery address is the old Gmail."),
        ], tags: ["personal"]),
        Item(kind: "login", name: "Netflix", fields: [
            ("username", "family@example.com"), ("password", "password123"), ("url", "https://netflix.com"),
        ], tags: ["personal"]),
        Item(kind: "card", name: "Amex Gold", fields: [
            ("number", "378282246310005"), ("expiry", "2029-08"), ("cvv", "1234"), ("cardholder", "Ryan Example"),
            ("brand", "American Express"),
        ]),
        Item(kind: "note", name: "Wi-Fi at the cabin", fields: [("notes", "Network: Pinecone\nPassword: woodstove-42")]),
        Item(kind: "identity", name: "Home", fields: [
            ("given-name", "Ryan"), ("family-name", "Example"), ("email", "ryan@example.com"),
            ("address-line1", "1 Infinite Loop"), ("city", "Cupertino"), ("region", "CA"), ("postal-code", "95014"),
        ]),
    ]

    private static func approval(
        vault: MobileVaultInfo?, id: Int = 1, device: String = "Ryan's MacBook Pro", age: UInt64 = 0
    ) -> MobilePendingApproval {
        let now = UInt64(Date().timeIntervalSince1970) - age
        let candidate = MobileApprovalCandidate(
            vaultId: vault?.id ?? "", vaultName: vault?.name ?? "personal", itemId: "demo",
            field: "password", title: "Cloudflare", query: "cloudflare"
        )
        return MobilePendingApproval(
            reqId: String(format: "%032ld", id), vaultId: vault?.id ?? "", vaultName: vault?.name ?? "personal",
            originDeviceId: String(repeating: "ab", count: 32), originDeviceName: device,
            caller: "opencode", destination: "api.cloudflare.com", carried: "Authorization header",
            command: "wrangler deploy", purpose: "Deploy the site worker", isFuzzy: false,
            candidates: [], exactItems: [candidate], issuedUnix: now, expiresUnix: now + 240
        )
    }
}
#endif