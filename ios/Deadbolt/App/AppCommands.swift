import SwiftUI

/// What the unlocked tabs offer the menu bar and a hardware keyboard,
/// published by `MainTabs` while it's on screen; nil while locked or
/// before the first vault. Commands read their state from here, not from
/// the model: a focused value is what makes the menu bar update.
struct MainActions {
    var newItem: @MainActor () -> Void
    var find: @MainActor () -> Void
    var settings: @MainActor () -> Void
    var sync: @MainActor () -> Void
    var lock: @MainActor () -> Void
    var canCreate: Bool
    /// No sheet or alert up: what would open or switch behind one waits.
    var clear: Bool
    var syncing: Bool
}

private struct MainActionsKey: FocusedValueKey {
    typealias Value = MainActions
}

extension FocusedValues {
    var mainActions: MainActions? {
        get { self[MainActionsKey.self] }
        set { self[MainActionsKey.self] = newValue }
    }
}

/// The iPad menu bar and keyboard shortcuts: the desktop's `⌘N`, `⌘F`,
/// `⌘L` and `⌘,`, plus `⌘R` to sync. Menu items use the platform's title
/// case.
struct DeadboltCommands: Commands {
    @FocusedValue(\.mainActions) private var actions

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Item") { actions?.newItem() }
                .keyboardShortcut("n")
                .disabled(actions?.canCreate != true || actions?.clear != true)
        }
        CommandGroup(replacing: .appSettings) {
            Button("Settings…") { actions?.settings() }
                .keyboardShortcut(",")
                .disabled(actions?.clear != true)
        }
        CommandMenu("Vault") {
            Button("Search") { actions?.find() }
                .keyboardShortcut("f")
                .disabled(actions?.clear != true)
            Button("Sync Now") { actions?.sync() }
                .keyboardShortcut("r")
                .disabled(actions == nil || actions?.syncing == true)
            Divider()
            Button("Lock") { actions?.lock() }
                .keyboardShortcut("l")
                .disabled(actions == nil)
        }
    }
}
