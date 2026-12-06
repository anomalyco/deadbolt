import UIKit
import UniformTypeIdentifiers

/// How a copied value lives on the pasteboard. Secrets stay on this device
/// (never Universal Clipboard) and expire after 30 seconds. Nothing clears the
/// pasteboard when the app goes to the background: that is exactly when the
/// user switches apps to paste.
struct ClipboardPolicy: Equatable, Sendable {
    var lifetime: TimeInterval?
    var localOnly: Bool

    static let secret = ClipboardPolicy(lifetime: 30, localOnly: true)
    /// Device fingerprints and other public identifiers.
    static let publicValue = ClipboardPolicy(lifetime: nil, localOnly: false)

    func options(now: Date = Date()) -> [UIPasteboard.OptionsKey: Any] {
        var options: [UIPasteboard.OptionsKey: Any] = [:]
        if localOnly { options[.localOnly] = true }
        if let lifetime { options[.expirationDate] = now.addingTimeInterval(lifetime) }
        return options
    }
}

@MainActor
enum Clipboard {
    static func copy(_ value: String, policy: ClipboardPolicy = .secret, to pasteboard: UIPasteboard = .general) {
        pasteboard.setItems([[UTType.utf8PlainText.identifier: value]], options: policy.options())
    }
}