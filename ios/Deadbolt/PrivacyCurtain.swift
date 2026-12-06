import SwiftUI
import UIKit

/// M3: the privacy curtain lives in its own window above everything the app
/// presents (sheets, alerts, the keyboard), one per window scene. UIKit posts
/// these scene notifications on the main thread, and the observers run
/// synchronously while the post is delivered, so the curtain is up before
/// iOS snapshots the window for the app switcher.
@MainActor
final class PrivacyCurtain {
    static let shared = PrivacyCurtain()

    private var windows: [ObjectIdentifier: UIWindow] = [:]
    private var observers: [NSObjectProtocol] = []

    func install() {
        guard observers.isEmpty else { return }
        observe(UIScene.willDeactivateNotification) { $0.cover($1) }
        observe(UIScene.didEnterBackgroundNotification) { $0.cover($1) }
        observe(UIScene.didActivateNotification) { $0.uncover($1) }
        observe(UIScene.didDisconnectNotification) { curtain, scene in
            curtain.windows[ObjectIdentifier(scene)] = nil
        }
    }

    private func observe(_ name: Notification.Name, _ action: @escaping @MainActor (PrivacyCurtain, UIWindowScene) -> Void) {
        observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { note in
            // UIScene is main-actor isolated (so Sendable); the Notification is not.
            let scene = note.object as? UIWindowScene
            MainActor.assumeIsolated {
                guard let scene else { return }
                action(PrivacyCurtain.shared, scene)
            }
        })
    }

    private func cover(_ scene: UIWindowScene) {
        let window = windows[ObjectIdentifier(scene)] ?? makeWindow(for: scene)
        window.isUserInteractionEnabled = true
        window.isHidden = false
        window.layoutIfNeeded()
    }

    private func uncover(_ scene: UIWindowScene) {
        guard let window = windows[ObjectIdentifier(scene)] else { return }
        window.isHidden = true
        window.isUserInteractionEnabled = false
    }

    private func makeWindow(for scene: UIWindowScene) -> UIWindow {
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        let host = UIHostingController(rootView: PrivacyCurtainView().ignoresSafeArea())
        // Opaque from the first frame, before SwiftUI draws the mark.
        host.view.backgroundColor = UIColor(hex: 0x0B0D10)
        window.rootViewController = host
        window.backgroundColor = UIColor(hex: 0x0B0D10)
        windows[ObjectIdentifier(scene)] = window
        return window
    }
}