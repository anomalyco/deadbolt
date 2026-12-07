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
    /// Until when activating leaves the curtain up (`AutoLock.now()`'s clock).
    private var heldUntil: TimeInterval = 0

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

    /// Keeps the curtain up for `seconds` past the next activation: an
    /// auto-lock on the way back drops the unlocked screen and its sheets,
    /// and this covers them while they go.
    func hold(for seconds: TimeInterval) {
        heldUntil = max(heldUntil, AutoLock.now() + seconds)
    }

    private func uncover(_ scene: UIWindowScene) {
        guard let window = windows[ObjectIdentifier(scene)] else { return }
        let wait = heldUntil - AutoLock.now()
        if wait > 0 {
            Task { [weak scene] in
                try? await Task.sleep(for: .seconds(wait))
                // Deactivated again meanwhile (a Face ID prompt): stay covered.
                guard let scene, scene.activationState == .foregroundActive else { return }
                self.uncover(scene)
            }
            return
        }
        window.isHidden = true
        window.isUserInteractionEnabled = false
    }

    private func makeWindow(for scene: UIWindowScene) -> UIWindow {
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        let host = UIHostingController(rootView: PrivacyCurtainView().ignoresSafeArea())
        // Opaque from the first frame, before SwiftUI draws the mark.
        host.view.backgroundColor = Theme.ink
        window.rootViewController = host
        window.backgroundColor = Theme.ink
        windows[ObjectIdentifier(scene)] = window
        return window
    }
}

/// Covers the whole window whenever the scene is not active, so the app
/// switcher's snapshot never shows a title, secret, code or approval.
struct PrivacyCurtainView: View {
    var body: some View {
        ZStack {
            Color(uiColor: Theme.ink).ignoresSafeArea()
            VStack(spacing: 14) {
                DeadboltMark(size: 56)
                Text("Deadbolt")
                    .font(.headline)
                    .foregroundStyle(.white.opacity(0.85))
            }
        }
        .environment(\.colorScheme, .dark)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Deadbolt is hidden")
    }
}
