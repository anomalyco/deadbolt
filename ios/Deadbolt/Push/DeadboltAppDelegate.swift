import UIKit
import UserNotifications

/// UIKit's side of the app: the scene delegate that receives Home Screen
/// quick actions, the APNs token, and approval notifications.
final class DeadboltAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Before launch finishes, or a tap that launched the app is lost.
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.setNotificationCategories([ApprovalNotification.category])
        PushRegistrar.shared.didLaunch()
        return true
    }

    func application(
        _ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: connectingSceneSession.role)
        configuration.delegateClass = QuickActionSceneDelegate.self
        return configuration
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        PushRegistrar.shared.didRegister(token: deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        PushRegistrar.shared.didFailToRegister(error)
    }

    /// In the foreground: unlocked, the request opens as a sheet on its own,
    /// so there's no banner; locked, the banner says why to unlock.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        guard notification.request.content.categoryIdentifier == ApprovalNotification.categoryId else { return [] }
        return await Self.arrived()
    }

    /// The tap, or Review: open, unlock, then fetch the signed requests.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        let category = response.notification.request.content.categoryIdentifier
        let action = response.actionIdentifier
        guard category == ApprovalNotification.categoryId,
              action == UNNotificationDefaultActionIdentifier || action == ApprovalNotification.reviewAction
        else { return }
        await Self.review()
    }

    @MainActor private static func arrived() -> UNNotificationPresentationOptions {
        let unlocked = PushRegistrar.shared.isUnlocked
        SystemActionInbox.deliver(.reviewApprovals)
        return unlocked ? [] : [.banner, .list, .sound]
    }

    @MainActor private static func review() {
        SystemActionInbox.deliver(.reviewApprovals)
    }
}

/// The relay's push: `{"aps":{"alert":"A device is asking for a secret",
/// "category":"DEADBOLT_APPROVAL"}}`. Its text is fixed by the relay, so it
/// never names a device, vault or secret.
enum ApprovalNotification {
    static let categoryId = "DEADBOLT_APPROVAL"
    static let reviewAction = "DEADBOLT_REVIEW"

    static var category: UNNotificationCategory {
        UNNotificationCategory(
            identifier: categoryId,
            actions: [UNNotificationAction(identifier: reviewAction, title: "Review", options: [.foreground])],
            intentIdentifiers: []
        )
    }
}