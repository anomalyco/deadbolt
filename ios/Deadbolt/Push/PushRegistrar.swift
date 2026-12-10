import Foundation
import Observation
import UIKit
import UserNotifications

/// Approval notifications (prototype, off by default). When on, a relay
/// holds this iPhone's APNs token under a random routing ID, and each vault
/// publishes that routing ID so another device that asks for a secret can
/// wake this one. The push only says a device is asking; it carries nothing
/// from the request and can't approve anything.
///
/// Non-secret state (on, relay address, routing ID, last token) lives in
/// `UserDefaults`; the registration secret in `PushSecretStore`.
@MainActor
@Observable
final class PushRegistrar {
    static let shared = PushRegistrar()

    private enum Key {
        static let enabled = "deadbolt.push.enabled"
        static let relay = "deadbolt.push.relay"
        static let routingId = "deadbolt.push.routingId"
        static let token = "deadbolt.push.token"
        #if DEBUG
        /// `-pushTestToken <hex>`: a stand-in APNs token, so the relay can be
        /// exercised in the Simulator without asking Apple for one.
        static let testToken = "pushTestToken"
        #endif
    }

    private(set) var isEnabled: Bool
    /// The relay's origin, ending in `/`, while on.
    private(set) var relay: String?
    private(set) var isBusy = false

    @ObservationIgnored private weak var model: AppModel?
    @ObservationIgnored private var tokenWaiters: [UUID: CheckedContinuation<String, Error>] = [:]
    @ObservationIgnored private let defaults = UserDefaults.standard

    private init() {
        isEnabled = defaults.bool(forKey: Key.enabled)
        relay = isEnabled ? defaults.string(forKey: Key.relay) : nil
    }

    func attach(_ model: AppModel) {
        self.model = model
    }

    var isUnlocked: Bool { model?.phase == .unlocked }

    // MARK: - Turning it on and off

    /// Asks for notification permission and a token, registers a new route
    /// at the relay, then publishes it in every vault and syncs. Anything
    /// that fails undoes what came before it.
    func enable(relay raw: String, model: AppModel) async throws {
        guard !isBusy else { return }
        guard let origin = PushRelay.origin(raw) else { throw PushFailure.invalidAddress }
        isBusy = true
        defer { isBusy = false }
        let center = UNUserNotificationCenter.current()
        guard try await center.requestAuthorization(options: [.alert, .sound]) else {
            throw PushFailure.notificationsOff
        }
        let token = try await deviceToken()
        let routingId = try PushRelay.randomHex()
        let secret = try PushRelay.randomHex()
        try PushSecretStore.save(secret)
        do {
            try await PushRelay.register(origin: origin, routingId: routingId, token: token, secret: secret)
        } catch {
            try? PushSecretStore.delete()
            throw error
        }
        do {
            try await publish(routingId: routingId, relay: origin.absoluteString, model: model)
        } catch {
            try? await PushRelay.unregister(origin: origin, routingId: routingId, secret: secret)
            try? PushSecretStore.delete()
            throw error
        }
        defaults.set(true, forKey: Key.enabled)
        defaults.set(origin.absoluteString, forKey: Key.relay)
        defaults.set(routingId, forKey: Key.routingId)
        defaults.set(token, forKey: Key.token)
        isEnabled = true
        relay = origin.absoluteString
        model.scheduleAutofillRefresh(syncRemote: true)
    }

    /// Removes the route from the relay first (so a failure leaves it on, to
    /// try again), then the routing ID from every vault, and syncs. `force`
    /// skips a relay that can't be reached.
    func disable(model: AppModel, force: Bool = false) async throws {
        guard !isBusy, isEnabled else { return }
        isBusy = true
        defer { isBusy = false }
        if let origin = relay.flatMap(URL.init(string:)),
           let routingId = defaults.string(forKey: Key.routingId),
           let secret = try? PushSecretStore.read() {
            do {
                try await PushRelay.unregister(origin: origin, routingId: routingId, secret: secret)
            } catch {
                if !force { throw error }
            }
        }
        let vaults = model.vaults.map(\.id)
        _ = try? await model.run { session in
            for vault in vaults { try? session.clearPushRegistration(vault: vault) }
        }
        model.scheduleAutofillRefresh(syncRemote: true)
        for key in [Key.enabled, Key.relay, Key.routingId, Key.token] { defaults.removeObject(forKey: key) }
        try? PushSecretStore.delete()
        isEnabled = false
        relay = nil
    }

    /// After unlocking or adding a vault: every vault carries the routing ID.
    /// Rust writes nothing for a vault that already has it.
    func publish(to model: AppModel) async {
        guard isEnabled, let relay, let routingId = defaults.string(forKey: Key.routingId) else { return }
        try? await publish(routingId: routingId, relay: relay, model: model)
    }

    /// Fails only when no vault took it.
    private func publish(routingId: String, relay: String, model: AppModel) async throws {
        let vaults = model.vaults.map(\.id)
        try await model.run { session in
            var published = 0
            var firstError: Error?
            for vault in vaults {
                do {
                    try session.setPushRegistration(vault: vault, routingId: routingId, relayUrl: relay)
                    published += 1
                } catch {
                    firstError = firstError ?? error
                }
            }
            if published == 0, let firstError { throw firstError }
        }
    }

    // MARK: - APNs token

    /// At launch: iOS may hand out a new token, so ask again while on.
    func didLaunch() {
        guard isEnabled else { return }
        #if DEBUG
        if let test = defaults.string(forKey: Key.testToken), !test.isEmpty { return }
        #endif
        UIApplication.shared.registerForRemoteNotifications()
    }

    func didRegister(token data: Data) {
        let token = PushRelay.hex(data)
        let enabling = !tokenWaiters.isEmpty
        finishTokenWait(.success(token))
        guard !enabling, isEnabled, defaults.string(forKey: Key.token) != token else { return }
        Task { await reregister(token: token) }
    }

    func didFailToRegister(_ error: Error) {
        finishTokenWait(.failure(PushFailure.registration(error.localizedDescription)))
    }

    /// The token changed under a working route: hand the relay the new one.
    /// A failure is retried at the next launch, which asks for the token again.
    private func reregister(token: String) async {
        guard let origin = relay.flatMap(URL.init(string:)),
              let routingId = defaults.string(forKey: Key.routingId),
              let secret = try? PushSecretStore.read()
        else { return }
        do {
            try await PushRelay.register(origin: origin, routingId: routingId, token: token, secret: secret)
            defaults.set(token, forKey: Key.token)
        } catch {}
    }

    private func deviceToken() async throws -> String {
        #if DEBUG
        if let test = defaults.string(forKey: Key.testToken), !test.isEmpty { return test }
        #endif
        let id = UUID()
        return try await withCheckedThrowingContinuation { continuation in
            tokenWaiters[id] = continuation
            UIApplication.shared.registerForRemoteNotifications()
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(20))
                self?.tokenWaiters.removeValue(forKey: id)?.resume(throwing: PushFailure.noToken)
            }
        }
    }

    private func finishTokenWait(_ result: Result<String, Error>) {
        let waiters = tokenWaiters.values
        tokenWaiters = [:]
        waiters.forEach { $0.resume(with: result) }
    }
}