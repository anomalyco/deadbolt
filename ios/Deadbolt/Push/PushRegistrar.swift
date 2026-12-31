import Foundation
import Observation
import UIKit
import UserNotifications

/// Approval notifications (prototype, off by default). When on, a relay
/// holds this iPhone's APNs token under one random routing ID per vault,
/// and each vault publishes its own, so another device that asks for a
/// secret can wake this one. A vault's ID changes when this iPhone removes a
/// device from it (`rotate`), without touching the other vaults. The push
/// only says a device is asking; it carries nothing from the request and
/// can't approve anything.
///
/// Non-secret state (on, relay address, routing IDs, last token) lives in
/// `UserDefaults`; the registration secret, which owns every route at the
/// relay, in `PushSecretStore`. Every change runs one at a time.
@MainActor
@Observable
final class PushRegistrar {
    static let shared = PushRegistrar()

    private enum Key {
        static let enabled = "deadbolt.push.enabled"
        static let relay = "deadbolt.push.relay"
        /// Vault ID → its routing ID.
        static let routes = "deadbolt.push.routes"
        /// Routing IDs taken out of use whose unregister hasn't reached the
        /// relay yet: retried until it does.
        static let retired = "deadbolt.push.retired"
        /// The one routing ID every vault shared before per-vault routes.
        static let legacyRoutingId = "deadbolt.push.routingId"
        static let token = "deadbolt.push.token"
        /// When every route was last registered (Unix seconds).
        static let registeredAt = "deadbolt.push.registeredAt"
        /// Turned off, but the relay or a vault didn't take all of it yet:
        /// the vaults still carrying a routing ID. The relay address, the
        /// secret and `retired` stay until it's done.
        static let turningOff = "deadbolt.push.turningOff"
        #if DEBUG
        /// `-pushTestToken <hex>`: a stand-in APNs token, so the relay can be
        /// exercised in the Simulator without asking Apple for one.
        static let testToken = "pushTestToken"
        #endif
    }

    /// The relay forgets a route 90 days after it was last registered:
    /// routes are registered again once they're this old, at an unlock.
    static let refreshAfter: TimeInterval = 30 * 24 * 60 * 60

    private(set) var isEnabled: Bool
    /// The relay's origin, ending in `/`, while on.
    private(set) var relay: String?
    private(set) var isBusy = false

    @ObservationIgnored private weak var model: AppModel?
    @ObservationIgnored private var tokenWaiters: [UUID: CheckedContinuation<String, Error>] = [:]
    @ObservationIgnored private let defaults = AppDefaults.store
    /// The last change in line: each new one waits for it.
    @ObservationIgnored private var tail: Task<Void, Never>?
    /// The newest APNs token iOS handed out, ahead of the stored one until
    /// every route at the relay has it: new routes get it at once.
    @ObservationIgnored private var newestToken: String?

    private init() {
        isEnabled = defaults.bool(forKey: Key.enabled)
        relay = isEnabled ? defaults.string(forKey: Key.relay) : nil
    }

    func attach(_ model: AppModel) {
        self.model = model
    }

    var isUnlocked: Bool { model?.phase == .unlocked }

    private var routes: [String: String] {
        get { defaults.dictionary(forKey: Key.routes) as? [String: String] ?? [:] }
        set { newValue.isEmpty ? defaults.removeObject(forKey: Key.routes) : defaults.set(newValue, forKey: Key.routes) }
    }

    private var retired: [String] {
        get { defaults.stringArray(forKey: Key.retired) ?? [] }
        set { newValue.isEmpty ? defaults.removeObject(forKey: Key.retired) : defaults.set(newValue, forKey: Key.retired) }
    }

    /// What every change needs while on: the relay, the secret and the token.
    private struct Registration {
        let origin: URL
        let relay: String
        let secret: String
        let token: String
    }

    private var registration: Registration? {
        guard isEnabled, let relay, let origin = URL(string: relay),
              let secret = try? PushSecretStore.read(), let token = newestToken ?? defaults.string(forKey: Key.token)
        else { return nil }
        return Registration(origin: origin, relay: relay, secret: secret, token: token)
    }

    /// Runs `work` after every change before it, so two never interleave.
    private func serially(_ work: @escaping @MainActor () async throws -> Void) async throws {
        let previous = tail
        let task = Task { @MainActor in
            await previous?.value
            try await work()
        }
        tail = Task { _ = await task.result }
        try await task.value
    }

    // MARK: - Turning it on and off

    /// Asks for notification permission and a token, registers one new route
    /// per vault at the relay, then publishes each in its vault and syncs.
    /// Anything that fails undoes what came before it.
    func enable(relay raw: String, model: AppModel) async throws {
        guard !isBusy else { return }
        guard let origin = PushRelay.origin(raw) else { throw PushFailure.invalidAddress }
        isBusy = true
        defer { isBusy = false }
        try await serially { [self] in
            // A turn-off still finishing goes first; what the old relay
            // still won't take is forgotten, since a new secret replaces it.
            if isTurningOff {
                await resumeTurningOff(model: model)
                if isTurningOff { forgetTurnOff() }
            }
            let center = UNUserNotificationCenter.current()
            guard try await center.requestAuthorization(options: [.alert, .sound]) else {
                throw PushFailure.notificationsOff
            }
            let token = try await deviceToken()
            let secret = try PushRelay.randomHex()
            try PushSecretStore.save(secret)
            var added: [String: String] = [:]
            do {
                for vault in model.vaults.map(\.id) {
                    let routingId = try PushRelay.randomHex()
                    try await PushRelay.register(origin: origin, routingId: routingId, token: token, secret: secret)
                    added[vault] = routingId
                }
                try await publish(added, relay: origin.absoluteString, model: model)
            } catch {
                for routingId in added.values {
                    try? await PushRelay.unregister(origin: origin, routingId: routingId, secret: secret)
                }
                try? PushSecretStore.delete()
                throw error
            }
            defaults.set(true, forKey: Key.enabled)
            defaults.set(origin.absoluteString, forKey: Key.relay)
            defaults.set(token, forKey: Key.token)
            defaults.set(Date().timeIntervalSince1970, forKey: Key.registeredAt)
            routes = added
            isEnabled = true
            relay = origin.absoluteString
            model.scheduleAutofillRefresh(syncRemote: true)
        }
    }

    /// Removes every route from the relay first (so a failure leaves it on,
    /// to try again), then the routing IDs from every vault, and syncs.
    /// `force` turns it off even when the relay can't be reached. Whatever
    /// the relay or a vault didn't take yet is kept as "turning off" and
    /// retried at each `publish`; the secret that owns those routes is only
    /// deleted once they're all gone.
    func disable(model: AppModel, force: Bool = false) async throws {
        guard !isBusy, isEnabled else { return }
        isBusy = true
        defer { isBusy = false }
        try await serially { [self] in
            let all = Set(Array(routes.values) + retired + [defaults.string(forKey: Key.legacyRoutingId)].compactMap { $0 })
            var left: [String] = []
            if let origin = relay.flatMap(URL.init(string:)), let secret = try? PushSecretStore.read() {
                for routingId in all {
                    do {
                        try await PushRelay.unregister(origin: origin, routingId: routingId, secret: secret)
                    } catch {
                        if !force { throw error }
                        left.append(routingId)
                    }
                }
            }
            let uncleared = await clearRoutes(model.vaults.map(\.id), model: model)
            model.scheduleAutofillRefresh(syncRemote: true)
            for key in [Key.enabled, Key.routes, Key.legacyRoutingId, Key.token, Key.registeredAt] {
                defaults.removeObject(forKey: key)
            }
            newestToken = nil
            retired = left
            defaults.set(uncleared, forKey: Key.turningOff)
            if left.isEmpty && uncleared.isEmpty { forgetTurnOff() }
            isEnabled = false
            relay = nil
        }
    }

    private var isTurningOff: Bool { defaults.object(forKey: Key.turningOff) != nil }

    /// A turn-off the relay or a vault didn't fully take: the rest, again.
    private func resumeTurningOff(model: AppModel) async {
        guard model.phase == .unlocked, model.vaultsLoaded else { return }
        if let origin = defaults.string(forKey: Key.relay).flatMap(URL.init(string:)),
           let secret = try? PushSecretStore.read() {
            var left: [String] = []
            for routingId in Set(retired) {
                do {
                    try await PushRelay.unregister(origin: origin, routingId: routingId, secret: secret)
                } catch {
                    left.append(routingId)
                }
            }
            retired = left
        } else {
            // Nothing left that could reach them.
            retired = []
        }
        // A vault removed meanwhile has nothing left to clear.
        let here = Set(model.vaults.map(\.id))
        let pending = (defaults.stringArray(forKey: Key.turningOff) ?? []).filter(here.contains)
        let uncleared = await clearRoutes(pending, model: model)
        if uncleared.count < pending.count { model.scheduleAutofillRefresh(syncRemote: true) }
        defaults.set(uncleared, forKey: Key.turningOff)
        if retired.isEmpty && uncleared.isEmpty { forgetTurnOff() }
    }

    /// The end of turning off: nothing at the relay or in a vault is left.
    private func forgetTurnOff() {
        for key in [Key.relay, Key.retired, Key.turningOff] { defaults.removeObject(forKey: key) }
        try? PushSecretStore.delete()
    }

    /// Clears each vault's routing ID; returns the vaults that didn't take it.
    private func clearRoutes(_ vaults: [String], model: AppModel) async -> [String] {
        guard !vaults.isEmpty else { return [] }
        let failed = try? await model.run { session in
            vaults.filter { vault in (try? session.clearPushRegistration(vault: vault)) == nil }
        }
        return failed ?? vaults
    }

    // MARK: - Routes per vault

    /// After unlocking or a change to the vault list: every vault gets its
    /// own route (a new vault, or one whose new route failed before), a vault
    /// no longer here loses its, and every vault carries its routing ID. the core
    /// writes nothing for a vault that already has it.
    func publish(to model: AppModel) async {
        _ = try? await serially { [self] in
            if isTurningOff { return await resumeTurningOff(model: model) }
            guard let registration, model.phase == .unlocked, model.vaultsLoaded else { return }
            // A token iOS changed that a route still lacks: hand it over again.
            if let newest = newestToken, newest != defaults.string(forKey: Key.token) {
                try? await reregisterAll(token: newest, registration)
            }
            let vaults = Set(model.vaults.map(\.id))
            var current = routes
            for (vault, routingId) in current where !vaults.contains(vault) {
                current[vault] = nil
                retired.append(routingId)
            }
            for vault in vaults where current[vault] == nil {
                guard let routingId = try? PushRelay.randomHex() else { continue }
                do {
                    try await PushRelay.register(
                        origin: registration.origin, routingId: routingId, token: registration.token, secret: registration.secret
                    )
                    current[vault] = routingId
                } catch {
                    // Tried again at the next unlock or vault change.
                }
            }
            routes = current
            // Every vault has its own now: the shared one from before goes.
            if let legacy = defaults.string(forKey: Key.legacyRoutingId), vaults.allSatisfy({ current[$0] != nil }) {
                defaults.removeObject(forKey: Key.legacyRoutingId)
                retired.append(legacy)
            }
            await unregisterRetired(registration)
            await refreshIfDue(current, registration)
            try? await publish(current, relay: registration.relay, model: model)
        }
    }

    /// Registers every route again once the last time is `refreshAfter`
    /// old, so the relay never lets one lapse while this iPhone is in use.
    /// Only a full success restarts the clock; a failure tries again at the
    /// next unlock.
    private func refreshIfDue(_ routes: [String: String], _ registration: Registration) async {
        let last = defaults.double(forKey: Key.registeredAt)
        guard Date().timeIntervalSince1970 - last >= Self.refreshAfter else { return }
        for routingId in Set(routes.values) {
            do {
                try await PushRelay.register(
                    origin: registration.origin, routingId: routingId, token: registration.token, secret: registration.secret
                )
            } catch {
                return
            }
        }
        defaults.set(Date().timeIntervalSince1970, forKey: Key.registeredAt)
    }

    /// This iPhone removed a device from `vault`. That device may still know
    /// the vault's routing ID, so the vault gets a new one: the old one is
    /// unregistered first (and retried until the relay has it), then a new
    /// one registered and published. The other vaults keep theirs.
    func rotate(vault: String, model: AppModel) async {
        _ = try? await serially { [self] in
            guard let registration else { return }
            var current = routes
            if let old = current.removeValue(forKey: vault) {
                routes = current
                retired.append(old)
            }
            await unregisterRetired(registration)
            let routingId = try PushRelay.randomHex()
            // On failure the vault has no route here: the next publish adds one.
            try await PushRelay.register(
                origin: registration.origin, routingId: routingId, token: registration.token, secret: registration.secret
            )
            current[vault] = routingId
            routes = current
            try await publish([vault: routingId], relay: registration.relay, model: model)
            model.scheduleAutofillRefresh(syncRemote: true, vault: vault)
        }
    }

    /// Unregisters every retired routing ID; the ones the relay didn't take stay.
    private func unregisterRetired(_ registration: Registration) async {
        var left: [String] = []
        for routingId in Set(retired) {
            do {
                try await PushRelay.unregister(origin: registration.origin, routingId: routingId, secret: registration.secret)
            } catch {
                left.append(routingId)
            }
        }
        retired = left
    }

    /// Writes each vault's routing ID into it. Fails only when no vault took one.
    private func publish(_ routes: [String: String], relay: String, model: AppModel) async throws {
        guard !routes.isEmpty else { return }
        try await model.run { session in
            var published = 0
            var firstError: Error?
            for (vault, routingId) in routes {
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
        newestToken = token
        finishTokenWait(.success(token))
        guard !enabling, isEnabled, defaults.string(forKey: Key.token) != token else { return }
        Task { await reregister(token: token) }
    }

    func didFailToRegister(_ error: Error) {
        finishTokenWait(.failure(PushFailure.registration(error.localizedDescription)))
    }

    /// The token changed under working routes: hand the relay the new one
    /// for each. A failure is retried at the next `publish` (an unlock or a
    /// vault change) and the next launch, which asks for the token again.
    private func reregister(token: String) async {
        _ = try? await serially { [self] in
            guard let registration else { return }
            try await reregisterAll(token: token, registration)
        }
    }

    /// Every route, with `token`; stored as the routes' token only once all took it.
    private func reregisterAll(token: String, _ registration: Registration) async throws {
        let ids = Array(routes.values) + [defaults.string(forKey: Key.legacyRoutingId)].compactMap { $0 }
        for routingId in Set(ids) {
            try await PushRelay.register(
                origin: registration.origin, routingId: routingId, token: token, secret: registration.secret
            )
        }
        defaults.set(token, forKey: Key.token)
        defaults.set(Date().timeIntervalSince1970, forKey: Key.registeredAt)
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