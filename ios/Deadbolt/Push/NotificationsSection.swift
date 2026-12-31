import SwiftUI
import UIKit
import UserNotifications

/// Settings › Notifications (prototype, off by default). Turning it on asks
/// for the relay's address, then for permission; the relay wakes this
/// iPhone when another device asks for a secret.
struct NotificationsSection: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    /// On, waiting for the relay's address.
    @State private var drafting = false
    @State private var address = ""
    /// The toggle's position while a change runs.
    @State private var pending: Bool?
    @State private var error: String?
    /// Notifications are off for Deadbolt in the Settings app.
    @State private var denied = false
    @State private var offerForcedOff = false
    @FocusState private var addressFocused: Bool

    private var registrar: PushRegistrar { .shared }
    private var showsDetails: Bool { registrar.isEnabled || drafting }

    var body: some View {
        Section {
            Toggle(
                "Approval requests",
                isOn: Binding(get: { pending ?? showsDetails }, set: { toggle($0) })
            )
            .disabled(pending != nil)
            if let relay = registrar.relay {
                LabeledContent("Relay", value: PushRelay.display(relay))
            } else if drafting {
                LabeledContent("Relay") {
                    TextField("Relay", text: $address, prompt: Text("https://relay.example.com"))
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($addressFocused)
                        .onSubmit(turnOn)
                        .disabled(pending != nil)
                }
                Button(action: turnOn) {
                    BusyLabel("Connect", busy: pending == true, busyAccessibilityLabel: "Connecting")
                }
                .disabled(PushRelay.origin(address) == nil || pending != nil)
            }
            if showsDetails, denied {
                InlineError(message: PushFailure.notificationsOff.errorDescription ?? "")
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
            }
            if let error {
                InlineError(message: error)
            }
        } footer: {
            if showsDetails {
                Text("The relay wakes this \(UIDevice.current.model) when another device asks for a secret.")
            }
        }
        .confirmationDialog("Couldn't reach the relay", isPresented: $offerForcedOff, titleVisibility: .visible) {
            Button("Turn off anyway", role: .destructive) { turnOff(force: true) }
        } message: {
            Text("Your other devices stop waking this \(UIDevice.current.model) once they sync.")
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            denied = await Self.notificationsDenied()
        }
        #if DEBUG
        .onAppear {
            if Demo.takes("notifications") || Demo.route == "push-rotate" {
                drafting = true
            }
        }
        #endif
    }

    private func toggle(_ on: Bool) {
        error = nil
        if on {
            // The field shows; the keyboard waits for a tap, so it never
            // covers the section on its way up.
            drafting = true
        } else if registrar.isEnabled {
            turnOff(force: false)
        } else {
            drafting = false
            addressFocused = false
        }
    }

    private func turnOn() {
        guard pending == nil, PushRelay.origin(address) != nil else { return }
        pending = true
        error = nil
        addressFocused = false
        Task {
            do {
                try await registrar.enable(relay: address, model: model)
                drafting = false
                denied = false
                #if DEBUG
                // `-demoRoute push-rotate`: as if a device was just removed from the selected vault.
                if Demo.takes("push-rotate"), let vault = model.selectedVault?.id {
                    await registrar.rotate(vault: vault, model: model)
                }
                #endif
            } catch PushFailure.notificationsOff {
                denied = true
            } catch {
                self.error = ErrorText.describe(error)
                // Nothing turned on: the toggle reads Off, the address waits for another try.
                drafting = false
            }
            pending = nil
        }
    }

    private func turnOff(force: Bool) {
        pending = false
        error = nil
        Task {
            do {
                try await registrar.disable(model: model, force: force)
                address = ""
            } catch {
                self.error = ErrorText.describe(error)
                offerForcedOff = true
            }
            pending = nil
        }
    }

    private static func notificationsDenied() async -> Bool {
        await withCheckedContinuation { done in
            UNUserNotificationCenter.current().getNotificationSettings { settings in
                done.resume(returning: settings.authorizationStatus == .denied)
            }
        }
    }
}