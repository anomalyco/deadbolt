import AuthenticationServices
import SwiftUI

/// Once, after the first vault: AutoFill through the system's own prompt,
/// then, once it's on, Deadbolt as the app that sets up verification codes.
/// Any answer (or swiping it away) means it never shows again.
struct AutoFillOfferSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var busy = false
    @State private var enabled = false
    /// iOS declined (or rate-limited) its prompt: offer Settings instead.
    @State private var asked = false

    init() {}

    #if DEBUG
    /// `-demoRoute autofill-offer:on`: as after AutoFill was turned on.
    init(enabled: Bool) {
        _enabled = State(initialValue: enabled)
    }
    #endif

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                Image(systemName: enabled ? "checkmark.circle" : "rectangle.and.pencil.and.ellipsis")
                    .font(.system(size: 48, weight: .light))
                    .foregroundStyle(.secondary)
                    .contentTransition(.symbolEffect(.replace))
                    .padding(.bottom, 4)
                    .accessibilityHidden(true)
                Text(enabled ? "AutoFill is on" : "Fill from Deadbolt")
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Text(enabled
                    ? "Deadbolt can also be where new verification codes are set up."
                    : "Passwords, passkeys and codes, in apps and Safari.")
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: 420)
            .padding(.horizontal, 24)
            .padding(.top, 40)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .stepActions {
            if enabled {
                Button("Set up codes in Deadbolt") {
                    VerificationCodeSettings.open()
                    close()
                }
                .primaryAction()
                FallbackButton("Done", action: close)
            } else {
                Button(action: turnOn) {
                    BusyLabel(asked ? "Open AutoFill settings" : "Turn on AutoFill", busy: busy)
                }
                .primaryAction()
                .disabled(busy)
                FallbackButton("Not now", action: close)
                    .disabled(busy)
            }
        }
        .animation(.default, value: enabled)
        // Large type needs the whole screen to show the title above the buttons.
        .presentationDetents(dynamicTypeSize.isAccessibilitySize ? [.large] : [.medium, .large])
        // Opaque at the medium detent too: the glass half sheet let the
        // colorful rows behind wash out the secondary text.
        .presentationBackground(.background)
        .interactiveDismissDisabled(busy)
        // Swiped away while unlocked is an answer too; a lock isn't.
        .onDisappear { if model.phase == .unlocked { model.preferences.autofillOffered = true } }
    }

    /// The system's own prompt first, as in Settings; once that came back
    /// off, the AutoFill page in Settings.
    private func turnOn() {
        guard !busy else { return }
        model.preferences.autofillOffered = true
        if asked {
            ASSettingsHelper.openCredentialProviderAppSettings { _ in }
            return close()
        }
        busy = true
        Task {
            let on = await ASSettingsHelper.requestToTurnOnCredentialProviderExtension()
            busy = false
            if on {
                model.scheduleAutofillRefresh()
                enabled = true
            } else {
                asked = true
            }
        }
    }

    private func close() {
        model.preferences.autofillOffered = true
        dismiss()
    }
}
