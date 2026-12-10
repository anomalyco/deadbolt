import SwiftUI

/// How a vault arrives on this device: joined from another device, created
/// fresh, or recovered with its 24 words. Before the first vault it also
/// offers Face ID, since Settings doesn't exist yet.
struct AddVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var isFirstVault = false
    /// Checked on appear and on each return to the foreground, not per render.
    @State private var faceIDAvailable = false
    @State private var pushed: VaultFlow?

    var body: some View {
        List {
            Section {
                NavigationLink { JoinVaultView() } label: {
                    choice("Join a vault", "From a device that already has it", "laptopcomputer.and.iphone")
                }
                NavigationLink { NewVaultView() } label: {
                    choice("New vault", "Starts empty, with its own recovery kit", "plus.rectangle.on.folder")
                }
                NavigationLink { RecoverVaultView() } label: {
                    choice("Recover a vault", "With its recovery kit, when every device is lost", "lifepreserver")
                }
            }
            if isFirstVault, FaceIDOffer.shows(available: faceIDAvailable, enrolled: model.biometricEnrolled) {
                FaceIDOfferSection()
                    .transition(.opacity)
            }
        }
        .animation(reduceMotion ? nil : .smooth(duration: 0.2), value: model.biometricEnrolled)
        .readableWidth()
        .navigationTitle(isFirstVault ? "Add your first vault" : "Add a vault")
        .navigationDestination(item: $pushed) { $0.screen }
        .toolbar {
            if isFirstVault {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Lock", systemImage: "lock") { model.lock() }
                }
            }
        }
        .onAppear {
            faceIDAvailable = Biometrics.available()
            #if DEBUG
            // `-demo unlocked` passes through here before its vault exists.
            if Demo.mode == "empty", pushed == nil, let route = VaultFlow.demoRoute() { pushed = route }
            #endif
        }
        .onChange(of: scenePhase) { _, phase in if phase == .active { faceIDAvailable = Biometrics.available() } }
    }

    private func choice(_ title: String, _ detail: String, _ symbol: String) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: symbol)
        }
        .padding(.vertical, 4)
    }
}

/// Before the first vault (and before Settings exists): one tap turns on
/// Face ID unlock. The list hides it once it's on; errors stay inline.
private struct FaceIDOfferSection: View {
    @Environment(AppModel.self) private var model
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Section {
            Button {
                enable()
            } label: {
                HStack {
                    Label("Turn on \(Biometrics.label)", systemImage: Biometrics.symbol)
                    Spacer()
                    if busy { ProgressView().accessibilityLabel("Turning on \(Biometrics.label)") }
                }
            }
            .disabled(busy)
        } footer: {
            if let error {
                InlineError(message: error)
            } else {
                Text("Unlock without typing your passphrase.")
            }
        }
    }

    private func enable() {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            switch await model.setFaceID(true) {
            case .done: model.show("\(Biometrics.label) is on", symbol: Biometrics.symbol)
            case .cancelled, .interrupted: break
            case let .failed(message): error = message
            }
            busy = false
        }
    }
}