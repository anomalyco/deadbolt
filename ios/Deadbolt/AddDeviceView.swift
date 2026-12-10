import CoreImage.CIFilterBuiltins
import SwiftUI

/// Add device: this device's four-word code and its QR code, counting down.
/// It waits; when a device uses the code it says who joined, with a quiet
/// Remove, and closes itself. Closing it ends the code.
struct AddDeviceView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vault: MobileVaultInfo
    @State private var handle: MobilePairingHandle?
    @State private var code: String?
    @State private var expires: UInt64 = 0
    @State private var joined: MobileDeviceInfo?
    @State private var problem: String?
    @State private var removing = false
    /// Bumped by every start and stop, so a stale wait never lands.
    @State private var attempt = 0

    /// How long "<name> joined" stays before the sheet closes itself.
    static let joinedFor: Duration = .seconds(3)

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                if let joined {
                    joinedView(joined)
                } else if let code {
                    codeView(code)
                } else if let problem {
                    problemView(problem)
                } else {
                    ProgressView().frame(maxWidth: .infinity, minHeight: 320)
                }
            }
            .padding(24)
            .frame(maxHeight: .infinity, alignment: .top)
            .background(Theme.background)
            .navigationTitle("Add device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(joined == nil ? "Cancel" : "Done") { dismiss() }.disabled(removing)
                }
            }
        }
        .interactiveDismissDisabled(removing)
        .task { await start() }
        .onDisappear { stop() }
    }

    private func codeView(_ code: String) -> some View {
        ExpiryCountdown(expires: expires, onExpire: expired) { left in
            VStack(spacing: 20) {
                if let image = QRImage.make(code) {
                    Image(uiImage: image)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .padding(14)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .frame(maxWidth: 240)
                        .accessibilityLabel("QR code")
                }
                Text(JoinCode.spaced(code))
                    .font(.code(.title3, weight: .semibold))
                    .multilineTextAlignment(.center)
                    .selectable(true)
                    .accessibilityLabel("Code: \(JoinCode.spaced(code))")
                Text(Self.clock(left))
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.secondary)
                ProgressView().controlSize(.small)
            }
            .frame(maxWidth: .infinity)
        }
    }

    private func joinedView(_ device: MobileDeviceInfo) -> some View {
        VStack(spacing: 14) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("\(DeviceSeen.name(device)) joined")
                .font(.title3.weight(.semibold))
                .multilineTextAlignment(.center)
            Button(removing ? "Removing…" : "Remove") { remove(device) }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .buttonStyle(.borderless)
                .disabled(removing)
        }
        .frame(maxWidth: .infinity, minHeight: 320)
    }

    private func problemView(_ message: String) -> some View {
        VStack(spacing: 16) {
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("New code") { Task { await start() } }
                .buttonStyle(SecondaryButtonStyle())
        }
        .frame(maxWidth: .infinity, minHeight: 320)
    }

    static func clock(_ left: Double) -> String {
        let seconds = Int(left.rounded(.up))
        return "\(seconds / 60):\(String(format: "%02d", seconds % 60))"
    }

    private func start() async {
        stop()
        attempt += 1
        let mine = attempt
        problem = nil
        joined = nil
        let id = vault.id
        do {
            let started = try await model.run { try $0.startIrohAdd(vault: id) }
            guard mine == attempt, !Task.isCancelled else {
                started.cancel()
                return
            }
            handle = started
            expires = started.expiresUnix()
            code = started.code()
            let device = try await AppModel.background { try started.waitForDevice() }
            guard mine == attempt else { return }
            handle = nil
            code = nil
            withAnimation(.smooth(duration: 0.2)) { joined = device }
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            model.devicesChanged()
            try? await Task.sleep(for: Self.joinedFor)
            if mine == attempt, !removing { dismiss() }
        } catch MobileError.Locked {
        } catch {
            guard mine == attempt else { return }
            code = nil
            problem = ErrorText.describe(error)
        }
    }

    private func expired() {
        guard joined == nil, code != nil else { return }
        stop()
        problem = "That code expired."
    }

    /// Ends the code: a waiting device can't use it any more.
    private func stop() {
        attempt += 1
        handle?.cancel()
        handle = nil
        code = nil
    }

    private func remove(_ device: MobileDeviceInfo) {
        let id = vault.id, target = device.id
        removing = true
        Task {
            defer { removing = false }
            do {
                try await model.mutate(vault: id) {
                    try $0.removeDevice(vault: id, device: target, stolen: false, sinceUnix: nil)
                }
                model.devicesChanged()
                dismiss()
            } catch {
                problem = ErrorText.describe(error)
                joined = nil
            }
        }
    }
}

/// A QR code for `text`, sharp at any size (draw it with `.interpolation(.none)`).
enum QRImage {
    static func make(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let image = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: image)
    }
}
