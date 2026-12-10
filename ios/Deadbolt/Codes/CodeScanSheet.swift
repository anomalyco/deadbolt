import CoreImage
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
import Vision

/// Scans a verification-code setup QR code: with the camera, from a photo
/// or screenshot, or from a link or image on the clipboard (the system's
/// paste control, so iOS never asks). Calls `onScan` once with a TOTP link.
struct CodeScanSheet: View {
    let onScan: (OtpLink) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var access = CameraAccess.current
    @State private var photo: PhotosPickerItem?
    /// Why the last photo, paste or scanned link didn't work.
    @State private var message: String?
    @State private var reading = false

    var body: some View {
        NavigationStack {
            Group {
                switch access {
                case .authorized:
                    // The QR code on screen carries the code's secret.
                    QrCameraView(accepts: accepts, onScan: scanned)
                        .ignoresSafeArea()
                        .overlay { viewfinder }
                        .hiddenWhileCaptured(.block)
                        .overlay(alignment: .bottom) {
                            VStack(spacing: 16) {
                                Text(message ?? "Point at the setup QR code")
                                    .font(.subheadline.weight(.medium))
                                    .multilineTextAlignment(.center)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 10)
                                    .glassEffect()
                                    .animation(.snappy, value: message)
                                HStack(spacing: 12) {
                                    choosePhoto
                                    paste
                                }
                            }
                            .padding([.horizontal, .bottom], 24)
                        }
                case .notDetermined:
                    ProgressView()
                case .denied, .unavailable:
                    ContentUnavailableView {
                        Label(access == .denied ? "Camera access is off" : "No camera", systemImage: "qrcode.viewfinder")
                    } description: {
                        Text(message ?? "Choose a photo of the QR code, or paste its link.")
                    } actions: {
                        choosePhoto
                        paste
                        if access == .denied, let url = URL(string: UIApplication.openSettingsURLString) {
                            Button("Open Settings") { UIApplication.shared.open(url) }
                        }
                    }
                }
            }
            .overlay {
                if reading { ProgressView().controlSize(.large) }
            }
            .environment(\.colorScheme, access == .authorized ? .dark : colorScheme)
            .navigationTitle("Scan QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                }
            }
        }
        .task {
            if access == .notDetermined {
                access = await AVCaptureDevice.requestAccess(for: .video) ? CameraAccess.current : .denied
            }
        }
        .onChange(of: photo) { _, item in
            guard let item else { return }
            photo = nil
            read { await CodeReader.payloads(in: item) }
        }
    }

    /// A photo or screenshot of the code, through the system picker (no
    /// library access asked).
    private var choosePhoto: some View {
        PhotosPicker(selection: $photo, matching: .images) {
            Label("Choose photo", systemImage: "photo")
        }
        .buttonStyle(.glass)
    }

    /// The system's paste control: reads a copied link or image without
    /// iOS asking to allow pasting.
    private var paste: some View {
        PasteButton(supportedContentTypes: CodeReader.pasteTypes) { providers in
            let box = ProviderBox(providers)
            read { await CodeReader.payloads(pasted: box.providers) }
        }
        .buttonBorderShape(.capsule)
    }

    private var viewfinder: some View {
        RoundedRectangle(cornerRadius: 28, style: .continuous)
            .strokeBorder(.white.opacity(0.9), lineWidth: 3)
            .frame(width: 240, height: 240)
            .accessibilityHidden(true)
    }

    /// Takes TOTP links; a link that's the wrong kind says why and the
    /// camera keeps looking. Anything else is ignored.
    private func accepts(_ raw: String) -> Bool {
        guard OtpLink.looksLike(raw) else { return false }
        switch OtpLink.parse(raw) {
        case .success: return true
        case let .failure(failure):
            if message != failure.message { message = failure.message }
            return false
        }
    }

    private func scanned(_ raw: String) {
        guard case let .success(link) = OtpLink.parse(raw) else { return }
        finish(link)
    }

    /// The first TOTP link among what a photo or the clipboard held.
    private func read(_ load: @escaping @Sendable () async -> [String]) {
        reading = true
        message = nil
        Task {
            let payloads = await load()
            reading = false
            let results = payloads.map(OtpLink.parse)
            if let link = results.lazy.compactMap({ try? $0.get() }).first {
                finish(link)
            } else if payloads.contains(where: OtpLink.looksLike), case let .failure(failure)? = results.first {
                message = failure.message
            } else {
                message = "No verification code QR code or link found."
            }
        }
    }

    private func finish(_ link: OtpLink) {
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        onScan(link)
        dismiss()
    }
}

/// The clipboard's item providers, handed to the task that reads them.
private struct ProviderBox: @unchecked Sendable {
    let providers: [NSItemProvider]
    init(_ providers: [NSItemProvider]) { self.providers = providers }
}

/// Reads QR codes and links out of photos and the clipboard. Nothing read
/// is kept: the image data goes once it's been looked at.
enum CodeReader {
    static let pasteTypes: [UTType] = [.utf8PlainText, .plainText, .url, .image]

    /// The QR codes in a picked photo or screenshot.
    static func payloads(in item: PhotosPickerItem) async -> [String] {
        guard let data = try? await item.loadTransferable(type: Data.self) else { return [] }
        return await qrPayloads(in: data)
    }

    /// What was pasted: text as it is, and an image's QR codes.
    static func payloads(pasted providers: [NSItemProvider]) async -> [String] {
        var found: [String] = []
        for provider in providers {
            for type in [UTType.utf8PlainText, .plainText, .url] where provider.hasItemConformingToTypeIdentifier(type.identifier) {
                if let data = await load(provider, type), let text = String(data: data, encoding: .utf8) {
                    found.append(text)
                    break
                }
            }
            if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier),
               let data = await load(provider, .image) {
                found += await qrPayloads(in: data)
            }
        }
        return found
    }

    /// Vision first; Core Image's QR detector where Vision has no barcode
    /// detector (the Simulator).
    static func qrPayloads(in data: Data) async -> [String] {
        var request = DetectBarcodesRequest()
        request.symbologies = [.qr, .microQR]
        if let observations = try? await request.perform(on: data) {
            return observations.compactMap(\.payloadString)
        }
        guard let image = CIImage(data: data),
              let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        else { return [] }
        return detector.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }

    private static func load(_ provider: NSItemProvider, _ type: UTType) async -> Data? {
        await withCheckedContinuation { continuation in
            _ = provider.loadDataRepresentation(forTypeIdentifier: type.identifier) { data, _ in
                continuation.resume(returning: data)
            }
        }
    }
}