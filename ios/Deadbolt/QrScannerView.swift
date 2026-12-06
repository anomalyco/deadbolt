import AVFoundation
import SwiftUI

/// A full-screen QR scanner for `dbjoin1:` invites, with every camera state
/// handled: asking, denied, missing (the Simulator), and paste instead.
struct QrScannerSheet: View {
    let onScan: (String) -> Void
    let onPaste: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var access = CameraAccess.current

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                switch access {
                case .authorized:
                    QrCameraView(onScan: onScan)
                        .ignoresSafeArea()
                    viewfinder
                case .notDetermined:
                    ProgressView().tint(.white)
                case .denied:
                    unavailable(
                        "Camera access is off",
                        "Turn on camera access for Deadbolt in Settings, or paste the invite code instead.",
                        showSettings: true
                    )
                case .unavailable:
                    unavailable("No camera here", "This device has no camera. Paste the invite code instead.", showSettings: false)
                }
            }
            .environment(\.colorScheme, .dark)
            .navigationTitle("Scan pairing code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .primaryAction) { Button("Paste", action: onPaste) }
            }
        }
        .task {
            if access == .notDetermined {
                access = await AVCaptureDevice.requestAccess(for: .video) ? CameraAccess.current : .denied
            }
        }
    }

    private var viewfinder: some View {
        VStack {
            Spacer()
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(Theme.accent, lineWidth: 3)
                .frame(width: 250, height: 250)
                .accessibilityHidden(true)
            Text("Point at the QR code on your Mac")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.white)
                .padding(.top, 20)
            Spacer()
        }
    }

    private func unavailable(_ title: String, _ detail: String, showSettings: Bool) -> some View {
        VStack(spacing: 16) {
            Image(systemName: "camera.metering.unknown")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(.secondary)
            Text(title).font(.headline)
            Text(detail)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if showSettings, let url = URL(string: UIApplication.openSettingsURLString) {
                Button("Open Settings") { UIApplication.shared.open(url) }
                    .buttonStyle(SecondaryButtonStyle())
            }
            Button("Paste invite code", action: onPaste)
                .buttonStyle(PrimaryButtonStyle())
        }
        .foregroundStyle(.white)
        .padding(32)
    }
}

enum CameraAccess: Equatable {
    case authorized, notDetermined, denied, unavailable

    static var current: CameraAccess {
        guard AVCaptureDevice.default(for: .video) != nil else { return .unavailable }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .authorized
        case .notDetermined: return .notDetermined
        default: return .denied
        }
    }
}

/// The live camera preview; calls `onScan` once with the first `dbjoin1:` code.
struct QrCameraView: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> QrCameraController {
        QrCameraController(onScan: onScan)
    }

    func updateUIViewController(_ controller: QrCameraController, context: Context) {}
}

final class QrCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let capture = CaptureSession()
    private let onScan: (String) -> Void
    private var preview: AVCaptureVideoPreviewLayer?
    private var delivered = false

    init(onScan: @escaping (String) -> Void) {
        self.onScan = onScan
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device)
        else { return }
        let session = capture.session
        let output = AVCaptureMetadataOutput()
        guard session.canAddInput(input), session.canAddOutput(output) else { return }
        session.addInput(input)
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        capture.start()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        capture.stop()
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection
    ) {
        let codes = objects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        guard let code = codes.first(where: { $0.lowercased().hasPrefix("dbjoin1:") }) else { return }
        // The delegate queue is `.main`.
        MainActor.assumeIsolated { deliver(code) }
    }

    private func deliver(_ code: String) {
        guard !delivered else { return }
        delivered = true
        capture.stop()
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        onScan(code)
    }
}

/// `AVCaptureSession` with its blocking start and stop on a private serial
/// queue, as AVFoundation asks. Configuration happens on the main thread
/// before the first `start`, and only the queue touches it after that.
private final class CaptureSession: @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "anomaly.deadbolt.capture")

    func start() {
        queue.async { [self] in
            if !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        queue.async { [self] in
            if session.isRunning { session.stopRunning() }
        }
    }
}