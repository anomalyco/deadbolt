import AVFoundation
import SwiftUI

/// The camera, full-bleed, reading a Mac's `dbjoin1:` QR code, with every
/// camera state handled: asking, denied, missing (the Simulator), and paste
/// instead.
struct QrScannerSheet: View {
    let onScan: (String) -> Void
    let onPaste: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var access = CameraAccess.current

    var body: some View {
        NavigationStack {
            Group {
                switch access {
                case .authorized:
                    // The pairing QR code on screen carries the invite's key.
                    QrCameraView(onScan: onScan)
                        .ignoresSafeArea()
                        .overlay { viewfinder }
                        .hiddenWhileCaptured(.block)
                        .overlay(alignment: .bottom) {
                            Text("Point at the QR code on your Mac")
                                .font(.subheadline.weight(.medium))
                                .padding(.horizontal, 16)
                                .padding(.vertical, 10)
                                .glassEffect()
                                .padding(.bottom, 24)
                        }
                case .notDetermined:
                    ProgressView()
                case .denied:
                    ContentUnavailableView {
                        Label("Camera access is off", systemImage: "camera")
                    } description: {
                        Text("Turn it on for Deadbolt in Settings, or paste the invite instead.")
                    } actions: {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            Button("Open Settings") { UIApplication.shared.open(url) }
                                .buttonStyle(.glassProminent)
                        }
                    }
                case .unavailable:
                    ContentUnavailableView {
                        Label("No camera", systemImage: "camera")
                    } description: {
                        Text("Paste the invite instead.")
                    }
                }
            }
            .environment(\.colorScheme, access == .authorized ? .dark : colorScheme)
            .navigationTitle("Scan QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("Paste", systemImage: "doc.on.clipboard", action: onPaste)
                        .labelStyle(.titleOnly)
                }
            }
        }
        .task {
            if access == .notDetermined {
                access = await AVCaptureDevice.requestAccess(for: .video) ? CameraAccess.current : .denied
            }
        }
    }

    @Environment(\.colorScheme) private var colorScheme

    /// Where to hold the code; the whole frame scans.
    private var viewfinder: some View {
        RoundedRectangle(cornerRadius: 28, style: .continuous)
            .strokeBorder(.white.opacity(0.9), lineWidth: 3)
            .frame(width: 240, height: 240)
            .accessibilityHidden(true)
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

/// The live camera preview; calls `onScan` once with the first code
/// `accepts` takes (a `dbjoin1:` invite, unless told otherwise).
struct QrCameraView: UIViewControllerRepresentable {
    var accepts: @MainActor (String) -> Bool = { $0.lowercased().hasPrefix("dbjoin1:") }
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> QrCameraController {
        QrCameraController(accepts: accepts, onScan: onScan)
    }

    func updateUIViewController(_ controller: QrCameraController, context: Context) {}
}

final class QrCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let capture = CaptureSession()
    private let accepts: @MainActor (String) -> Bool
    private let onScan: (String) -> Void
    private var preview: AVCaptureVideoPreviewLayer?
    private var delivered = false

    init(accepts: @escaping @MainActor (String) -> Bool, onScan: @escaping (String) -> Void) {
        self.accepts = accepts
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
        // The delegate queue is `.main`.
        MainActor.assumeIsolated {
            guard let code = codes.first(where: accepts) else { return }
            deliver(code)
        }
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