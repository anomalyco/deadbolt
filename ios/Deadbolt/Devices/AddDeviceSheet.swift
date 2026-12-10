import SwiftUI

/// Add device: a single-use four-word code for the vault inside a ring that
/// drains over its five minutes, then a fresh code. The device that enters
/// it is in, with no approval step: the sheet says "<name> joined" and
/// closes itself after 3 seconds. Closing it earlier ends the code.
struct AddDeviceSheet: View {
    let vaultId: String?
    /// A device joined: the list behind should reload.
    var onJoined: () -> Void = {}
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @ScaledMetric(relativeTo: .title2) private var ringSize: CGFloat = 248
    /// The sheet's visible size: the ring never grows wider than it, and
    /// the content is centered in it, scrolling when it doesn't fit.
    @State private var room = CGSize.zero
    @State private var phase = Phase.starting
    @State private var handle: MobilePairingHandle?
    /// Bumped by every new code and by closing, so a stale wait never lands.
    @State private var generation = 0
    @State private var removingJoined = false
    /// The app went to the background, which stops this iPhone's network
    /// node: the code it showed no longer answers.
    @State private var leftApp = false

    enum Phase: Equatable {
        case starting
        case showing(code: String, expires: UInt64, lifetime: Double)
        case joined(MobileDeviceInfo)
        case failed(String)
    }

    /// How long "<name> joined" stays.
    static let joinedFor: Duration = .seconds(3)

    var body: some View {
        NavigationStack {
            GeometryReader { proxy in
                ScrollView {
                    content
                        .padding(Self.margin)
                        .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
                .onChange(of: proxy.size, initial: true) { _, size in room = size }
            }
            .navigationTitle("Add device")
            .navigationSubtitle(model.vaults.count > 1 ? model.vaults.first { $0.id == vaultId }?.name ?? "" : "")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { dismiss() }
                        .disabled(removingJoined)
                }
            }
        }
        .interactiveDismissDisabled(removingJoined)
        .task {
            #if DEBUG
            if Demo.route == "add-device:joined" {
                phase = .joined(MobileDeviceInfo(id: String(repeating: "cd", count: 32), name: "Ryan's iPad", isThisDevice: false, lastSeen: nil))
                return
            }
            #endif
            start()
        }
        .onDisappear { end() }
        .onChange(of: scenePhase) { _, now in
            if now == .background {
                leftApp = true
            } else if now == .active, leftApp {
                leftApp = false
                // A failure while away was most likely that stop.
                if case .joined = phase { return }
                start()
            }
        }
    }

    private static let margin: CGFloat = 24

    /// The ring's diameter: Dynamic Type's, but never wider than the sheet.
    private var ring: CGFloat {
        guard room.width > 0 else { return ringSize }
        return min(ringSize, room.width - 2 * Self.margin)
    }

    @ViewBuilder private var content: some View {
        switch phase {
        case .starting:
            ProgressView()
                .controlSize(.large)
                .frame(width: ring, height: ring)
        case let .showing(code, expires, lifetime):
            ExpiryCountdown(expires: expires, onExpire: { renew(expired: code) }) { left in
                codeView(code, left: left, lifetime: lifetime)
            }
        case let .joined(device):
            joined(device)
        case let .failed(message):
            ContentUnavailableView {
                Label("Pairing ended", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("New code") { start() }
                    .prominentAction()
                    .controlSize(.large)
            }
        }
    }

    private func codeView(_ code: String, left: Double, lifetime: Double) -> some View {
        let words = code.split(separator: "-").map(String.init)
        let seconds = Int(left.rounded(.up))
        return VStack(spacing: 28) {
            ZStack {
                CountdownRing(progress: left / lifetime, lineWidth: 5)
                    .animation(reduceMotion ? nil : .linear(duration: 1), value: left)
                // Sized from the ring, which follows Dynamic Type until the
                // sheet's width caps it: the four words always fit inside.
                VStack(spacing: ring * 0.024) {
                    ForEach(words.indices, id: \.self) { index in
                        Text(words[index])
                            .font(.system(size: ring * 0.089, weight: .semibold, design: .monospaced))
                            .lineLimit(1)
                            .minimumScaleFactor(0.5)
                    }
                }
                .padding(ring * 0.113)
            }
            .frame(width: ring, height: ring)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Code: \(words.joined(separator: " "))")
            .accessibilityValue("Expires in \(seconds / 60) min \(seconds % 60) s")
            .hiddenWhileCaptured(.block)
            Text("On the new device, choose Join a vault and enter this code.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)
        }
    }

    private func joined(_ device: MobileDeviceInfo) -> some View {
        VStack(spacing: 18) {
            Image(systemName: DeviceLabel.symbol(device))
                .font(.system(size: 64, weight: .light))
                .foregroundStyle(.secondary)
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 28))
                        .foregroundStyle(.white, .green)
                        .offset(x: 10, y: 8)
                }
                .accessibilityHidden(true)
            Text("\(DeviceLabel.name(device)) joined")
                .font(.title2.weight(.semibold))
                .multilineTextAlignment(.center)
            FallbackButton("Remove") { remove(device) }
                .foregroundStyle(.secondary)
                .disabled(removingJoined)
        }
        .sensoryFeedback(.success, trigger: device.id)
        .task(id: device.id) {
            #if DEBUG
            if Demo.route == "add-device:joined" { return }
            #endif
            try? await Task.sleep(for: Self.joinedFor)
            guard !Task.isCancelled, !removingJoined else { return }
            dismiss()
        }
    }

    // MARK: - The code

    private func start() {
        generation += 1
        let mine = generation
        endHandle()
        phase = .starting
        let vault = vaultId
        Task {
            var expires: UInt64 = 0
            do {
                let handle = try await model.run { try $0.startIrohAdd(vault: vault) }
                guard mine == generation else { return Self.cancel(handle) }
                self.handle = handle
                expires = handle.expiresUnix()
                phase = .showing(
                    code: handle.code(), expires: expires,
                    lifetime: max(1, Double(expires) - Date().timeIntervalSince1970)
                )
                // Blocks until a device enters the code, for up to its five minutes.
                let device = try await LongCall.run { try handle.waitForDevice() }
                guard mine == generation else { return }
                self.handle = nil
                phase = .joined(device)
                onJoined()
            } catch MobileError.Locked {
            } catch {
                guard mine == generation else { return }
                // The code ran out under the wait: a fresh one, as the ring does.
                if expires > 0, Date().timeIntervalSince1970 + 1 >= Double(expires) { return start() }
                endHandle()
                phase = .failed(Sentence.of(error))
            }
        }
    }

    /// The ring ran out: a new code, unless something else already moved on.
    private func renew(expired code: String) {
        guard case let .showing(current, _, _) = phase, current == code else { return }
        start()
    }

    /// Closing: the code stops working and its wait ends.
    private func end() {
        generation += 1
        endHandle()
    }

    private func endHandle() {
        guard let handle else { return }
        self.handle = nil
        Self.cancel(handle)
    }

    private static func cancel(_ handle: MobilePairingHandle) {
        Task.detached(priority: .utility) { handle.cancel() }
    }

    private func remove(_ device: MobileDeviceInfo) {
        guard let vaultId else { return }
        removingJoined = true
        let id = device.id
        let name = DeviceLabel.name(device)
        Task {
            defer { removingJoined = false }
            do {
                try await model.mutate(vault: vaultId) {
                    try $0.removeDevice(vault: vaultId, device: id, stolen: false, sinceUnix: nil)
                }
                model.scheduleAutofillRefresh(syncRemote: true, vault: vaultId)
                model.show("Removed \(name)")
                dismiss()
                // It may know the vault's notification route: give the vault a new one.
                await PushRegistrar.shared.rotate(vault: vaultId, model: model)
            } catch {
                phase = .failed(Sentence.of(error))
            }
        }
    }
}