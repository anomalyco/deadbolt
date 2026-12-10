import SwiftUI

/// Join a vault with the four-word code another device shows under Add
/// device (`joinIroh`), the desktop's way; a Mac's QR code is one row away.
struct JoinVaultView: View {
    var initialCode = ""
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?
    /// Scan QR code joined: leave too, once back here.
    @State private var joinedByQR = false
    @FocusState private var focused: Bool

    var body: some View {
        Form {
            Section {
                TextField("violin-garden-tiger-lamp", text: $code)
                    .font(.code())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .submitLabel(.join)
                    .focused($focused)
                    .onSubmit(join)
                    .onChange(of: code) { _, typed in
                        let shaped = JoinCode.typing(typed)
                        if shaped != typed { code = shaped }
                        error = nil
                    }
                    .privacySensitive()
                    .accessibilityLabel("Code")
                    .hiddenWhileCaptured()
            } header: {
                Text("Code")
            } footer: {
                if let error {
                    InlineError(message: error)
                } else if busy {
                    Text("Joining can take up to a minute.")
                } else {
                    Text("On the other device, open Devices and choose Add device.")
                }
            }
            Section {
                NavigationLink {
                    PairingView(linkId: nil, startsScanning: true) { joinedByQR = true }
                } label: {
                    Label("Scan QR code", systemImage: "qrcode.viewfinder")
                }
            } footer: {
                Text("A Mac shows one beside its code.")
            }
        }
        .disabled(busy)
        .readableWidth()
        .navigationTitle("Join a vault")
        .toolbar(.hidden, for: .tabBar)
        .navigationBarBackButtonHidden(busy)
        .interactiveDismissDisabled(busy)
        .stepActions {
            Button(action: join) {
                BusyLabel("Join", busy: busy, busyAccessibilityLabel: "Joining")
            }
            .primaryAction()
            .disabled(busy || !JoinCode.isComplete(code))
        }
        .onAppear {
            if joinedByQR { return dismiss() }
            if code.isEmpty, !initialCode.isEmpty { code = JoinCode.typing(initialCode) }
            if !busy { focused = true }
        }
    }

    private func join() {
        guard JoinCode.isComplete(code), let normalized = JoinCode.normalized(code), !busy else { return }
        guard let session = model.session else { return }
        busy = true
        error = nil
        focused = false
        // Incoming `dbjoin1:` links wait while this runs (up to about 90 s).
        model.isJoining = true
        Task {
            defer {
                busy = false
                model.isJoining = false
            }
            do {
                let vault = try await LongCall.run { try session.joinIroh(code: normalized) }
                guard model.session === session else { return }
                await model.vaultAdded(vault)
                guard model.session === session else { return }
                model.show("Joined \(vault.name)")
                code = ""
                dismiss()
            } catch MobileError.Locked {
                model.lock()
            } catch {
                guard model.session === session else { return }
                self.error = Sentence.of(error)
            }
        }
    }
}

/// A four-word Add device code, however it's typed or pasted.
enum JoinCode {
    static let words = 4

    /// While typing: lowercase, and each run of spaces or hyphens becomes
    /// one hyphen, so "Violin Garden" reads `violin-garden`.
    static func typing(_ raw: String) -> String {
        var shaped = ""
        for character in raw.lowercased() {
            if character == "-" || character.isWhitespace {
                if !shaped.isEmpty, shaped.last != "-" { shaped.append("-") }
            } else if character.isLetter || character.isNumber {
                shaped.append(character)
            }
        }
        return shaped
    }

    static func parts(_ raw: String) -> [String] {
        raw.lowercased().split { $0 == "-" || $0.isWhitespace }.map(String.init)
    }

    static func isComplete(_ raw: String) -> Bool { parts(raw).count == words }

    /// `violin-garden-tiger-lamp`, or nil for nothing typed.
    static func normalized(_ raw: String) -> String? {
        let words = parts(raw)
        return words.isEmpty ? nil : words.joined(separator: "-")
    }
}