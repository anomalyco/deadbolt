import SwiftUI
import UniformTypeIdentifiers

/// First launch: the phone's key, how to export a vault to it, and the
/// import.
struct SetupView: View {
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    VStack(alignment: .leading, spacing: 8) {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 44))
                            .foregroundStyle(.tint)
                        Text("Put a vault on this iPhone")
                            .font(.title2.bold())
                        Text("Your computer seals a copy of the vault to this phone's key. Only this phone can open it, and only after Face ID.")
                            .foregroundStyle(.secondary)
                    }
                    AddVaultSteps()
                }
                .padding()
            }
            .navigationTitle("Deadbolt")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

/// The three steps to add a vault, also under Settings → Add a vault.
struct AddVaultSteps: View {
    @Environment(AppModel.self) private var model
    @State private var importing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Step(number: 1, title: "Copy this phone's key") {
                PhoneKeyCard()
            }
            Step(number: 2, title: "On your computer, run") {
                Text("deadbolt mobile export --to <phone key>")
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 8))
                Text("Check it prints the same fingerprint, then AirDrop the .dbmobile file to this phone.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Step(number: 3, title: "Open the file in Deadbolt") {
                let waiting = model.waitingExports()
                ForEach(waiting, id: \.self) { url in
                    Button {
                        Task { await model.importFile(url) }
                    } label: {
                        Label("Import \(url.lastPathComponent)", systemImage: "square.and.arrow.down")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button {
                    importing = true
                } label: {
                    Label("Choose a file…", systemImage: "folder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.deadboltExport, .data]) { result in
            if case let .success(url) = result {
                Task { await model.importFile(url) }
            }
        }
    }
}

struct PhoneKeyCard: View {
    @Environment(AppModel.self) private var model
    @State private var copied = false

    var body: some View {
        if let key = model.phoneKey {
            VStack(alignment: .leading, spacing: 10) {
                Text(key.text)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .accessibilityIdentifier("phone-key")
                HStack {
                    Label(key.fingerprint, systemImage: "checkmark.seal")
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Fingerprint \(key.fingerprint)")
                    Spacer()
                    // The key is public: Universal Clipboard may carry it
                    // to the computer.
                    Button(copied ? "Copied" : "Copy") {
                        UIPasteboard.general.string = key.text
                        copied = true
                    }
                    .buttonStyle(.bordered)
                    ShareLink(item: key.text) { Image(systemName: "square.and.arrow.up") }
                        .buttonStyle(.bordered)
                }
            }
            .padding(12)
            .background(.fill.tertiary, in: RoundedRectangle(cornerRadius: 10))
        } else {
            ProgressView()
        }
    }
}

private struct Step<Content: View>: View {
    let number: Int
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(.callout.bold())
                .frame(width: 26, height: 26)
                .background(Circle().fill(.tint.opacity(0.15)))
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.headline)
                content
            }
        }
    }
}
