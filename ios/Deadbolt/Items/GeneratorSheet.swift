import SwiftUI

/// Password and passphrase generator, as a sheet just tall enough for its
/// controls (or the whole screen when dragged up). Passwords come
/// from the core, following the site's own rules when it knows the website;
/// passphrases are pronounceable words from the system CSPRNG. Remembers
/// the last kind, length and symbols choice.
struct GeneratorSheet: View {
    var site: String?
    /// Fills the value in where the sheet was opened from; nil for copy only.
    var onUse: ((String) -> Void)?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @AppStorage("deadbolt.generator.mode", store: AppDefaults.store) private var mode = Mode.password
    @AppStorage(Self.lengthKey, store: AppDefaults.store) private var length = Self.defaultLength
    @AppStorage(Self.symbolsKey, store: AppDefaults.store) private var symbols = true
    @AppStorage("deadbolt.generator.words", store: AppDefaults.store) private var words = 5.0
    @State private var value = ""
    @State private var copied = false
    /// The form's full height, nav bar included, once laid out.
    @State private var fittedHeight: CGFloat?
    @State private var detent = PresentationDetent.medium

    static let lengthKey = "deadbolt.generator.length"
    static let symbolsKey = "deadbolt.generator.symbols"
    /// The desktop's default: 24 characters with symbols.
    static let defaultLength = 24.0

    enum Mode: String, CaseIterable, Identifiable {
        case password, passphrase
        var id: String { rawValue }
        var title: String {
            switch self {
            case .password: String(localized: "Password")
            case .passphrase: String(localized: "Passphrase")
            }
        }
    }

    init(site: String? = nil, onUse: ((String) -> Void)? = nil) {
        self.site = site
        self.onUse = onUse
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text(value)
                            .font(.code(.title3, weight: .medium))
                            .selectable(false)
                            .privacySensitive()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                            .contentTransition(.opacity)
                            .accessibilityLabel(mode == .password ? "Password" : "Passphrase")
                            .accessibilityValue(value)
                            .hiddenWhileCaptured()
                        Button {
                            copy()
                        } label: {
                            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                                .contentTransition(.symbolEffect(.replace))
                                .frame(width: 44, height: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(copied ? "Copied" : "Copy")
                        Button {
                            regenerate()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .frame(width: 44, height: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Generate another")
                    }
                }
                Section {
                    Picker("Kind", selection: $mode) {
                        ForEach(Mode.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
                switch mode {
                case .password:
                    Section {
                        LabeledContent("Length") {
                            Text("\(Int(length))").monospacedDigit()
                        }
                        Slider(value: $length, in: 8...64, step: 1) {
                            Text("Length")
                        }
                        Toggle("Symbols", isOn: $symbols)
                    }
                case .passphrase:
                    Section {
                        LabeledContent("Words") {
                            Text("\(Int(words))").monospacedDigit()
                        }
                        Slider(value: $words, in: 3...10, step: 1) {
                            Text("Words")
                        }
                    } footer: {
                        Text("About \(Int(PassphraseGenerator.entropyBits(words: Int(words)))) bits of entropy.")
                    }
                }
            }
            .onScrollGeometryChange(for: CGFloat.self) { geometry in
                geometry.contentSize.height + geometry.contentInsets.top + geometry.contentInsets.bottom
            } action: { _, height in
                fit(height)
            }
            .navigationTitle("Generate")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { dismiss() }
                }
                if let onUse {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Use", role: .confirm) {
                            onUse(value)
                            dismiss()
                        }
                        .disabled(value.isEmpty)
                    }
                }
            }
        }
        // A fixed medium detent clipped the last row on small iPhones and at
        // large text sizes: the first detent is the form's own height.
        .presentationDetents(fittedHeight.map { [.height($0), .large] } ?? [.medium, .large], selection: $detent)
        .onAppear(perform: regenerate)
        .onChange(of: mode) { regenerate() }
        .onChange(of: length) { regenerate() }
        .onChange(of: symbols) { regenerate() }
        .onChange(of: words) { regenerate() }
        .sensoryFeedback(.selection, trigger: Int(mode == .password ? length : words))
    }

    /// Follows the form's height (it changes with the kind and the text
    /// size), unless the sheet was dragged to full height.
    private func fit(_ height: CGFloat) {
        let rounded = height.rounded(.up)
        guard rounded > 0, rounded != fittedHeight else { return }
        fittedHeight = rounded
        if detent != .large { detent = .height(rounded) }
    }

    /// Local-only, gone in 30 seconds, like every secret the app copies.
    private func copy() {
        model.copy(value, label: mode.title)
        copied = true
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            copied = false
        }
    }

    private func regenerate() {
        copied = false
        switch mode {
        case .password:
            let url = site.flatMap { $0.isEmpty ? nil : $0 }
            value = (try? mobileGeneratePassword(length: UInt32(length), symbols: symbols, url: url))
                ?? (try? mobileGeneratePassword(length: UInt32(length), symbols: symbols, url: nil)) ?? ""
        case .passphrase:
            value = PassphraseGenerator.generate(words: Int(words))
        }
    }
}