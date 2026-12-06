import SwiftUI

/// Password and passphrase generator. Passwords come from Rust (honoring the
/// site's own rules when it knows the URL); passphrases are pronounceable
/// words drawn from the system CSPRNG.
struct GeneratorSheet: View {
    let site: String?
    let onUse: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var mode = Mode.password
    @State private var length = 20.0
    @State private var symbols = true
    @State private var words = 5.0
    @State private var value = ""
    @State private var copied = false

    enum Mode: String, CaseIterable, Identifiable {
        case password = "Password", passphrase = "Passphrase"
        var id: String { rawValue }
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 22) {
                Picker("Kind", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)

                HStack(alignment: .top, spacing: 14) {
                    Text(value)
                        .font(.code(.title3, weight: .medium))
                        .selectable(false)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Button { copy() } label: {
                        Image(systemName: copied ? "checkmark" : "doc.on.doc").font(.body.weight(.semibold))
                    }
                    .accessibilityLabel(copied ? "Copied" : "Copy")
                    Button { regenerate() } label: {
                        Image(systemName: "arrow.clockwise").font(.body.weight(.semibold))
                    }
                    .accessibilityLabel("Generate another")
                }
                .padding(16)
                .frame(minHeight: 88, alignment: .topLeading)
                .cardSurface()

                switch mode {
                case .password:
                    LabeledContent("Length") { Text("\(Int(length))").font(.body.monospacedDigit()) }
                    Slider(value: $length, in: 8...64, step: 1)
                    Toggle("Symbols", isOn: $symbols)
                case .passphrase:
                    LabeledContent("Words") { Text("\(Int(words))").font(.body.monospacedDigit()) }
                    Slider(value: $words, in: 3...10, step: 1)
                    Text("About \(Int(PassphraseGenerator.entropyBits(words: Int(words)))) bits of entropy.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Use \(mode == .password ? "password" : "passphrase")") {
                    onUse(value)
                    dismiss()
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(value.isEmpty)
            }
            .tint(Theme.accent)
            .padding(20)
            .background(Theme.background)
            .navigationTitle("Generate")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
        .presentationDetents([.medium, .large])
        .onAppear(perform: regenerate)
        .onChange(of: mode) { regenerate() }
        .onChange(of: length) { regenerate() }
        .onChange(of: symbols) { regenerate() }
        .onChange(of: words) { regenerate() }
    }

    /// Local-only, gone in 30 seconds, like every secret the app copies.
    private func copy() {
        Clipboard.copy(value, policy: .secret)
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

/// Pronounceable words (consonant-vowel syllables) joined by hyphens, with
/// one digit. Each word is CVCVC: 17·5·17·5·17 ≈ 2^16.9 choices.
enum PassphraseGenerator {
    static let consonants = Array("bdfghjklmnprstvwz")
    static let vowels = Array("aeiou")

    static func entropyBits(words: Int) -> Double {
        let perWord = 3 * log2(Double(consonants.count)) + 2 * log2(Double(vowels.count))
        return Double(words) * perWord + log2(10)
    }

    static func generate<R: RandomNumberGenerator>(words: Int, using rng: inout R) -> String {
        var list = (0..<max(words, 1)).map { _ in
            String([
                consonants.randomElement(using: &rng), vowels.randomElement(using: &rng),
                consonants.randomElement(using: &rng), vowels.randomElement(using: &rng),
                consonants.randomElement(using: &rng),
            ].compactMap { $0 })
        }
        let digit = Int.random(in: 0...9, using: &rng)
        let index = Int.random(in: 0..<list.count, using: &rng)
        list[index] += String(digit)
        return list.joined(separator: "-")
    }

    /// `SystemRandomNumberGenerator` is the platform CSPRNG.
    static func generate(words: Int) -> String {
        var rng = SystemRandomNumberGenerator()
        return generate(words: words, using: &rng)
    }
}