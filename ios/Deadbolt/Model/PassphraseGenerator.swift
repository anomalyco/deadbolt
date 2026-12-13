import Foundation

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
