import Foundation
import LocalAuthentication
import Security

/// Opened pack handles for one AutoFill request, unlocked behind a single
/// Face ID check. Shared by the picker, Save password and Insert text.
struct OpenedAutoFillVaults: Sendable {
    let vaults: [VaultManifest.Entry]
    let handles: [String: ViewerHandle]

    var defaultVaultId: String? {
        (vaults.first { $0.isDefault } ?? vaults.first)?.id
    }

    func vaultName(_ id: String) -> String {
        vaults.first { $0.id == id }?.name ?? String(localized: "Vault")
    }
}

enum AutoFillVaultLoadError: Error {
    case cancelled
    /// iOS wouldn't show Face ID; asking again can work.
    case notInteractive
    case unavailable(String)
}

@MainActor
enum AutoFillVaultLoader {
    nonisolated static var nowMs: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    nonisolated static var nowUnix: UInt64 { UInt64(Date().timeIntervalSince1970) }

    /// Runs `work` off the main actor: every `ViewerHandle` call blocks
    /// (disk, decryption, signing), like the app's `AppModel.background`.
    nonisolated static func background<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    /// Face ID on the main actor, then everything else off it.
    static func unlock(reason: String) async throws(AutoFillVaultLoadError) -> OpenedAutoFillVaults {
        let context: LAContext
        do {
            context = try await Biometrics.verify(reason: reason)
        } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            throw .cancelled
        } catch Biometrics.Failure.notInteractive {
            throw .notInteractive
        } catch {
            throw .unavailable(AutoFillModel.describe(error))
        }
        let evaluated = EvaluatedContext(context)
        let result = await Task.detached(priority: .userInitiated) { open(with: evaluated) }.value
        switch result {
        case let .success(opened): return opened
        case let .failure(error): throw error
        }
    }

    /// The manifest, then each vault's bundle from the Keychain (one Face ID
    /// context covers every read) and its pack. Each bundle is scrubbed as
    /// soon as its pack is open.
    nonisolated private static func open(with evaluated: EvaluatedContext) -> Result<OpenedAutoFillVaults, AutoFillVaultLoadError> {
        let dataDir: URL
        let manifest: VaultManifest
        do {
            dataDir = try AppGroup.dataDirectory()
            manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: dataDir))
        } catch {
            return .failure(.unavailable(AutoFillModel.describe(error)))
        }

        let now = nowUnix
        var opened: [(VaultManifest.Entry, ViewerHandle)] = []
        var expired = false
        var firstError: Error?

        for entry in manifest.vaults {
            let bundleBox: ScrubbedData
            do {
                guard let read = try KeychainStore.readScrubbed(
                    account: KeychainStore.Account.viewerBundle(entry.id),
                    scope: .shared,
                    context: evaluated.context
                ) else {
                    continue
                }
                bundleBox = read
            } catch let error as KeychainError where error.status == errSecUserCanceled {
                return .failure(.cancelled)
            } catch {
                if firstError == nil { firstError = error }
                continue
            }
            defer { bundleBox.scrub() }

            guard bundleBox.withData({ viewerBundleUsable(bundle: $0, nowUnix: now) }) else {
                expired = true
                continue
            }

            let vaultPath = entry.directory(in: dataDir).path(percentEncoded: false)
            do {
                let handle = try bundleBox.withData { data in
                    try ViewerHandle.open(vaultDir: vaultPath, bundle: data, nowUnix: now)
                }
                opened.append((entry, handle))
            } catch ViewerError.Expired {
                expired = true
            } catch {
                if firstError == nil { firstError = error }
            }
        }

        guard !opened.isEmpty else {
            if let firstError {
                return .failure(.unavailable(AutoFillModel.describe(firstError)))
            }
            return .failure(.unavailable(
                expired
                    ? String(localized: "AutoFill's keys expired. Open Deadbolt once to renew them.")
                    : String(localized: "No vaults yet. Open Deadbolt to add one.")
            ))
        }

        let vaults = opened.map(\.0)
        let handles = Dictionary(uniqueKeysWithValues: opened.map { ($0.0.id, $0.1) })
        return .success(OpenedAutoFillVaults(vaults: vaults, handles: handles))
    }
}
