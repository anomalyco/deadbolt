import Foundation
import LocalAuthentication

/// Opened pack handles for one AutoFill request, unlocked behind a single
/// Face ID check. Mirrors `AutoFillModel`'s unlock path without sharing its
/// picker-specific state.
struct OpenedAutoFillVaults {
    let vaults: [VaultManifest.Entry]
    let handles: [String: ViewerHandle]

    var defaultVaultId: String? {
        (vaults.first { $0.isDefault } ?? vaults.first)?.id
    }

    func vaultName(_ id: String) -> String {
        vaults.first { $0.id == id }?.name ?? "Vault"
    }
}

enum AutoFillVaultLoadError: Error {
    case cancelled
    case unavailable(String)
}

@MainActor
enum AutoFillVaultLoader {
    static var nowMs: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    static var nowUnix: UInt64 { UInt64(Date().timeIntervalSince1970) }

    static func unlock(reason: String) async throws(AutoFillVaultLoadError) -> OpenedAutoFillVaults {
        let context: LAContext
        do {
            context = try await Biometrics.verify(reason: reason)
        } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            throw .cancelled
        } catch {
            throw .unavailable(AutoFillModel.describe(error))
        }

        let dataDir: URL
        let manifest: VaultManifest
        do {
            dataDir = try AppGroup.dataDirectory()
            manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: dataDir))
        } catch {
            throw .unavailable(AutoFillModel.describe(error))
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
                    context: context
                ) else {
                    continue
                }
                bundleBox = read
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
                let handle = try await Task.detached(priority: .userInitiated) {
                    defer { bundleBox.scrub() }
                    return try bundleBox.withData { data in
                        try ViewerHandle.open(vaultDir: vaultPath, bundle: data, nowUnix: now)
                    }
                }.value
                opened.append((entry, handle))
            } catch ViewerError.Expired {
                expired = true
            } catch {
                if firstError == nil { firstError = error }
            }
        }

        guard !opened.isEmpty else {
            if let firstError {
                throw .unavailable(AutoFillModel.describe(firstError))
            }
            throw .unavailable(
                expired
                    ? "AutoFill's keys expired. Open Deadbolt once to renew them."
                    : "No vaults yet. Open Deadbolt to add one."
            )
        }

        let vaults = opened.map(\.0)
        let handles = Dictionary(uniqueKeysWithValues: opened.map { ($0.0.id, $0.1) })
        return OpenedAutoFillVaults(vaults: vaults, handles: handles)
    }
}