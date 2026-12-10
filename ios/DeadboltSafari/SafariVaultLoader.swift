import Foundation
import LocalAuthentication
import Security

/// One opened vault pack for a single Safari native message request.
struct OpenedSafariVault: Sendable {
    let entry: VaultManifest.Entry
    let handle: ViewerHandle
}

enum SafariVaultError: Error, Sendable {
    case cancelled
    case biometryUnavailable(String)
    case expired(String)
    case noVaults(String)
    case domainMismatch(String)
    case notFound(String)
    case badRequest(String)
    case failed(String)

    var code: String {
        switch self {
        case .cancelled: "cancelled"
        case .biometryUnavailable: "biometry_unavailable"
        case .expired: "expired"
        case .noVaults: "no_vaults"
        case .domainMismatch: "domain_mismatch"
        case .notFound: "not_found"
        case .badRequest: "bad_request"
        case .failed: "failed"
        }
    }

    var message: String {
        switch self {
        case .cancelled:
            "Cancelled."
        case let .biometryUnavailable(msg),
             let .expired(msg),
             let .noVaults(msg),
             let .domainMismatch(msg),
             let .notFound(msg),
             let .badRequest(msg),
             let .failed(msg):
            msg
        }
    }
}

/// Zero-session pack loader for `DeadboltSafari.appex`.
///
/// Mirrors `AutoFillVaultLoader`: every request runs a fresh Face ID check,
/// reads only the required `.biometryCurrentSet` `ViewerKeyBundle`(s) from the
/// shared Keychain group, opens `ViewerHandle`(s) against the App Group packs,
/// executes the bounded closure, and scrubs/drops all key material before
/// returning. Nothing is cached between native messages.
@MainActor
enum SafariVaultLoader {
    nonisolated static var nowMs: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    nonisolated static var nowUnix: UInt64 { UInt64(Date().timeIntervalSince1970) }

    static func withVaults<T: Sendable>(
        reason: String,
        vaultId: String? = nil,
        _ work: @escaping @Sendable ([OpenedSafariVault]) throws -> T
    ) async throws(SafariVaultError) -> T {
        let context: LAContext
        do {
            context = try await Biometrics.verify(reason: reason)
        } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            throw .cancelled
        } catch let Biometrics.Failure.unavailable(msg) {
            throw .biometryUnavailable(msg)
        } catch {
            throw .failed(describe(error))
        }

        let dataDir: URL
        let manifest: VaultManifest
        do {
            dataDir = try AppGroup.dataDirectory()
            manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: dataDir))
        } catch {
            throw .failed(describe(error))
        }

        let entries: [VaultManifest.Entry]
        if let vaultId {
            guard let target = manifest.vaults.first(where: { $0.id == vaultId }) else {
                throw .notFound("That vault isn't available on this device.")
            }
            entries = [target]
        } else {
            entries = manifest.vaults
        }

        guard !entries.isEmpty else {
            throw .noVaults("No vaults yet. Open Deadbolt to add one.")
        }

        let now = nowUnix
        var opened: [OpenedSafariVault] = []
        var expired = false
        var firstError: Error?

        for entry in entries {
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
            } catch let error as KeychainError where error.status == errSecUserCanceled {
                throw .cancelled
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
                opened.append(OpenedSafariVault(entry: entry, handle: handle))
            } catch ViewerError.Expired {
                expired = true
            } catch {
                if firstError == nil { firstError = error }
            }
        }

        guard !opened.isEmpty else {
            if let firstError {
                throw .failed(describe(firstError))
            }
            if expired {
                throw .expired("Deadbolt's keys expired. Open Deadbolt once to renew them.")
            }
            throw .noVaults("No vaults yet. Open Deadbolt to add one.")
        }

        let snapshot = opened
        do {
            return try await Task.detached(priority: .userInitiated) {
                try work(snapshot)
            }.value
        } catch let error as SafariVaultError {
            throw error
        } catch ViewerError.Expired {
            throw .expired("Deadbolt's keys expired. Open Deadbolt once to renew them.")
        } catch ViewerError.NotFound {
            throw .notFound("That login is no longer in this vault.")
        } catch {
            throw .failed(describe(error))
        }
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case let error as ViewerError:
            switch error {
            case .Expired:
                "Deadbolt's keys expired. Open Deadbolt once to renew them."
            case .PackNotFound:
                "Deadbolt updated this vault. Open Deadbolt once to refresh Safari fill."
            case .InvalidBundle, .WrongKey:
                "Deadbolt's keys don't match. Open Deadbolt to refresh them."
            case .NotFound:
                "That item is gone."
            case let .InvalidInput(message), let .Corrupt(message), let .Io(message):
                message
            }
        default:
            error.localizedDescription
        }
    }
}
