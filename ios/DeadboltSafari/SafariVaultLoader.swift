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
            String(localized: "Cancelled.")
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
/// returning. Nothing is cached between native messages. Only Face ID runs
/// on the main actor; the Keychain reads, the packs and `work` run off it.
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

        let evaluated = EvaluatedContext(context)
        let result = await Task.detached(priority: .userInitiated) { () -> Result<T, SafariVaultError> in
            switch open(evaluated, vaultId: vaultId) {
            case let .success(opened): run(work, on: opened)
            case let .failure(error): .failure(error)
            }
        }.value
        switch result {
        case let .success(value): return value
        case let .failure(error): throw error
        }
    }

    /// The manifest, then each wanted vault's bundle and pack.
    nonisolated private static func open(
        _ evaluated: EvaluatedContext, vaultId: String?
    ) -> Result<[OpenedSafariVault], SafariVaultError> {
        let dataDir: URL
        let manifest: VaultManifest
        do {
            dataDir = try AppGroup.dataDirectory()
            manifest = try VaultManifest.load(from: AppGroup.manifestURL(in: dataDir))
        } catch {
            return .failure(.failed(describe(error)))
        }

        let entries: [VaultManifest.Entry]
        if let vaultId {
            guard let target = manifest.vaults.first(where: { $0.id == vaultId }) else {
                return .failure(.notFound(String(localized: "That vault isn't available on this device.")))
            }
            entries = [target]
        } else {
            entries = manifest.vaults
        }

        guard !entries.isEmpty else {
            return .failure(.noVaults(String(localized: "No vaults yet. Open Deadbolt to add one.")))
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
                opened.append(OpenedSafariVault(entry: entry, handle: handle))
            } catch ViewerError.Expired {
                expired = true
            } catch {
                if firstError == nil { firstError = error }
            }
        }

        guard !opened.isEmpty else {
            if let firstError {
                return .failure(.failed(describe(firstError)))
            }
            if expired {
                return .failure(.expired(String(localized: "Deadbolt's keys expired. Open Deadbolt once to renew them.")))
            }
            return .failure(.noVaults(String(localized: "No vaults yet. Open Deadbolt to add one.")))
        }
        return .success(opened)
    }

    nonisolated private static func run<T>(
        _ work: ([OpenedSafariVault]) throws -> T, on opened: [OpenedSafariVault]
    ) -> Result<T, SafariVaultError> {
        do {
            return .success(try work(opened))
        } catch let error as SafariVaultError {
            return .failure(error)
        } catch ViewerError.Expired {
            return .failure(.expired(String(localized: "Deadbolt's keys expired. Open Deadbolt once to renew them.")))
        } catch ViewerError.NotFound {
            return .failure(.notFound(String(localized: "That login is no longer in this vault.")))
        } catch {
            return .failure(.failed(describe(error)))
        }
    }

    nonisolated static func describe(_ error: Error) -> String {
        switch error {
        case let error as ViewerError:
            switch error {
            case .Expired:
                String(localized: "Deadbolt's keys expired. Open Deadbolt once to renew them.")
            case .PackNotFound:
                String(localized: "Deadbolt updated this vault. Open Deadbolt once to refresh Safari fill.")
            case .InvalidBundle, .WrongKey:
                String(localized: "Deadbolt's keys don't match. Open Deadbolt to refresh them.")
            case .NotFound:
                String(localized: "That item is gone.")
            case let .InvalidInput(message), let .Corrupt(message), let .Io(message):
                message
            }
        default:
            error.localizedDescription
        }
    }
}
