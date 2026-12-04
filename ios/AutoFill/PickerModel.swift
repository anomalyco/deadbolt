import Foundation
import LocalAuthentication
import Observation

/// What the extension was asked, and what it found once unlocked.
@MainActor
@Observable
final class PickerModel {
    enum Request {
        /// Passwords for these sites (URLs or domains).
        case sites([String])
        /// A passkey sign-in on `rpID`; `allowed` empty means any of its passkeys.
        case passkeys(rpID: String, clientDataHash: Data, allowed: Set<String>)
        /// One item the person picked from the QuickType bar.
        case one(vault: String, item: String, passkey: (rpID: String, clientDataHash: Data)?)
        /// Settings turned Deadbolt on.
        case configuration
    }

    enum Pick {
        case password(user: String, password: String)
        case passkey(Passkey.Assertion, rpID: String, clientDataHash: Data)
        case failed
    }

    enum Phase {
        case locked
        case choosing
        case configured
        case failed(String)
    }

    struct Candidate: Identifiable {
        let vault: OpenVault
        let hit: ViewerHit
        var id: String { Identities.recordID(vault: vault.record.id, item: hit.itemId) }
    }

    private(set) var phase = Phase.locked
    private var appeared = false
    private(set) var request = Request.configuration
    private(set) var candidates: [Candidate] = []
    /// Every login, for "Other logins" when none matched the site.
    private(set) var everything: [Candidate] = []
    var cancel: () -> Void = {}
    /// Settings' configuration sheet is done.
    var finish: () -> Void = {}
    var complete: (Pick) -> Void = { _ in }

    var title: String {
        switch request {
        case let .sites(sites): sites.first.map(Self.host) ?? "Passwords"
        case let .passkeys(rp, _, _): rp
        case .one, .configuration: "Deadbolt"
        }
    }

    func start(_ request: Request) {
        self.request = request
        if case .configuration = request {
            phase = .configured
            return
        }
        phase = .locked
        if appeared { Task { await unlock() } }
    }

    /// Face ID can only show once the sheet is on screen: the controller
    /// calls this from `viewDidAppear`.
    func appear() {
        guard !appeared else { return }
        appeared = true
        if case .locked = phase { Task { await unlock() } }
    }

    func unlock() async {
        do {
            if VaultLibrary.records().isEmpty {
                phase = .failed("No vault on this iPhone yet. Open Deadbolt to add one.")
                return
            }
            let (open, _) = try await VaultLibrary.unlock(reason: "Fill from Deadbolt")
            guard !open.isEmpty else {
                phase = .failed("Deadbolt's keys expired. Open Deadbolt and export the vault again.")
                return
            }
            try find(in: open)
        } catch let error as LAError where [.notInteractive, .userCancel, .systemCancel, .appCancel].contains(error.code) {
            // Left on the Unlock screen to try again.
            phase = .locked
        } catch {
            phase = .failed((error as? ViewerError)?.advice ?? error.localizedDescription)
        }
    }

    private func find(in open: [OpenVault]) throws {
        switch request {
        case let .sites(sites):
            candidates = try open.flatMap { vault in
                try sites.flatMap { site in
                    try vault.handle.lookupSite(query: site).filter(\.hasPassword).map { Candidate(vault: vault, hit: $0) }
                }
            }
            candidates = Self.unique(candidates)
            everything = open.flatMap { vault in
                ((try? vault.handle.list()) ?? []).filter(\.hasPassword).map { Candidate(vault: vault, hit: $0) }
            }
            phase = .choosing
        case let .passkeys(rpID, _, allowed):
            candidates = try open.flatMap { vault in
                try vault.handle.lookupRp(rpId: rpID)
                    .filter { allowed.isEmpty || $0.passkeyCredentialId.map(allowed.contains) == true }
                    .map { Candidate(vault: vault, hit: $0) }
            }
            phase = .choosing
        case let .one(vaultID, item, _):
            guard let vault = open.first(where: { $0.record.id == vaultID }),
                  let hit = try vault.handle.lookupItem(itemId: item)
            else {
                phase = .failed("That item is no longer in Deadbolt on this iPhone.")
                return
            }
            choose(Candidate(vault: vault, hit: hit))
        case .configuration:
            phase = .configured
        }
    }

    func choose(_ candidate: Candidate) {
        do {
            let secret = try candidate.vault.handle.fillSecret(itemId: candidate.hit.itemId)
            switch request {
            case let .passkeys(rpID, hash, _):
                complete(.passkey(try Passkey.assert(secret: secret, rpID: rpID, clientDataHash: hash), rpID: rpID, clientDataHash: hash))
            case let .one(_, _, passkey?):
                complete(.passkey(try Passkey.assert(secret: secret, rpID: passkey.rpID, clientDataHash: passkey.clientDataHash), rpID: passkey.rpID, clientDataHash: passkey.clientDataHash))
            default:
                guard let password = secret.password() else {
                    phase = .failed("This login has no password.")
                    return
                }
                complete(.password(user: candidate.hit.username ?? "", password: password))
            }
        } catch {
            phase = .failed((error as? ViewerError)?.advice ?? error.localizedDescription)
        }
    }

    private static func unique(_ candidates: [Candidate]) -> [Candidate] {
        var seen = Set<String>()
        return candidates.filter { seen.insert($0.id).inserted }
    }

    static func host(_ site: String) -> String {
        URL(string: site)?.host() ?? site
    }
}
