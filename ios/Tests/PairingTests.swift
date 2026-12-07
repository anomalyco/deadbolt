import XCTest
@testable import Deadbolt

/// Single-scan multi-vault pairing: the safety code, which vaults start
/// selected, `dbjoin1:` links (checked, queued in memory, never joined on
/// their own), and what a failed fetch offers next.
final class PairingTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "deadbolt-pair-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: Safety code

    func testSafetyCodeIsGroupedLikeTheMac() {
        XCTAssertEqual(SafetyCode.grouped("a1b2c3d4"), "A1B2-C3D4")
        XCTAssertEqual(SafetyCode.grouped("ABCDEF01"), "ABCD-EF01")
        XCTAssertEqual(SafetyCode.grouped("abc"), "ABC", "an unexpected length is shown as is, never padded")
        XCTAssertEqual(SafetyCode.spoken("a1b2c3d4"), "A 1 B 2 C 3 D 4")
    }

    // MARK: Vault selection

    func testEveryVaultNotOnThisIPhoneStartsSelected() {
        var selection = VaultSelection([
            vault("a", "personal"), vault("b", "work", joined: true), vault("c", "family", remote: false),
        ])
        XCTAssertEqual(selection.selectedIds, ["a", "c"])
        XCTAssertEqual(selection.joinable.map(\.vaultId), ["a", "c"])
        XCTAssertTrue(selection.allSelected)
        XCTAssertTrue(selection.offersBulkToggle)
        XCTAssertFalse(selection.allAlreadyJoined)
        XCTAssertEqual(selection.joinTitle, "Codes match · Join 2 vaults")

        // A vault already here can't be picked.
        selection.toggle(vault("b", "work", joined: true))
        XCTAssertEqual(selection.selectedIds, ["a", "c"])
        selection.toggle(vault("z", "unoffered"))
        XCTAssertEqual(selection.selectedIds, ["a", "c"])

        selection.toggle(vault("a", "personal"))
        XCTAssertEqual(selection.selectedIds, ["c"])
        XCTAssertFalse(selection.allSelected)
        XCTAssertEqual(selection.joinTitle, "Codes match · Join family")

        selection.toggleAll()
        XCTAssertEqual(selection.selectedIds, ["a", "c"], "Select all picks every joinable vault, in the Mac's order")
        selection.toggleAll()
        XCTAssertTrue(selection.selectedIds.isEmpty, "None clears the selection")
        XCTAssertEqual(selection.joinTitle, "Choose a vault to join")
        selection.selectAll()
        XCTAssertEqual(selection.selectedIds, ["a", "c"])
        selection.selectNone()
        XCTAssertTrue(selection.selectedIds.isEmpty)
    }

    func testOneVaultNeedsNoBulkToggle() {
        let selection = VaultSelection([vault("a", "personal"), vault("b", "work", joined: true)])
        XCTAssertFalse(selection.offersBulkToggle)
        XCTAssertEqual(selection.joinTitle, "Codes match · Join personal")
    }

    func testEveryVaultAlreadyHereOffersNothingToJoin() {
        let selection = VaultSelection([vault("a", "personal", joined: true), vault("b", "work", joined: true)])
        XCTAssertTrue(selection.allAlreadyJoined)
        XCTAssertFalse(selection.allSelected)
        XCTAssertFalse(selection.offersBulkToggle)
        XCTAssertTrue(selection.selectedIds.isEmpty)
        XCTAssertTrue(VaultSelection().allAlreadyJoined)
    }

    func testJoinedSummaryCountsVaults() {
        XCTAssertEqual(PairingSummary.added([info("a", "personal")]), "Added personal")
        XCTAssertEqual(PairingSummary.added([info("a", "personal"), info("b", "work"), info("c", "family")]), "Added 3 vaults")
    }

    // MARK: dbjoin1: links

    func testLinksAcceptOnlyWellFormedDbjoin1() throws {
        let invite = Self.invite(mode: "lan-http")
        XCTAssertEqual(PairingLink.payload(from: try XCTUnwrap(URL(string: invite))), invite)
        XCTAssertEqual(PairingLink.payload(from: try XCTUnwrap(URL(string: "DBJOIN1:abc_-DEF"))), "dbjoin1:abc_-DEF")

        for rejected in [
            "https://example.com/dbjoin1:abc", "dbjoin2:abc", "dbjoin1:", "dbjoin1://host/abc",
            "dbjoin1:abc?x=1", "dbjoin1:abc#frag", "dbjoin1:a.b", "deadbolt:abc",
        ] {
            guard let url = URL(string: rejected) else { continue }
            XCTAssertNil(PairingLink.payload(from: url), rejected)
        }
        let oversized = "dbjoin1:" + String(repeating: "A", count: PairingLink.maxLength)
        XCTAssertNil(PairingLink.normalize(oversized))
        let padded = "dbjoin1:AAAA" + String(repeating: " ", count: PairingLink.maxLength)
        XCTAssertNil(PairingLink.normalize(padded), "oversized input is refused before trimming")
        XCTAssertEqual(PairingLink.normalize("  \(invite)\n"), invite, "a pasted code keeps working with stray whitespace")
        XCTAssertNil(PairingLink.normalize("not a code"))
    }

    func testTransportIsReadForTheLocalNetworkHint() {
        XCTAssertEqual(PairingLink.isLocalNetwork(Self.invite(mode: "lan-http")), true)
        XCTAssertEqual(PairingLink.isLocalNetwork(Self.invite(mode: "remote")), false)
        XCTAssertNil(PairingLink.isLocalNetwork(Self.invite(mode: "carrier-pigeon")), "an unknown transport isn't guessed")
        XCTAssertNil(PairingLink.isLocalNetwork("dbjoin1:AAAA"))
        XCTAssertNil(PairingLink.isLocalNetwork("https://example.com"))
    }

    @MainActor
    func testLinksWaitThroughSetupAndClearOnCancelLockOrInvalid() throws {
        let model = AppModel(dataDir: dir)
        XCTAssertEqual(model.phase, .welcome)
        let invite = Self.invite(mode: "lan-http")

        model.handleIncomingURL(try XCTUnwrap(URL(string: "https://example.com/pair")))
        XCTAssertNil(model.pairingLink, "other schemes are ignored")
        XCTAssertNil(model.alert)

        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        XCTAssertEqual(model.pairingLink?.payload, invite)
        XCTAssertNil(model.presentedPairing, "nothing opens before this iPhone is set up")
        XCTAssertNil(model.session)

        model.endPairing()
        XCTAssertNil(model.pairingLink, "cancel forgets the link")

        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        model.lock()
        XCTAssertNil(model.pairingLink, "locking forgets the link")

        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        model.handleIncomingURL(try XCTUnwrap(URL(string: "dbjoin1:a.b")))
        XCTAssertNil(model.pairingLink, "an invalid link replaces and drops the waiting one")
        XCTAssertNotNil(model.alert)

        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        XCTAssertNil(model.alert, "a valid link clears the alert so its sheet can show")
        let first = try XCTUnwrap(model.pairingLink)
        model.endPairing(UUID())
        XCTAssertEqual(model.pairingLink, first, "ending another link leaves this one")
        model.endPairing(first.id)
        XCTAssertNil(model.pairingLink)
    }

    @MainActor
    func testLinksAreIgnoredWhileAJoinIsInFlight() throws {
        let model = AppModel(dataDir: dir)
        let invite = Self.invite(mode: "lan-http")
        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        let joining = try XCTUnwrap(model.pairingLink)
        model.isJoining = true

        model.handleIncomingURL(try XCTUnwrap(URL(string: Self.invite(mode: "remote"))))
        XCTAssertEqual(model.pairingLink, joining, "a second link never replaces the join in flight")
        model.handleIncomingURL(try XCTUnwrap(URL(string: "dbjoin1:a.b")))
        XCTAssertEqual(model.pairingLink, joining, "nor does a malformed one dismiss it")
        XCTAssertNil(model.alert)

        model.lock()
        XCTAssertFalse(model.isJoining, "locking ends the join")
        XCTAssertNil(model.pairingLink)
    }

    func testPairingSheetWaitsForOtherSheetsAndAlerts() {
        let a = PairingLink(payload: "dbjoin1:AAAA"), b = PairingLink(payload: "dbjoin1:BBBB")
        func present(_ link: PairingLink?, shown: PairingLink? = nil, unlocked: Bool = true, alert: Bool = false, sheets: Int = 0) -> PairingLink? {
            AppModel.pairingToPresent(link: link, shown: shown, unlocked: unlocked, alert: alert, openSheets: sheets)
        }
        XCTAssertEqual(present(a), a)
        XCTAssertNil(present(nil))
        XCTAssertNil(present(a, unlocked: false), "locked or not set up: wait")
        XCTAssertNil(present(a, alert: true), "an alert on screen: wait")
        XCTAssertNil(present(a, sheets: 1), "another sheet on screen: wait")
        XCTAssertEqual(present(a, shown: a, alert: true, sheets: 2), a, "the shown sheet stays put")
        XCTAssertNil(present(b, shown: a, sheets: 1), "a new link first closes the old sheet")
        XCTAssertEqual(present(b), b, "then shows once it has closed")
    }

    func testCountdownStopsRedrawingOnceExpired() {
        let start = Date(timeIntervalSince1970: 1_000)
        func entries(end: TimeInterval, tick: TimeInterval = 1) -> [TimeInterval] {
            Array(CountdownSchedule(end: Date(timeIntervalSince1970: end), tick: tick).entries(from: start, mode: .normal))
                .map(\.timeIntervalSince1970)
        }
        XCTAssertEqual(entries(end: 1_003), [1_000, 1_001, 1_002, 1_003])
        XCTAssertEqual(entries(end: 1_002.5), [1_000, 1_000.5, 1_001.5, 1_002.5], "ticks land on whole seconds before expiry")
        XCTAssertEqual(entries(end: 990), [1_000], "already expired: one frame, then nothing")
    }

    @MainActor
    func testLinksQueueWhileLockedAndAreHandedOverOnce() throws {
        let session = try MobileSession.setup(dataDir: dir.path(percentEncoded: false), passphrase: "correct horse battery staple pair", deviceName: "Test iPhone")
        session.lock()
        let model = AppModel(dataDir: dir)
        XCTAssertEqual(model.phase, .locked)

        let invite = Self.invite(mode: "remote")
        model.handleIncomingURL(try XCTUnwrap(URL(string: invite)))
        XCTAssertEqual(model.pairingLink?.payload, invite)
        XCTAssertNil(model.presentedPairing, "the pairing check waits for unlock")
        XCTAssertNil(model.session, "a link never unlocks or joins on its own")

        let id = try XCTUnwrap(model.pairingLink?.id)
        XCTAssertEqual(model.takePairingPayload(), invite)
        XCTAssertNil(model.takePairingPayload(), "the screen takes the invite once")
        XCTAssertEqual(model.pairingLink?.id, id, "the sheet keeps its identity")
        XCTAssertEqual(model.pairingLink?.payload, "", "and the model keeps no copy of the key")

        model.lock()
        XCTAssertNil(model.pairingLink)
    }

    // MARK: Failures

    func testLocalNetworkFailuresOfferRetryAndSettings() {
        let unreachable = PairingIssue(
            MobileError.Network(message: "GET pair/offer: error sending request: client error (Connect): tcp connect error: No route to host (os error 65)"),
            localNetwork: nil
        )
        XCTAssertTrue(unreachable.retryable)
        XCTAssertTrue(unreachable.localNetworkHint)
        XCTAssertTrue(unreachable.message.contains("No route to host (os error 65)"), "the OS cause is shown, not hidden")

        for cause in ["os error 65", "operation timed out", "Connection refused (os error 61)", "error sending request"] {
            XCTAssertTrue(PairingIssue.looksLikeLocalNetwork(cause), cause)
        }
        XCTAssertFalse(PairingIssue.looksLikeLocalNetwork("HTTP 503 Service Unavailable"))

        let remote = PairingIssue(MobileError.Network(message: "HTTP 503 Service Unavailable"), localNetwork: false)
        XCTAssertTrue(remote.retryable)
        XCTAssertFalse(remote.localNetworkHint)
        let lan = PairingIssue(MobileError.Network(message: "HTTP 503 Service Unavailable"), localNetwork: true)
        XCTAssertTrue(lan.localNetworkHint, "any network failure on a LAN invite gets the hint")
        let remoteTimeout = PairingIssue(MobileError.Network(message: "GET pair/offer: operation timed out"), localNetwork: false)
        XCTAssertTrue(remoteTimeout.retryable)
        XCTAssertFalse(remoteTimeout.localNetworkHint, "a Remote invite never blames the Wi-Fi")

        for refused in [
            MobileError.InvalidInput(message: "malformed pairing QR payload"), .Expired(message: "invite expired"),
            .Conflict(message: "already joined"), .Forbidden(message: "the Mac declined"),
        ] {
            let issue = PairingIssue(refused, localNetwork: true)
            XCTAssertFalse(issue.retryable, "\(refused)")
            XCTAssertFalse(issue.localNetworkHint, "\(refused)")
        }
    }

    // MARK: Helpers

    private func vault(_ id: String, _ name: String, joined: Bool = false, remote: Bool = true) -> MobilePairVaultPreview {
        MobilePairVaultPreview(vaultId: id, name: name, alreadyJoined: joined, hasRemote: remote)
    }

    private func info(_ id: String, _ name: String) -> MobileVaultInfo {
        MobileVaultInfo(
            id: id, name: name, vaultDir: "v/\(id)", isDefault: false, members: 2, isMember: true,
            generation: nil, hasRemote: true, parkedReasons: [], error: nil
        )
    }

    /// A synthetic invite in Rust's wire shape; its key is all zeros.
    private static func invite(mode: String) -> String {
        let json = #"{"v":2,"vault":"\#(String(repeating: "ab", count: 32))","id":"\#(String(repeating: "cd", count: 16))","key":"\#(String(repeating: "A", count: 43))","exp":1,"t":{"mode":"\#(mode)","url":"http://192.168.1.20:8080/"}}"#
        let base64 = Data(json.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "dbjoin1:" + base64
    }
}