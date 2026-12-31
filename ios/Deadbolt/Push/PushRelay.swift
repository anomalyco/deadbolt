import Foundation
import Security

/// The push relay's HTTP protocol (prototype; `push-relay/` in the repo).
/// Every call is a JSON POST answered with 204. Registration carries the
/// APNs token and is authorized by this iPhone's registration secret; the
/// relay never learns which vaults or devices are behind a routing ID.
enum PushRelay {
    /// A bare `https://` origin, or `http://` to a loopback address for a
    /// relay on this Mac (the Simulator). The same rule the core applies to the
    /// address it publishes in each vault. Always ends in `/`.
    static func origin(_ raw: String) -> URL? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.count <= 2048, !text.contains(where: \.isWhitespace),
              let parts = URLComponents(string: text),
              let scheme = parts.scheme?.lowercased(),
              let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil,
              parts.path.isEmpty || parts.path == "/",
              parts.query == nil, parts.fragment == nil
        else { return nil }
        guard scheme == "https" || (scheme == "http" && isLoopback(host)) else { return nil }
        return URL(string: text.hasSuffix("/") ? text : text + "/")
    }

    private static func isLoopback(_ host: String) -> Bool {
        if host == "::1" || host == "[::1]" { return true }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        return octets.count == 4 && octets.first == "127" && octets.allSatisfy { UInt8($0) != nil }
    }

    /// "relay.example.com", with the port when there is one.
    static func display(_ origin: String) -> String {
        guard let url = URL(string: origin), let host = url.host() else { return origin }
        return url.port.map { "\(host):\($0)" } ?? host
    }

    static func register(origin: URL, routingId: String, token: String, secret: String) async throws {
        try await post(
            "v1/register", origin: origin,
            body: ["routing_id": routingId, "token": token, "environment": environment], bearer: secret
        )
    }

    static func unregister(origin: URL, routingId: String, secret: String) async throws {
        try await post("v1/unregister", origin: origin, body: ["routing_id": routingId], bearer: secret)
    }

    /// 32 random bytes as lowercase hex: a routing ID or a registration secret.
    static func randomHex() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw PushFailure.random
        }
        defer { bytes.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        return hex(bytes)
    }

    static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Which APNs this build's tokens belong to: the provisioning profile's
    /// `aps-environment`. App Store builds carry no profile (production);
    /// the Simulator uses the sandbox.
    static let environment: String = {
        #if targetEnvironment(simulator)
        return "sandbox"
        #else
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .isoLatin1),
              let start = text.range(of: "<?xml"), let end = text.range(of: "</plist>")
        else { return "production" }
        let plist = Data(text[start.lowerBound..<end.upperBound].utf8)
        let profile = (try? PropertyListSerialization.propertyList(from: plist, format: nil)) as? [String: Any]
        let entitlements = profile?["Entitlements"] as? [String: Any]
        return entitlements?["aps-environment"] as? String == "production" ? "production" : "sandbox"
        #endif
    }()

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        // The whole exchange, however slowly a relay trickles it out.
        config.timeoutIntervalForResource = 20
        config.httpCookieStorage = nil
        config.urlCache = nil
        return URLSession(configuration: config)
    }()

    private static func post(_ path: String, origin: URL, body: [String: String], bearer: String) async throws {
        guard let url = URL(string: path, relativeTo: origin)?.absoluteURL else { throw PushFailure.invalidAddress }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let response: URLResponse
        do {
            // Only the status counts: the body is never read, however big a relay makes it.
            let (body, answer) = try await session.bytes(for: request, delegate: NoRedirects())
            body.task.cancel()
            response = answer
        } catch {
            throw PushFailure.unreachable(error.localizedDescription)
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 204 else { throw PushFailure.status(status) }
    }
}

/// The bearer secret never follows a redirect to another server.
private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        nil
    }
}

enum PushFailure: LocalizedError, Equatable {
    case invalidAddress
    case notificationsOff
    case noToken
    case registration(String)
    case unreachable(String)
    case status(Int)
    case random

    var errorDescription: String? {
        switch self {
        case .invalidAddress: String(localized: "Enter the relay's address, like https://relay.example.com.")
        case .notificationsOff: String(localized: "Notifications are off for Deadbolt.")
        case .noToken: String(localized: "This \(Self.deviceKind) couldn't register for notifications. Try again.")
        case let .registration(message): message
        case let .unreachable(message): String(localized: "Couldn't reach the relay: \(message)")
        case let .status(code):
            switch code {
            case 401, 403: String(localized: "The relay turned this \(Self.deviceKind) away.")
            case 404, 405: String(localized: "That address isn't a Deadbolt relay.")
            case 429: String(localized: "The relay is busy. Try again in a moment.")
            default: String(localized: "The relay answered with an error (\(code)).")
            }
        case .random: String(localized: "Couldn't make a registration key.")
        }
    }

    /// "iPhone" or "iPad": errors are read where they're shown, on the main
    /// thread; anywhere else, "device".
    private static var deviceKind: String {
        Thread.isMainThread ? MainActor.assumeIsolated { ThisDevice.kind } : String(localized: "device")
    }
}