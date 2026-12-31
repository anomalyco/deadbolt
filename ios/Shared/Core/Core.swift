import DeadboltCore
import Foundation

/// One JSON request through the Blood mobile core (`pkg/db_mobile`, exported as
/// `dbf_mobile_call` by `DeadboltCore.xcframework`). The core parks its response behind a
/// handle; this sizes it, copies it out and lets the core wipe its copy.
struct CoreFailure: Error, Sendable {
    let code: String
    let message: String
}

enum Core {
    private static let lock = NSLock()

    private struct Envelope<T: Decodable>: Decodable {
        let ok: Bool
        let result: T?
        let error: Failure?
    }

    private struct Failure: Decodable {
        let code: String
        let message: String
    }

    static func call<T: Decodable>(_ op: String, _ args: [String: Any] = [:], as type: T.Type = T.self) throws -> T {
        guard let result = try optional(op, args, as: type) else {
            throw CoreFailure(code: "corrupt", message: "empty core response for \(op)")
        }
        return result
    }

    /// A call whose result may be JSON `null`.
    static func optional<T: Decodable>(_ op: String, _ args: [String: Any] = [:], as: T.Type = T.self) throws -> T? {
        var body = args
        body["op"] = op
        var request = try JSONSerialization.data(withJSONObject: body)
        defer { request.resetBytes(in: 0..<request.count) }
        var response = lock.withLock { () -> Data in
            let handle = request.withUnsafeBytes { raw in
                dbf_mobile_call(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
            }
            guard handle != 0 else { return Data() }
            let length = Int(dbf_response_len(handle))
            var out = Data(count: length)
            let written = out.withUnsafeMutableBytes { raw in
                dbf_response_take(handle, raw.bindMemory(to: UInt8.self).baseAddress, length)
            }
            if written < 0 {
                dbf_response_free(handle)
                return Data()
            }
            return out.prefix(Int(written))
        }
        defer { response.resetBytes(in: 0..<response.count) }
        guard !response.isEmpty else { throw CoreFailure(code: "io", message: "the Deadbolt core did not answer") }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let envelope: Envelope<T>
        do {
            envelope = try decoder.decode(Envelope<T>.self, from: response)
        } catch {
            throw CoreFailure(code: "corrupt", message: "unexpected core response for \(op): \(error)")
        }
        if envelope.ok { return envelope.result }
        let failure = envelope.error ?? Failure(code: "corrupt", message: "malformed core response for \(op)")
        throw CoreFailure(code: failure.code, message: failure.message)
    }

    static func run(_ op: String, _ args: [String: Any] = [:]) throws {
        _ = try optional(op, args, as: Nothing.self)
    }

    struct Nothing: Decodable {}

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    static func unhex(_ text: String) -> Data {
        var out = Data(capacity: text.count / 2)
        var index = text.startIndex
        while index < text.endIndex, let next = text.index(index, offsetBy: 2, limitedBy: text.endIndex) {
            if let byte = UInt8(text[index..<next], radix: 16) { out.append(byte) }
            index = next
        }
        return out
    }

    static func nowMs() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
}

extension MobileError {
    init(_ failure: CoreFailure) {
        let message = failure.message
        switch failure.code {
        case "locked": self = .Locked
        case "not_initialized": self = .NotInitialized
        case "already_initialized": self = .AlreadyInitialized
        case "wrong_passphrase": self = .WrongPassphrase
        case "invalid_biometric": self = .InvalidBiometric
        case "not_found": self = .NotFound(message: message)
        case "forbidden", "unsupported": self = .Forbidden(message: message)
        case "conflict", "busy": self = .Conflict(message: message)
        case "expired": self = .Expired(message: message)
        case "network": self = .Network(message: message)
        case "corrupt": self = .Corrupt(message: message)
        case "io": self = .Io(message: message)
        default: self = .InvalidInput(message: message)
        }
    }

    static func unsupported(_ what: String) -> MobileError {
        .Forbidden(message: "\(what) isn't available in this version of Deadbolt yet.")
    }
}

extension ViewerError {
    init(_ failure: CoreFailure) {
        switch failure.code {
        case "expired": self = .Expired(expiresUnix: 0)
        case "not_found": self = .NotFound
        case "corrupt": self = .Corrupt(message: failure.message)
        case "forbidden", "wrong_passphrase": self = .WrongKey
        case "io": self = .Io(message: failure.message)
        default: self = .InvalidInput(message: failure.message)
        }
    }
}

/// Runs `body`, turning core failures into `MobileError`.
func mobileCore<T>(_ body: () throws -> T) throws -> T {
    do { return try body() } catch let failure as CoreFailure { throw MobileError(failure) }
}

/// Runs `body`, turning core failures into `ViewerError`.
func viewerCore<T>(_ body: () throws -> T) throws -> T {
    do { return try body() } catch let failure as CoreFailure { throw ViewerError(failure) }
}