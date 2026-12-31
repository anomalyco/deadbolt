import AppKit
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

private let maxInputBytes = 8192
private let keyTagPrefix = "anomaly.blood-deadbolt.se."
private let eciesAlg: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
private let entitlementMsg =
    "Secure Enclave requires an Apple-signed app bundle with keychain-access-groups"

private struct Request: Decodable {
    let op: String
    let reason, label, key_b64, blob_b64: String?
}

private struct Response: Encodable {
    let ok: Bool
    var biometry, secure_enclave: Bool?
    var kind, blob_b64, key_b64, error: String?
}

private func emit(_ res: Response) -> Never {
    let enc = JSONEncoder()
    enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    var line = (try? enc.encode(res)) ?? Data("{\"error\":\"encode failed\",\"ok\":false}".utf8)
    line.append(0x0a)
    FileHandle.standardOutput.write(line)
    wipe(&line)
    exit(res.ok ? 0 : 1)
}
private func fail(_ msg: String) -> Never { emit(Response(ok: false, error: msg)) }

private let stdoutLock = NSLock()

private func writeLine(_ line: String) {
    let bytes = Array(line.utf8)
    stdoutLock.lock()
    defer { stdoutLock.unlock() }
    bytes.withUnsafeBufferPointer { buf in
        guard let base = buf.baseAddress else { return }
        var off = 0
        while off < buf.count {
            let n = Darwin.write(STDOUT_FILENO, base.advanced(by: off), buf.count - off)
            if n > 0 { off += n }
            else if n < 0 && errno == EINTR { continue }
            else { exit(0) }
        }
    }
}
private func wipe(_ data: inout Data) { if !data.isEmpty { data.resetBytes(in: 0 ..< data.count) } }

private func readLineBytes() -> Data? {
    var buf = Data(capacity: 256)
    while buf.count <= maxInputBytes {
        var byte: UInt8 = 0
        let n = Darwin.read(STDIN_FILENO, &byte, 1)
        if n == 0 || (n > 0 && byte == 0x0a) { break }
        if n < 0 { if errno == EINTR { continue } else { return nil } }
        buf.append(byte)
    }
    guard buf.count <= maxInputBytes else { return nil }
    if buf.last == 0x0d { buf.removeLast() }
    return buf
}

private func requireLabel(_ raw: String?) -> (String, Data) {
    guard let label = raw, !label.isEmpty, label.utf8.count <= 255 else { fail("invalid label") }
    return (label, Data((keyTagPrefix + label).utf8))
}

private func statusError(_ status: OSStatus, _ context: String) -> Never {
    if status == errSecMissingEntitlement { fail(entitlementMsg) }
    if let msg = SecCopyErrorMessageString(status, nil) as String? {
        fail("\(context): \(msg) (\(status))")
    }
    fail("\(context): OSStatus \(status)")
}

private func cfError(_ err: Unmanaged<CFError>?, _ context: String) -> Never {
    let ns = err?.takeRetainedValue() as Error? as NSError?
    let under = ns?.userInfo[NSUnderlyingErrorKey] as? NSError
    if ns?.code == Int(errSecMissingEntitlement) || under?.code == Int(errSecMissingEntitlement) {
        fail(entitlementMsg)
    }
    fail("\(context) (\(ns?.code ?? -1))")
}

private func baseQuery(tag: Data) -> [String: Any] {
    [
        kSecClass as String: kSecClassKey,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecAttrApplicationTag as String: tag,
        kSecUseDataProtectionKeychain as String: true,
    ]
}

private func lookupKey(tag: Data, context: LAContext? = nil) -> (SecKey?, OSStatus) {
    var query = baseQuery(tag: tag)
    query[kSecReturnRef as String] = true
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let ref = item, CFGetTypeID(ref) == SecKeyGetTypeID() else { return (nil, status) }
    let key = ref as! SecKey
    return (key, errSecSuccess)
}

private func findOrCreateKey(label: String, tag: Data) -> SecKey {
    let (existing, status) = lookupKey(tag: tag)
    if let existing { return existing }
    if status != errSecItemNotFound { statusError(status, "key lookup failed") }

    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.biometryCurrentSet, .privateKeyUsage],
        &acErr
    ) else { cfError(acErr, "access control creation failed") }

    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecUseDataProtectionKeychain as String: true,
        kSecUseAuthenticationContext as String: ctx,
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
            kSecAttrLabel as String: label,
            kSecAttrAccessControl as String: access,
        ],
    ]
    var keyErr: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &keyErr) else {
        cfError(keyErr, "Secure Enclave key creation failed")
    }
    return key
}

private func opAvailable() -> Never {
    let ctx = LAContext()
    var err: NSError?
    let biometry = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let kind = switch ctx.biometryType { case .touchID: "touch_id"; case .faceID: "face_id"; default: "none" }
    emit(Response(ok: true, biometry: biometry, secure_enclave: SecureEnclave.isAvailable, kind: kind))
}

private func opAuth(reason raw: String?) async -> Never {
    let reason = (raw?.isEmpty == false) ? raw! : "Unlock Deadbolt"
    let ctx = LAContext()
    ctx.localizedFallbackTitle = ""
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
        fail("biometry unavailable (\(err?.code ?? -1))")
    }
    do {
        let ok = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        emit(Response(ok: ok, error: ok ? nil : "authentication failed"))
    } catch { fail("authentication failed (\((error as NSError).code))") }
}

private func opWrap(_ req: Request) -> Never {
    guard SecureEnclave.isAvailable else { fail("Secure Enclave unavailable") }
    let (label, tag) = requireLabel(req.label)
    guard let b64 = req.key_b64, var keyData = Data(base64Encoded: b64), !keyData.isEmpty else { fail("invalid key_b64") }
    defer { wipe(&keyData) }
    guard let pub = SecKeyCopyPublicKey(findOrCreateKey(label: label, tag: tag)) else { fail("public key failed") }
    guard SecKeyIsAlgorithmSupported(pub, .encrypt, eciesAlg) else { fail("ECIES unsupported") }
    var encErr: Unmanaged<CFError>?
    let sealedOpt = SecKeyCreateEncryptedData(pub, eciesAlg, keyData as CFData, &encErr) as Data?
    wipe(&keyData)
    guard let sealed = sealedOpt else { cfError(encErr, "wrap failed") }
    emit(Response(ok: true, blob_b64: sealed.base64EncodedString()))
}

private func opUnwrap(_ req: Request) -> Never {
    guard SecureEnclave.isAvailable else { fail("Secure Enclave is not available on this Mac") }
    let (_, tag) = requireLabel(req.label)
    guard let b64 = req.blob_b64, let blob = Data(base64Encoded: b64), !blob.isEmpty else {
        fail("blob_b64 must be non-empty base64")
    }
    let ctx = LAContext()
    ctx.localizedFallbackTitle = ""
    ctx.localizedReason = (req.reason?.isEmpty == false) ? req.reason! : "Unlock Deadbolt"
    let (priv, status) = lookupKey(tag: tag, context: ctx)
    guard let priv else { statusError(status, "key lookup failed") }
    var decErr: Unmanaged<CFError>?
    guard var plain = SecKeyCreateDecryptedData(priv, eciesAlg, blob as CFData, &decErr) as Data? else {
        cfError(decErr, "unwrap failed")
    }
    let keyB64 = plain.base64EncodedString()
    wipe(&plain)
    emit(Response(ok: true, key_b64: keyB64))
}

private func opDelete(_ req: Request) async -> Never {
    let (_, tag) = requireLabel(req.label)
    let reason = (req.reason?.isEmpty == false) ? req.reason! : "Remove Deadbolt Touch ID key"
    let ctx = LAContext()
    ctx.localizedFallbackTitle = ""
    let policy: LAPolicy = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        ? .deviceOwnerAuthenticationWithBiometrics
        : .deviceOwnerAuthentication
    guard ctx.canEvaluatePolicy(policy, error: nil) else { fail("authentication unavailable") }
    do {
        let ok = try await ctx.evaluatePolicy(policy, localizedReason: reason)
        if !ok { fail("authentication failed") }
    } catch { fail("authentication failed (\((error as NSError).code))") }
    let status = SecItemDelete(baseQuery(tag: tag) as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound { emit(Response(ok: true)) }
    statusError(status, "delete failed")
}

@MainActor
private func opWatchLock() -> Never {
    signal(SIGPIPE, SIG_IGN)
    let sleepObs = NSWorkspace.shared.notificationCenter.addObserver(
        forName: NSWorkspace.willSleepNotification,
        object: nil,
        queue: nil
    ) { @Sendable _ in
        writeLine("{\"event\":\"sleep\"}\n")
    }
    let lockObs = DistributedNotificationCenter.default().addObserver(
        forName: NSNotification.Name("com.apple.screenIsLocked"),
        object: nil,
        queue: nil
    ) { @Sendable _ in
        writeLine("{\"event\":\"screen_lock\"}\n")
    }
    let keepAlive = Port()
    RunLoop.main.add(keepAlive, forMode: .default)
    writeLine("{\"ok\":true,\"watching\":true}\n")

    if getppid() == 1 { exit(0) }
    let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
    timer.schedule(deadline: .now() + .seconds(2), repeating: .seconds(2))
    timer.setEventHandler { @Sendable in
        if getppid() == 1 { exit(0) }
    }
    timer.resume()

    DispatchQueue(label: "anomaly.blood-deadbolt.enclave.stdin").async { @Sendable in
        var byte: UInt8 = 0
        while true {
            let n = Darwin.read(STDIN_FILENO, &byte, 1)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { exit(0) }
        }
    }

    withExtendedLifetime((sleepObs, lockObs, keepAlive, timer)) {
        RunLoop.main.run()
    }
    exit(0)
}

@main
private enum DeadboltEnclave {
    static func main() async {
        guard var line = readLineBytes() else { fail("input exceeds \(maxInputBytes) bytes or read failed") }
        guard !line.isEmpty else { wipe(&line); fail("empty request") }
        let decoded = try? JSONDecoder().decode(Request.self, from: line)
        wipe(&line)
        guard let req = decoded else { fail("invalid JSON request") }
        switch req.op {
        case "available": opAvailable()
        case "auth": await opAuth(reason: req.reason)
        case "wrap": opWrap(req)
        case "unwrap": opUnwrap(req)
        case "delete": await opDelete(req)
        case "watch-lock": opWatchLock()
        default: fail("unknown op")
        }
    }
}
