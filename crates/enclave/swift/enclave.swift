// Secure Enclave helper for Deadbolt Touch ID unlock.
//
// Compiled by `crates/cli/build.rs` into `deadbolt-enclave` with an embedded
// `__TEXT,__info_plist` section (`CFBundleIdentifier = "anomaly.deadbolt.enclave"`,
// `CFBundleDisplayName = "Deadbolt"`), pinned by SHA-256 in the daemon binary,
// and invoked over stdin/stdout pipes by `crates/cli/src/daemon/biometric.rs`.
//
// Commands:
//   deadbolt-enclave status
//   deadbolt-enclave watch
//   deadbolt-enclave seal [--mode <biometry|session>]
//   deadbolt-enclave unseal [--mode <biometry|session>] [--non-interactive] [--reason <text>]
//   deadbolt-enclave group-container <group-id> <daemon-exe>
//
// Exit codes:
//   0  success
//   2  usage error
//   10 user or system cancelled Touch ID prompt
//   11 quick unlock unavailable right now (lid closed, not enrolled, locked out, screen locked, or auth failed)
//   12 enrolled quick unlock invalidated (Touch ID fingerprints changed or Mac restarted)
//   13 malformed or tampered sealed token
//   14 unexpected error (never wipes enrollment)

import AppKit
import CoreGraphics
import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

private let secretLen = 32
private let ephPubLen = 65
private let gcmBoxLen = 12 + secretLen + 16
private let hkdfInfoPrefix = Data("deadbolt-enclave/v1".utf8)
private let aadDomainPrefix = Data("deadbolt-enclave/v1/aad".utf8)
private let testFallbackStateHash = Data(repeating: 0xaa, count: 32)

private enum SealMode: String {
    case biometry
    case session
}

private enum ExitCode: Int32 {
    case ok = 0
    case usage = 2
    case cancelled = 10
    case unavailable = 11
    case invalidated = 12
    case invalidInput = 13
    case failed = 14
}

private func fail(_ code: ExitCode, _ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code.rawValue)
}

private func readU16LE(_ data: Data, at offset: Int) -> Int {
    let base = data.startIndex + offset
    let b0 = Int(data[base])
    let b1 = Int(data[base + 1])
    return b0 | (b1 << 8)
}

private func appendU16LE(_ value: Int, to data: inout Data) {
    data.append(UInt8(truncatingIfNeeded: value & 0xff))
    data.append(UInt8(truncatingIfNeeded: (value >> 8) & 0xff))
}

private func appendU64LE(_ value: Int, to data: inout Data) {
    let u = UInt64(value)
    for shift in stride(from: 0, to: 64, by: 8) {
        data.append(UInt8(truncatingIfNeeded: (u >> shift) & 0xff))
    }
}

private func buildHKDFInfo(sePubKey: Data) -> Data {
    var info = Data(capacity: hkdfInfoPrefix.count + sePubKey.count)
    info.append(hkdfInfoPrefix)
    info.append(sePubKey)
    return info
}

private func buildAAD(
    stateHash: Data,
    seBlob: Data,
    ephPub: Data,
    externalAAD: Data
) -> Data {
    var aad = Data()
    aad.append(aadDomainPrefix)
    for part in [stateHash, seBlob, ephPub, externalAAD] {
        appendU64LE(part.count, to: &aad)
        aad.append(part)
    }
    return aad
}

private func currentBiometryState() -> (hash: Data?, notEnrolled: Bool) {
    let ctx = LAContext()
    var laError: NSError?
    _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &laError)
    if #available(macOS 15.0, *) {
        if let hash = ctx.domainState.biometry.stateHash, !hash.isEmpty {
            return (hash, false)
        }
    }
    if let legacy = ctx.evaluatedPolicyDomainState, !legacy.isEmpty {
        return (legacy, false)
    }
    let notEnrolled = laError?.domain == LAError.errorDomain
        && laError?.code == LAError.Code.biometryNotEnrolled.rawValue
    return (nil, notEnrolled)
}

private func isBiometrySetChanged(recordedStateHash: Data, requireBiometry: Bool) -> Bool {
    guard !recordedStateHash.isEmpty else {
        return false
    }
    let (currentHash, notEnrolled) = currentBiometryState()
    #if DEADBOLT_TEST
    if !requireBiometry {
        let expected = currentHash ?? testFallbackStateHash
        return recordedStateHash != expected
    }
    #endif
    if let currentHash = currentHash {
        return currentHash != recordedStateHash
    }
    if notEnrolled {
        return true
    }
    return false
}

private func classifyError(_ error: Error, nonInteractive: Bool) -> ExitCode {
    let ns = error as NSError
    if ns.domain == LAError.errorDomain, let code = LAError.Code(rawValue: ns.code) {
        switch code {
        case .userCancel, .appCancel, .systemCancel, .userFallback:
            return nonInteractive ? .unavailable : .cancelled
        case .notInteractive,
             .biometryNotAvailable,
             .biometryNotEnrolled,
             .biometryDisconnected,
             .biometryNotPaired,
             .passcodeNotSet,
             .biometryLockout,
             .authenticationFailed,
             .invalidContext:
            return .unavailable
        default:
            return .failed
        }
    }
    if ns.domain == TKError.errorDomain || ns.domain == "com.apple.CryptoTokenKit" {
        if let code = TKError.Code(rawValue: ns.code) {
            switch code {
            case .authenticationFailed, .authenticationNeeded, .communicationError, .tokenNotFound:
                return .unavailable
            case .corruptedData:
                return .invalidInput
            default:
                return .failed
            }
        }
        return .failed
    }
    if ns.domain == NSOSStatusErrorDomain {
        switch OSStatus(ns.code) {
        case errSecUserCanceled:
            return nonInteractive ? .unavailable : .cancelled
        case errSecInteractionNotAllowed, errSecNotAvailable, errSecAuthFailed:
            return .unavailable
        default:
            return .failed
        }
    }
    return .failed
}

private func isEnclaveAvailable() -> Bool {
    #if DEADBOLT_TEST
    if ProcessInfo.processInfo.environment["DEADBOLT_TEST_NO_ENCLAVE"] == "1" {
        return false
    }
    #endif
    return SecureEnclave.isAvailable
}

private func hexEncode(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

/// The kernel's per-boot session UUID (16 bytes), rotated on every restart.
private func currentBootUUID() -> Data? {
    #if DEADBOLT_TEST
    if let overridden = ProcessInfo.processInfo.environment["DEADBOLT_TEST_BOOT_UUID"] {
        if overridden == "none" {
            return nil
        }
        guard let uuid = UUID(uuidString: overridden) else {
            return nil
        }
        return withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }
    #endif
    var size = 0
    guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else {
        return nil
    }
    var buf = [CChar](repeating: 0, count: size)
    guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else {
        return nil
    }
    let raw = String(cString: buf).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let uuid = UUID(uuidString: raw) else {
        return nil
    }
    return withUnsafeBytes(of: uuid.uuid) { Data($0) }
}

/// Whether this user's graphical console session is active and not screen-locked.
/// Fails closed (false) in headless/SSH-only sessions or when locked.
private func isConsoleUnlocked() -> Bool {
    #if DEADBOLT_TEST
    if let overridden = ProcessInfo.processInfo.environment["DEADBOLT_TEST_CONSOLE_UNLOCKED"] {
        return overridden == "1"
    }
    #endif
    guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        return false
    }
    let onConsole = (dict["kCGSSessionOnConsoleKey"] as? Bool) ?? false
    let screenLocked = (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
    return onConsole && !screenLocked
}

/// Seconds since the last keyboard, mouse or trackpad event on this Mac.
private func systemIdleSeconds() -> UInt64 {
    let anyEvent = CGEventType(rawValue: UInt32.max)!
    let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyEvent)
    guard idle.isFinite, idle >= 0 else {
        return 0
    }
    return UInt64(idle)
}

private func runStatus() -> Never {
    let enclave = isEnclaveAvailable()
    let bio = enclave && currentBiometryState().hash != nil
    let consoleUnlocked = isConsoleUnlocked()
    var out = "enclave=\(enclave ? 1 : 0)\nbiometrics=\(bio ? 1 : 0)\nconsole_unlocked=\(consoleUnlocked ? 1 : 0)\n"
    if let bootUUID = currentBootUUID() {
        out += "boot_uuid=\(hexEncode(bootUUID))\n"
    }
    FileHandle.standardOutput.write(Data(out.utf8))
    exit(ExitCode.ok.rawValue)
}

/// Watches macOS sleep, screen lock/unlock, fast user switch, and HID idle time,
/// emitting one line per event to stdout and exiting once its parent dies.
private func runWatch() -> Never {
    let parent = getppid()
    let stdout = FileHandle.standardOutput
    func say(_ line: String) {
        stdout.write(Data((line + "\n").utf8))
    }

    var lastLocked = !isConsoleUnlocked()
    let workspaceCenter = NSWorkspace.shared.notificationCenter
    let distributedCenter = DistributedNotificationCenter.default()

    let _sleepObs = workspaceCenter.addObserver(
        forName: NSWorkspace.willSleepNotification,
        object: nil,
        queue: nil
    ) { _ in
        say("sleep")
    }
    let _resignObs = workspaceCenter.addObserver(
        forName: NSWorkspace.sessionDidResignActiveNotification,
        object: nil,
        queue: nil
    ) { _ in
        lastLocked = true
        say("lock")
    }
    let _lockObs = distributedCenter.addObserver(
        forName: Notification.Name("com.apple.screenIsLocked"),
        object: nil,
        queue: nil
    ) { _ in
        if !lastLocked && !isConsoleUnlocked() {
            lastLocked = true
            say("lock")
        }
    }
    let _unlockObs = distributedCenter.addObserver(
        forName: Notification.Name("com.apple.screenIsUnlocked"),
        object: nil,
        queue: nil
    ) { _ in
        if lastLocked && isConsoleUnlocked() {
            lastLocked = false
            say("unlock")
        }
    }

    let timer = Timer(timeInterval: 2.0, repeats: true) { _ in
        if getppid() != parent {
            exit(ExitCode.ok.rawValue)
        }
        let nowLocked = !isConsoleUnlocked()
        if nowLocked && !lastLocked {
            lastLocked = true
            say("lock")
        } else if !nowLocked && lastLocked {
            lastLocked = false
            say("unlock")
        }
        say("idle=\(systemIdleSeconds())")
    }
    RunLoop.current.add(timer, forMode: .default)
    say("ready")
    say(lastLocked ? "state=locked" : "state=unlocked")
    withExtendedLifetime((_sleepObs, _resignObs, _lockObs, _unlockObs, timer)) {
        RunLoop.current.run()
    }
    exit(ExitCode.ok.rawValue)
}

private func isValidGroupIdentifier(_ group: String) -> String? {
    guard group.utf8.count > 11, group.utf8.count <= 128 else {
        return nil
    }
    let bytes = Array(group.utf8)
    guard bytes[10] == UInt8(ascii: ".") else {
        return nil
    }
    let team = String(decoding: bytes[0 ..< 10], as: UTF8.self)
    let isTeam = team.utf8.allSatisfy { b in
        (UInt8(ascii: "0") ... UInt8(ascii: "9")).contains(b)
            || (UInt8(ascii: "A") ... UInt8(ascii: "Z")).contains(b)
            || (UInt8(ascii: "a") ... UInt8(ascii: "z")).contains(b)
    }
    guard isTeam else {
        return nil
    }
    let rest = bytes[11...]
    let ok = rest.allSatisfy { b in
        b > 0x20 && b < 0x7f && b != UInt8(ascii: "/")
    }
    return ok ? team : nil
}

private func staticCodeHasGroup(_ code: SecStaticCode, team: String, group: String, dynamic: Bool) -> Bool {
    var req: SecRequirement?
    let reqText = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
    guard SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess,
          let req
    else {
        return false
    }
    // Offline and captive networks must never stall Touch ID on a revocation
    // lookup: the anchor check is local, so no code check here may use the network.
    if dynamic {
        let dynCode = unsafeBitCast(code, to: SecCode.self)
        guard SecCodeCheckValidity(dynCode, .noNetworkAccess, req) == errSecSuccess else {
            return false
        }
    } else {
        let checkFlags = SecCSFlags(
            rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources
        ).union(.noNetworkAccess)
        guard SecStaticCodeCheckValidity(code, checkFlags, req) == errSecSuccess else {
            return false
        }
    }
    var flags = SecCSFlags(rawValue: kSecCSSigningInformation)
    if dynamic {
        flags.insert(SecCSFlags(rawValue: kSecCSDynamicInformation))
    }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, flags, &info) == errSecSuccess,
          let dict = info as? [String: Any],
          let signingTeam = dict[kSecCodeInfoTeamIdentifier as String] as? String,
          signingTeam == team,
          let entitlements = dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
          let groups = entitlements["com.apple.security.application-groups"] as? [String]
    else {
        return false
    }
    let wildcard = "\(team).*"
    return groups.contains(group) || groups.contains(wildcard)
}

/// Resolves the shared macOS App Group container via `containermanagerd`, only
/// after confirming that both this helper and `daemonPath` are signed by `team`
/// with `com.apple.security.application-groups` covering `group`. An unentitled
/// process never calls `containerURL`, which on macOS 15+ would raise a TCC
/// prompt.
private func runGroupContainer(group: String, daemonPath: String) -> Never {
    guard let team = isValidGroupIdentifier(group) else {
        fail(.invalidInput, "invalid App Group identifier: \(group)")
    }
    var me: SecCode?
    guard SecCodeCopySelf([], &me) == errSecSuccess,
          let me,
          staticCodeHasGroup(unsafeBitCast(me, to: SecStaticCode.self), team: team, group: group, dynamic: true)
    else {
        fail(.unavailable, "helper is not signed with App Group \(group)")
    }
    #if arch(arm64)
    let arch = 0x0100_000c
    #else
    let arch = 0x0100_0007
    #endif
    var daemonCode: SecStaticCode?
    let attrs = [kSecCodeAttributeArchitecture: NSNumber(value: arch)] as CFDictionary
    guard SecStaticCodeCreateWithPathAndAttributes(
        URL(fileURLWithPath: daemonPath) as CFURL, [], attrs, &daemonCode
    ) == errSecSuccess,
          let daemonCode,
          staticCodeHasGroup(daemonCode, team: team, group: group, dynamic: false)
    else {
        fail(.unavailable, "daemon is not signed with App Group \(group)")
    }
    guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group),
          !url.path.isEmpty
    else {
        fail(.unavailable, "App Group container \(group) is unavailable")
    }
    FileHandle.standardOutput.write(Data((url.path + "\n").utf8))
    exit(ExitCode.ok.rawValue)
}

private func runSeal(mode: SealMode, requireBiometry: Bool) -> Never {
    guard isEnclaveAvailable() else {
        fail(.unavailable, "Secure Enclave is not available on this Mac")
    }
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard input.count >= secretLen else {
        fail(.invalidInput, "expected at least \(secretLen) bytes on stdin, got \(input.count)")
    }
    let secret = input.prefix(secretLen)
    let externalAAD = Data(input.dropFirst(secretLen))

    let stateHash: Data
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    switch mode {
    case .biometry:
        if requireBiometry {
            guard let current = currentBiometryState().hash else {
                fail(.unavailable, "Touch ID is not enrolled on this Mac")
            }
            stateHash = current
            flags.insert(.biometryCurrentSet)
        } else {
            stateHash = currentBiometryState().hash ?? testFallbackStateHash
        }
    case .session:
        guard let bootUUID = currentBootUUID(), bootUUID.count == 16 else {
            fail(.unavailable, "Mac boot session UUID is unavailable")
        }
        stateHash = bootUUID
    }
    guard stateHash.count <= Int(UInt8.max) else {
        fail(.invalidInput, "stateHash too long (\(stateHash.count) bytes)")
    }
    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        flags,
        &acError
    ) else {
        let err = acError?.takeRetainedValue() as Error?
        fail(.unavailable, "SecAccessControlCreateWithFlags failed: \(String(describing: err))")
    }

    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let seKey: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: access,
            authenticationContext: ctx
        )
    } catch {
        fail(
            classifyError(error, nonInteractive: true),
            "Secure Enclave key generation failed: \(error)"
        )
    }

    let seBlob = seKey.dataRepresentation
    let sePubBytes = seKey.publicKey.x963Representation
    guard seBlob.count <= Int(UInt16.max) else {
        fail(.invalidInput, "Secure Enclave key blob too large (\(seBlob.count) bytes)")
    }

    do {
        let eph = P256.KeyAgreement.PrivateKey()
        let ephPub = eph.publicKey.x963Representation
        let shared = try eph.sharedSecretFromKeyAgreement(with: seKey.publicKey)
        let symKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: ephPub,
            sharedInfo: buildHKDFInfo(sePubKey: sePubBytes),
            outputByteCount: secretLen
        )
        let aad = buildAAD(
            stateHash: stateHash,
            seBlob: seBlob,
            ephPub: ephPub,
            externalAAD: externalAAD
        )
        let sealed = try AES.GCM.seal(secret, using: symKey, authenticating: aad)
        guard let combined = sealed.combined, combined.count == gcmBoxLen else {
            fail(.invalidInput, "unexpected AES-GCM combined length")
        }

        var out = Data(capacity: 1 + stateHash.count + 2 + seBlob.count + ephPubLen + gcmBoxLen)
        out.append(UInt8(stateHash.count))
        out.append(stateHash)
        appendU16LE(seBlob.count, to: &out)
        out.append(seBlob)
        out.append(ephPub)
        out.append(combined)
        FileHandle.standardOutput.write(out)
        exit(ExitCode.ok.rawValue)
    } catch {
        fail(classifyError(error, nonInteractive: true), "key agreement seal failed: \(error)")
    }
}

private func runUnseal(mode: SealMode, nonInteractive: Bool, requireBiometry: Bool, reason: String) -> Never {
    guard isEnclaveAvailable() else {
        fail(.unavailable, "Secure Enclave is not available on this Mac")
    }
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard input.count >= 3 else {
        fail(.invalidInput, "sealed input too short")
    }
    let aadLen = readU16LE(input, at: 0)
    guard input.count >= 2 + aadLen + 1 else {
        fail(.invalidInput, "sealed input truncated before stateHash")
    }
    let externalAAD = input.subdata(in: 2 ..< (2 + aadLen))
    let envStart = 2 + aadLen
    let stateHashLen = Int(input[input.startIndex + envStart])
    let seLenOffset = envStart + 1 + stateHashLen
    guard stateHashLen > 0, input.count >= seLenOffset + 2 else {
        fail(.invalidInput, "sealed input truncated before seLen")
    }
    let recordedStateHash = input.subdata(in: (envStart + 1) ..< seLenOffset)
    let seLen = readU16LE(input, at: seLenOffset)
    let seStart = seLenOffset + 2
    let expectedLen = seStart + seLen + ephPubLen + gcmBoxLen
    guard seLen > 0, input.count == expectedLen else {
        fail(.invalidInput, "sealed input length mismatch (got \(input.count), expected \(expectedLen))")
    }

    switch mode {
    case .biometry:
        if isBiometrySetChanged(recordedStateHash: recordedStateHash, requireBiometry: requireBiometry) {
            fail(.invalidated, "enrolled Touch ID fingerprints changed")
        }
    case .session:
        guard isConsoleUnlocked() else {
            fail(.unavailable, "Mac screen is locked")
        }
        guard recordedStateHash.count == 16,
              let currentBoot = currentBootUUID(),
              recordedStateHash == currentBoot
        else {
            fail(.invalidated, "Mac restarted since session unlock was enrolled")
        }
    }

    let seBlob = input.subdata(in: seStart ..< (seStart + seLen))
    let ephStart = seStart + seLen
    let ephPubBytes = input.subdata(in: ephStart ..< (ephStart + ephPubLen))
    let boxBytes = input.subdata(in: (ephStart + ephPubLen) ..< expectedLen)

    let ephPub: P256.KeyAgreement.PublicKey
    let box: AES.GCM.SealedBox
    do {
        ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephPubBytes)
        box = try AES.GCM.SealedBox(combined: boxBytes)
    } catch {
        fail(.invalidInput, "malformed public key or sealed box: \(error)")
    }

    let effectiveNonInteractive = nonInteractive || mode == .session
    let ctx = LAContext()
    ctx.localizedFallbackTitle = ""
    if effectiveNonInteractive {
        ctx.interactionNotAllowed = true
    } else if !reason.isEmpty {
        ctx.localizedReason = reason
    }

    let seKey: SecureEnclave.P256.KeyAgreement.PrivateKey
    let shared: SharedSecret
    do {
        seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: seBlob,
            authenticationContext: ctx
        )
        shared = try seKey.sharedSecretFromKeyAgreement(with: ephPub)
    } catch {
        if mode == .biometry
            && isBiometrySetChanged(recordedStateHash: recordedStateHash, requireBiometry: requireBiometry)
        {
            fail(.invalidated, "enrolled Touch ID fingerprints changed")
        }
        fail(
            classifyError(error, nonInteractive: effectiveNonInteractive),
            "Secure Enclave key agreement failed: \(error)"
        )
    }

    let sePubBytes = seKey.publicKey.x963Representation
    let symKey = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: ephPubBytes,
        sharedInfo: buildHKDFInfo(sePubKey: sePubBytes),
        outputByteCount: secretLen
    )
    let aad = buildAAD(
        stateHash: recordedStateHash,
        seBlob: seBlob,
        ephPub: ephPubBytes,
        externalAAD: externalAAD
    )
    do {
        let opened = try AES.GCM.open(box, using: symKey, authenticating: aad)
        guard opened.count == secretLen else {
            fail(.invalidInput, "unexpected plaintext length")
        }
        FileHandle.standardOutput.write(opened)
        exit(ExitCode.ok.rawValue)
    } catch {
        fail(.invalidInput, "AES-GCM open failed: \(error)")
    }
}

@main
private enum EnclaveHelper {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let cmd = args.first else {
            fail(.usage, "usage: deadbolt-enclave <status|watch|seal|unseal|group-container>")
        }

        switch cmd {
        case "status":
            guard args.count == 1 else {
                fail(.usage, "status takes no arguments")
            }
            runStatus()
        case "watch":
            guard args.count == 1 else {
                fail(.usage, "watch takes no arguments")
            }
            runWatch()
        case "seal":
            var mode: SealMode = .biometry
            var requireBiometry = true
            var i = 1
            while i < args.count {
                switch args[i] {
                case "--mode":
                    guard i + 1 < args.count, let parsed = SealMode(rawValue: args[i + 1]) else {
                        fail(.usage, "--mode requires biometry or session")
                    }
                    mode = parsed
                    i += 2
                default:
                    #if DEADBOLT_TEST
                    if args[i] == "--no-biometry" {
                        requireBiometry = false
                        i += 1
                        continue
                    }
                    #endif
                    fail(.usage, "unknown seal argument: \(args[i])")
                }
            }
            runSeal(mode: mode, requireBiometry: requireBiometry)
        case "group-container":
            guard args.count == 3 else {
                fail(.usage, "usage: deadbolt-enclave group-container <group-id> <daemon-exe>")
            }
            runGroupContainer(group: args[1], daemonPath: args[2])
        case "unseal":
            var mode: SealMode = .biometry
            var nonInteractive = false
            var requireBiometry = true
            var reason = "unlock your Deadbolt vaults"
            #if DEADBOLT_TEST
            var sleepMs = 0
            #endif
            var i = 1
            while i < args.count {
                switch args[i] {
                case "--mode":
                    guard i + 1 < args.count, let parsed = SealMode(rawValue: args[i + 1]) else {
                        fail(.usage, "--mode requires biometry or session")
                    }
                    mode = parsed
                    i += 2
                case "--non-interactive":
                    nonInteractive = true
                    i += 1
                case "--reason":
                    guard i + 1 < args.count else {
                        fail(.usage, "--reason requires an argument")
                    }
                    reason = args[i + 1]
                    i += 2
                default:
                    #if DEADBOLT_TEST
                    if args[i] == "--no-biometry" {
                        requireBiometry = false
                        i += 1
                        continue
                    }
                    if args[i] == "--sleep-ms" {
                        guard i + 1 < args.count, let ms = Int(args[i + 1]), ms >= 0 else {
                            fail(.usage, "--sleep-ms requires a non-negative integer")
                        }
                        sleepMs = ms
                        i += 2
                        continue
                    }
                    #endif
                    fail(.usage, "unknown argument: \(args[i])")
                }
            }
            #if DEADBOLT_TEST
            if sleepMs > 0 {
                Thread.sleep(forTimeInterval: Double(sleepMs) / 1000.0)
            }
            #endif
            runUnseal(
                mode: mode,
                nonInteractive: nonInteractive,
                requireBiometry: requireBiometry,
                reason: reason
            )
        default:
            fail(.usage, "unknown command: \(cmd)")
        }
    }
}
