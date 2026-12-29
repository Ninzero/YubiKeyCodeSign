import Foundation
import SigningShared
import YubiKit

struct ReaderNotReady: LocalizedError {
    var errorDescription: String? { "正在等待读卡器。" }
}

struct DeviceMismatch: LocalizedError {
    var errorDescription: String? { "设备证书或序列号与配对记录不符。" }
}

struct PINUnavailable: LocalizedError {
    let remaining: Int
    var errorDescription: String? { remaining == 0 ? "PIV PIN 已锁定。" : "剩余 PIN 次数较少，请手动授权。" }
}

/// Only a metadata lookup identifies which slot a missing reference belongs to.
struct SlotError: LocalizedError {
    enum Problem { case missing, keyType, policy, unreadable, changed }
    let slot: PIV.Slot
    let problem: Problem

    static func reading(_ slot: PIV.Slot, status: Response.Status.Code?) -> Self {
        Self(slot: slot, problem: status == .referencedDataNotFound ? .missing : .unreadable)
    }

    var errorDescription: String? {
        let name = String(slot.rawValue, radix: 16, uppercase: true)
        switch problem {
        case .missing: return "未找到 \(name) 密钥"
        case .keyType: return "\(name) 密钥类型不支持"
        case .policy: return "\(name) 密钥策略不兼容"
        case .unreadable: return "无法读取 \(name)"
        case .changed: return "\(name) 公钥或策略已更改，请重新确认。"
        }
    }
}

/// Public information that can be retained while the reader is free.
struct CardIdentity: Sendable {
    let pairing: PairedDevice
    let reader: String
    let deviceType: String?
}

struct PIVCard: Sendable {
    let session: PIVSession
    let identity: CardIdentity

    @MainActor static func withCard<T>(trust: DeviceTrust, serial: UInt?, expected: CardIdentity? = nil,
                                       until deadline: ContinuousClock.Instant,
                                       checkAttachment: @escaping @MainActor () throws -> Void,
                                       perform: @MainActor (PIVCard) async throws -> T) async throws -> T {
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            try checkAttachment()
            var readers = CardConnection.readers
            guard serial != nil || readers.count <= 1 else { throw ServiceError("请暂时只保留目标读卡器。") }
            if let preferred = expected?.reader, let index = readers.firstIndex(of: preferred) {
                readers.swapAt(0, index)
            }
            var unavailable = false
            var identityError: Error?
            for (index, reader) in readers.enumerated() {
                try checkAttachment()
                let now = ContinuousClock.now
                let share = now.duration(to: deadline) / (readers.count - index)
                let connection: CardConnection
                do { connection = try await CardConnection(reader: reader, until: now.advanced(by: share), checkAttachment: checkAttachment) }
                catch .cancelled { throw CancellationError() }
                catch { unavailable = true; continue }
                defer { connection.close(error: nil) }
                try checkAttachment()
                let card: PIVCard
                do { card = try await identify(connection, reader: reader, trust: trust, serial: serial, expected: expected) }
                catch { identityError = error; continue }
                try Task.checkCancellation()
                try checkAttachment()
                // Once a card is selected, never replay a PIN or signature on another reader.
                return try await perform(card)
            }
            if let identityError, !unavailable { throw identityError }
            let next = ContinuousClock.now.advanced(by: .milliseconds(200))
            try await Task.sleep(until: min(deadline, next), clock: .continuous)
        }
        throw ReaderNotReady()
    }

    private static func identify(_ connection: CardConnection, reader: String, trust: DeviceTrust,
                                 serial: UInt?, expected: CardIdentity?) async throws -> PIVCard {
        // Discovery can switch applets. Read the display name once, before opening PIV.
        let deviceType = if let expected {
            expected.deviceType
        } else {
            try? await YubiKey(connection: connection).deviceName
        }
        let domain = try await SecurityDomainSession.makeSession(connection: connection)
        let refs = try await domain.getKeyInformation().keys.filter { $0.kid == .scp11b }
        guard refs.count == 1 else { throw ServiceError("未找到唯一的 SCP11b 设备凭据。") }
        let bundle = try await domain.getCertificateBundle(for: refs[0])
        let (key, fingerprint) = try trust.validate(bundle)
        if let expected, expected.pairing.certificate != fingerprint { throw DeviceMismatch() }
        let params = try SCP11KeyParams(keyRef: refs[0], pkSdEcka: key)
        let session = try await PIVSession.makeSession(connection: connection, scpKeyParams: params)
        let actual = try await session.getSerialNumber()
        let pairing = PairedDevice(serial: actual, certificate: fingerprint)
        if let expected, expected.pairing != pairing { throw DeviceMismatch() }
        guard serial == nil || serial == actual else { throw ServiceError("设备序列号与目标不符。") }
        return PIVCard(session: session, identity: CardIdentity(pairing: pairing, reader: reader, deviceType: deviceType))
    }

    func checkPINAttempts(minimum: Int) async throws {
        let remaining = try await session.getPinMetadata().retriesRemaining
        guard remaining >= minimum else { throw PINUnavailable(remaining: remaining) }
    }

    private func metadata(in slot: PIV.Slot) async throws -> PIV.SlotMetadata {
        try Task.checkCancellation()
        do { return try await session.getMetadata(in: slot) }
        catch {
            try Task.checkCancellation()
            switch error {
            // Never keep scanning a disconnected or unauthenticated device.
            case .connectionError, .scpError: throw error
            default: throw SlotError.reading(slot, status: error.responseStatus?.status)
            }
        }
    }

    /// The only card command used during discovery is GET METADATA.
    func inventory() async throws -> [SlotInfo] {
        var slots = [SlotInfo]()
        for slot in PIVSlot.allCases {
            slots.append(try await inspect(slot))
        }
        return slots
    }

    func inspect(_ slot: PIVSlot) async throws -> SlotInfo {
        do { return try await metadata(in: slot.reference).describe(slot) }
        catch let error as SlotError {
            return SlotInfo(slot: slot, problem: error.problem == .missing ? nil : error.localizedDescription)
        }
    }

    /// Re-read immediately before using a PIN or signing, even when another
    /// purpose has already authorized the same key on this attachment.
    func signingSlot(_ expected: KeyBinding) async throws -> PIVSigningSlot {
        let slot = try expected.slot.reference
        let info = try await metadata(in: slot)
        guard let key = SSHKey(info.publicKey) else { throw SlotError(slot: slot, problem: .keyType) }
        guard key.blob == expected.key, info.pin == expected.pin, info.touch == expected.touch else {
            throw SlotError(slot: slot, problem: .changed)
        }
        return PIVSigningSlot(session: session, slot: slot, type: info.keyType, key: key)
    }
}

private extension PIVSlot {
    var reference: PIV.Slot {
        get throws {
            guard let slot = PIV.Slot(rawValue: rawValue) else { throw ServiceError("未知的 PIV 槽位。") }
            return slot
        }
    }
}

private extension PIV.SlotMetadata {
    var pin: PINPolicy? {
        switch pinPolicy {
        case .never: .never
        case .once: .once
        case .always: .always
        default: nil
        }
    }

    var touch: TouchPolicy? {
        switch touchPolicy {
        case .never: .never
        case .always: .always
        case .cached: .cached
        default: nil
        }
    }

    func describe(_ slot: PIVSlot) -> SlotInfo {
        let blob = SSHKey.blob(for: publicKey)
        if let blob, let pin, let touch, let binding = KeyBinding(slot: slot, key: blob, pin: pin, touch: touch) {
            return SlotInfo(slot: slot, binding: binding, generated: generated)
        }
        // Do not infer defaults from a slot number. The effective policies
        // must be explicit, including when a key was moved or imported.
        let pinName = switch pinPolicy {
        case .matchAlways: "Match Always"
        case .matchOnce: "Match Once"
        default: pin?.rawValue ?? "未知"
        }
        let problem: String
        let algorithm: String?
        switch keyType {
        case .rsa(.bits1024):
            algorithm = "RSA-1024"
            problem = "RSA 密钥长度不足 2048 位"
        case .x25519:
            algorithm = "X25519"
            problem = "仅用于密钥协商"
        case .mlDSA:
            algorithm = "ML-DSA"
            problem = "暂不支持此签名算法"
        case .mlKEM:
            algorithm = "ML-KEM"
            problem = "仅用于密钥封装"
        default:
            algorithm = blob.flatMap { SSHKey(blob: $0)?.algorithm.title }
            if pinPolicy == .matchAlways || pinPolicy == .matchOnce {
                problem = "暂不支持生物识别策略"
            } else if pin == nil || touch == nil {
                problem = "无法确认 PIN 或触摸策略"
            } else {
                problem = "密钥类型不支持或公钥无效"
            }
        }
        return SlotInfo(slot: slot, algorithm: algorithm, generated: generated, problem: problem,
                        policy: "PIN \(pinName) · Touch \(touch?.rawValue ?? "未知")",
                        fingerprint: blob.map(LoginSettings.fingerprint))
    }
}

struct PIVSigningSlot: Sendable {
    fileprivate let session: PIVSession
    fileprivate let slot: PIV.Slot
    fileprivate let type: PIV.KeyType
    fileprivate let key: SSHKey

    /// No intervening card commands after VERIFY. SW 6982 can also mean
    /// touch timeout, so a rejected operation must never resubmit a PIN.
    func sign(_ message: Data, scheme: String) async throws -> Data {
        try Task.checkCancellation()
        guard key.supports(scheme: scheme) else { throw ServiceError("签名算法与密钥不匹配。") }
        let signature: Data
        do {
            switch type {
            case .ed25519:
                signature = try await session.sign(message, in: slot, keyType: .ed25519)
            case .ec(let curve):
                signature = try await session.sign(message, in: slot, keyType: .ec(curve),
                                                    using: .hash(curve == .secp256r1 ? .sha256 : .sha384))
            case .rsa(let size):
                signature = try await session.sign(message, in: slot, keyType: .rsa(size),
                                                    using: .pkcs1v15(scheme == "rsa-sha2-256" ? .sha256 : .sha512))
            default: throw SlotError(slot: slot, problem: .keyType)
            }
        } catch let error as PIVSessionError where error.responseStatus?.status == .securityConditionNotSatisfied {
            throw ServiceError("签名授权未完成或触摸超时。")
        }
        try Task.checkCancellation()
        guard SSHSignature.verify(signature, message: message, key: key, scheme: scheme) else {
            throw ServiceError("PIV 签名未通过验签。")
        }
        return signature
    }
}
