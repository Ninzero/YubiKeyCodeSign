import CryptoKit
import Foundation
import SigningShared
import YubiKit

struct ReaderNotReady: LocalizedError {
    var errorDescription: String? { "正在等待读卡器。" }
}

struct PINRequired: Error {}

struct DeviceMismatch: LocalizedError {
    var errorDescription: String? { "设备证书或序列号与配对记录不符。" }
}

struct PINUnavailable: LocalizedError {
    let remaining: Int
    var errorDescription: String? { remaining == 0 ? "PIV PIN 已锁定。" : "剩余 PIN 次数较少，请手动授权。" }
}

extension KeySlot {
    var piv: PIV.Slot { self == .git ? .cardAuth : .authentication }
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
        let name = slot == .authentication ? "9A" : "9E"
        switch problem {
        case .missing: return "未找到 \(name) 密钥"
        case .keyType: return "\(name) 密钥类型不支持"
        case .policy: return "\(name) 密钥策略不兼容"
        case .unreadable: return "无法读取 \(name)"
        case .changed: return "\(name) 公钥已更改，请重新配对。"
        }
    }
}

protocol SigningSlot: Sendable {
    func checkPINConditions(minimumAttempts: Int) async throws
    func sign(_ message: Data) async throws -> Data
}

/// Public information that can be retained while the reader is free.
struct CardIdentity: Sendable {
    let pairing: PairedDevice
    let reader: String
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
                do { card = try await identify(connection, reader: reader, trust: trust, serial: serial, expected: expected?.pairing) }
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
                                 serial: UInt?, expected: PairedDevice?) async throws -> PIVCard {
        let domain = try await SecurityDomainSession.makeSession(connection: connection)
        let refs = try await domain.getKeyInformation().keys.filter { $0.kid == .scp11b }
        guard refs.count == 1 else { throw ServiceError("未找到唯一的 SCP11b 设备凭据。") }
        let bundle = try await domain.getCertificateBundle(for: refs[0])
        let (key, fingerprint) = try trust.validate(bundle)
        if let expected, expected.certificate != fingerprint { throw DeviceMismatch() }
        let params = try SCP11KeyParams(keyRef: refs[0], pkSdEcka: key)
        let session = try await PIVSession.makeSession(connection: connection, scpKeyParams: params)
        let actual = try await session.getSerialNumber()
        let pairing = PairedDevice(serial: actual, certificate: fingerprint)
        guard expected == nil || expected == pairing else { throw DeviceMismatch() }
        guard serial == nil || serial == actual else { throw ServiceError("设备序列号与目标不符。") }
        return PIVCard(session: session, identity: CardIdentity(pairing: pairing, reader: reader))
    }

    func checkPINAttempts(minimum: Int) async throws {
        let remaining = try await session.getPinMetadata().retriesRemaining
        guard remaining >= minimum else { throw PINUnavailable(remaining: remaining) }
    }

    func signingSlot(_ purpose: KeySlot, expected: Data? = nil) async throws -> PIVSigningSlot {
        let slot = purpose.piv
        let info: PIV.SlotMetadata
        do { info = try await session.getMetadata(in: slot) }
        catch {
            try Task.checkCancellation()
            throw SlotError.reading(slot, status: error.responseStatus?.status)
        }
        guard case let .ed25519(key) = info.publicKey else { throw SlotError(slot: slot, problem: .keyType) }
        guard info.pinPolicy == .once, info.touchPolicy == .never else {
            throw SlotError(slot: slot, problem: .policy)
        }
        guard let result = try? Curve25519.Signing.PublicKey(rawRepresentation: key.keyData) else {
            throw SlotError(slot: slot, problem: .unreadable)
        }
        let selected = PIVSigningSlot(card: self, purpose: purpose, publicKey: result)
        guard expected == nil || selected.sshKey == expected else { throw SlotError(slot: slot, problem: .changed) }
        return selected
    }
}

struct PIVSigningSlot: SigningSlot {
    let card: PIVCard
    let purpose: KeySlot
    let publicKey: Curve25519.Signing.PublicKey

    var sshKey: Data { SSHAgentProtocol.ed25519(publicKey.rawRepresentation) }

    func checkPINConditions(minimumAttempts: Int) async throws {
        _ = try await card.signingSlot(purpose, expected: sshKey)
        try await card.checkPINAttempts(minimum: minimumAttempts)
    }

    func sign(_ message: Data) async throws -> Data {
        let signature: Data
        do { signature = try await card.session.sign(message, in: purpose.piv, keyType: .ed25519) }
        catch where error.responseStatus?.status == .securityConditionNotSatisfied { throw PINRequired() }
        guard publicKey.isValidSignature(signature, for: message) else { throw ServiceError("PIV 签名未通过验签。") }
        return signature
    }
}

extension SigningSlot {
    /// A newly authenticated channel may already permit signing. Only a PIV
    /// security-condition response permits one PIN verification on this channel.
    @MainActor func signAfterReset(_ message: Data, checkAttachment: () throws -> Void,
                                   verifyPIN: () async throws -> Void) async throws -> Data {
        try checkAttachment()
        do { return try await sign(message) }
        catch is PINRequired {
            try await checkPINConditions(minimumAttempts: 2)
            try checkAttachment()
            try await verifyPIN()
            try checkAttachment()
            return try await sign(message)
        }
    }
}
