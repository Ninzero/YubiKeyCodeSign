import CryptoKit
import Foundation
import SigningShared
import YubiKit

struct PairedDevice: Codable, Equatable, Sendable {
    let serial: UInt
    let certificate: String
    let publicKey: String

    // Compatible with pairing records from the original release.
    enum CodingKeys: String, CodingKey { case serial, certificate, publicKey = "public" }
}

struct ReaderNotReady: LocalizedError {
    var errorDescription: String? { "正在等待读卡器。" }
}

struct PINRequired: Error {}

/// Only a metadata lookup identifies which slot a missing reference belongs to.
struct SlotError: LocalizedError {
    enum Problem { case missing, keyType, policy, unreadable }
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
    let sshKey: Data
    let reader: String
    var fingerprint: String { LoginSettings.fingerprint(sshKey) }
}

struct PIVCard: SigningSlot {
    let session: PIVSession
    let identity: CardIdentity
    let publicKey: Curve25519.Signing.PublicKey
    private let slot: PIV.Slot

    var sshKey: Data { SSHAgentProtocol.ed25519(publicKey.rawRepresentation) }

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
        if let expected, expected.certificate != fingerprint { throw ServiceError("设备证书与配对记录不符。") }
        let params = try SCP11KeyParams(keyRef: refs[0], pkSdEcka: key)
        let session = try await PIVSession.makeSession(connection: connection, scpKeyParams: params)
        let actual = try await session.getSerialNumber()
        guard serial == nil || serial == actual else { throw ServiceError("设备序列号与目标不符。") }
        let publicKey = try await slotKey(session, .cardAuth)
        let blob = SSHAgentProtocol.ed25519(publicKey.rawRepresentation)
        let pairing = PairedDevice(serial: actual, certificate: fingerprint, publicKey: "ssh-ed25519 " + blob.base64EncodedString())
        guard expected == nil || expected == pairing else { throw ServiceError("设备或 9E 公钥已更改，请重新配对。") }
        return PIVCard(session: session, identity: CardIdentity(pairing: pairing, sshKey: blob, reader: reader),
                       publicKey: publicKey, slot: .cardAuth)
    }

    /// Only inspect 9A on an already authenticated device channel. The device's
    /// 9E pairing remains independent of this optional slot.
    func loginSlot(expected: Data? = nil) async throws -> PIVCard {
        let key = try await Self.slotKey(session, .authentication)
        let login = PIVCard(session: session, identity: identity, publicKey: key, slot: .authentication)
        guard login.sshKey != identity.sshKey else { throw ServiceError("9A 与 9E 必须使用不同的密钥。") }
        guard expected == nil || expected == login.sshKey else { throw ServiceError("9A 公钥已更改，请重新配对。") }
        return login
    }

    private static func slotKey(_ session: PIVSession, _ slot: PIV.Slot) async throws -> Curve25519.Signing.PublicKey {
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
        return result
    }

    func checkPINConditions(minimumAttempts: Int) async throws {
        let current = try await Self.slotKey(session, slot)
        guard current.rawRepresentation == publicKey.rawRepresentation else { throw ServiceError("PIV 公钥已更改。") }
        guard try await session.getPinMetadata().retriesRemaining >= minimumAttempts else {
            throw ServiceError(minimumAttempts == 1 ? "PIV PIN 已锁定。" : "剩余 PIN 次数较少，请手动授权。")
        }
    }

    func sign(_ message: Data) async throws -> Data {
        let signature: Data
        do { signature = try await session.sign(message, in: slot, keyType: .ed25519) }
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
