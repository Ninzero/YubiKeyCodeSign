import CryptoKit
import Foundation
import SigningShared
import YubiKit

struct PairedDevice: Codable, Equatable {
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

protocol SigningSlot: Sendable {
    func checkPINConditions(minimumAttempts: Int) async throws
    func sign(_ message: Data) async throws -> Data
}

struct PIVCard: SigningSlot {
    let connection: USBSmartCardConnection
    let session: PIVSession
    let identity: PairedDevice
    let publicKey: Curve25519.Signing.PublicKey
    let sshKey: Data
    var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: sshKey)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    static func open(trust: DeviceTrust, serial: UInt?, expected: PairedDevice? = nil) async throws -> PIVCard {
        let readers = try await USBSmartCardConnection.availableDevices()
        guard !readers.isEmpty else { throw ReaderNotReady() }
        guard serial != nil || readers.count == 1 else { throw ServiceError("请暂时只保留目标读卡器。") }
        var lastError: Error = ReaderNotReady()
        for reader in readers {
            let connection: USBSmartCardConnection
            do { connection = try await USBSmartCardConnection(slot: reader) }
            catch { continue }
            do {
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
                let publicKey = try await slotKey(session)
                let blob = SSHAgentProtocol.field(SSHAgentProtocol.algorithm) + SSHAgentProtocol.field(publicKey.rawRepresentation)
                let identity = PairedDevice(serial: actual, certificate: fingerprint,
                                            publicKey: "ssh-ed25519 " + blob.base64EncodedString())
                guard expected == nil || expected == identity else { throw ServiceError("设备或 9E 公钥已更改，请重新配对。") }
                return PIVCard(connection: connection, session: session, identity: identity, publicKey: publicKey, sshKey: blob)
            } catch {
                await connection.close(error: nil)
                lastError = error
            }
        }
        throw lastError
    }

    static func slotKey(_ session: PIVSession) async throws -> Curve25519.Signing.PublicKey {
        let info = try await session.getMetadata(in: .cardAuth)
        guard case let .ed25519(key) = info.publicKey else { throw ServiceError("9E 需要 Ed25519 密钥。") }
        guard info.pinPolicy == .once, info.touchPolicy == .never else {
            throw ServiceError("9E 需要 PIN Once、Touch Never 策略。")
        }
        return try Curve25519.Signing.PublicKey(rawRepresentation: key.keyData)
    }

    func checkPINConditions(minimumAttempts: Int) async throws {
        let current = try await Self.slotKey(session)
        guard current.rawRepresentation == publicKey.rawRepresentation else { throw ServiceError("9E 公钥已更改。") }
        guard try await session.getPinMetadata().retriesRemaining >= minimumAttempts else {
            throw ServiceError(minimumAttempts == 1 ? "PIV PIN 已锁定。" : "剩余 PIN 次数较少，请手动授权。")
        }
    }

    func sign(_ message: Data) async throws -> Data {
        let signature: Data
        do { signature = try await session.sign(message, in: .cardAuth, keyType: .ed25519) }
        catch where error.responseStatus?.status == .securityConditionNotSatisfied { throw PINRequired() }
        guard publicKey.isValidSignature(signature, for: message) else { throw ServiceError("9E 签名未通过验签。") }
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
