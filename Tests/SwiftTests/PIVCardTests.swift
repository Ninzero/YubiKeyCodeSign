import CryptoKit
import CryptoTokenKit
import Foundation
import Security
import SigningShared
import XCTest
import YubiKit
@testable import Service

private func tlv(_ tag: TKTLVTag, _ bytes: Data) -> Data {
    TKBERTLVRecord(tag: tag, value: bytes).data
}

/// Exercise the SDK's metadata parser and signature APDU formatting, with
/// independent public keys and signature fixtures instead of a USB reader.
private actor MetadataReader: SmartCardConnection {
    private let ok = Data([0x90, 0x00])
    private var responses: [PIVSlot: Data] = [:]
    private var lost: PIVSlot?
    private var signed: Data?
    private(set) var commands: [Data] = []

    init() {}
    static func makeConnection() async throws(SmartCardConnectionError) -> Self { Self() }
    func close(error: Error?) {}
    func waitUntilClosed() -> Error? { nil }

    func card() async throws -> PIVCard {
        let session = try await PIVSession.makeSession(connection: self)
        let identity = CardIdentity(pairing: PairedDevice(serial: 5, certificate: "test"), reader: "test", deviceType: nil)
        return PIVCard(session: session, identity: identity)
    }

    func install(_ bytes: Data, in slot: PIVSlot, type: PIV.KeyType = .ed25519,
                 pin: PIV.PinPolicy = .once, touch: PIV.TouchPolicy = .never, generated: Bool = true) {
        let key: Data
        switch type {
        case .rsa: key = bytes
        case .mlDSA: key = tlv(0x87, bytes)
        case .mlKEM: key = tlv(0x88, bytes)
        default: key = tlv(0x86, bytes)
        }
        responses[slot] = Data([1, 1, type.rawValue, 2, 2, pin.rawValue, touch.rawValue, 3, 1, generated ? 1 : 2])
            + tlv(4, key) + ok
    }

    func fail(_ slot: PIVSlot) { responses[slot] = Data([0x69, 0x82]) }
    func disconnect(at slot: PIVSlot) { lost = slot }
    func returnSignature(_ signature: Data) { signed = tlv(0x7c, tlv(0x82, signature)) + ok }

    func send(data: Data) throws(SmartCardConnectionError) -> Data {
        guard data.count >= 4 else { throw .connectionLost }
        switch data[1] {
        case 0xa4: return ok
        case 0xfd: return Data([5, 8, 0]) + ok
        case 0xf7:
            commands.append(data)
            if data[3] == 0x80 { return Data([5, 1, 0, 6, 2, 3, 3]) + ok }
            guard let slot = PIVSlot(rawValue: data[3]), slot != lost else { throw .connectionLost }
            return responses[slot] ?? Data([0x6a, 0x88])
        case 0x87:
            commands.append(data)
            return signed ?? Data([0x69, 0x82])
        default:
            XCTFail("Unexpected card command")
            throw .connectionLost
        }
    }
}

final class PIVCardTests: XCTestCase {
    func testInventoryOnlyReadsSigningSlotsAndDistinguishesMissingUnsupportedAndUnreadable() async throws {
        let reader = MetadataReader(), card = try await reader.card()
        let key = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        await reader.install(key, in: .authentication, generated: false)
        await reader.install(key, in: .keyManagement, type: .x25519)
        await reader.fail(.cardAuth)
        let weak = tlv(0x81, Data(repeating: 0xff, count: 128)) + tlv(0x82, Data([1, 0, 1]))
        await reader.install(weak, in: .retired1, type: .rsa(.bits1024))
        await reader.install(key, in: .retired2, pin: .matchOnce)
        await reader.install(key, in: .retired3, pin: .matchAlways)
        await reader.install(key, in: .retired4, pin: .defaultPolicy)
        await reader.install(key, in: .retired5, touch: .defaultPolicy)
        await reader.install(Data(count: MLDSA.ParameterSet.mlDSA44.publicKeyByteCount), in: .retired6, type: .mlDSA(.mlDSA44))
        await reader.install(Data(count: MLKEM.ParameterSet.mlKEM512.publicKeyByteCount), in: .retired7, type: .mlKEM(.mlKEM512))
        await reader.install(key, in: .retired20, pin: .always, touch: .cached)

        let list = try await card.inventory()
        let commands = await reader.commands
        let expected: [UInt8] = [0x9a, 0x9c, 0x9d, 0x9e] + Array(0x82...0x95)
        XCTAssertEqual(commands.map { $0[3] }, expected)
        XCTAssertTrue(commands.allSatisfy { $0[1] == 0xf7 })
        XCTAssertEqual(list.map { $0.slot.rawValue }, expected)
        XCTAssertEqual(list.compactMap(\.binding).map(\.slot), [.authentication, .retired20])
        XCTAssertEqual(list.first?.generated, false)
        XCTAssertEqual(list.last?.generated, true)
        XCTAssertTrue(list[1].empty)
        XCTAssertEqual(list[2].algorithm, "X25519")
        XCTAssertEqual(list[3].problem, "无法读取 9E")
        XCTAssertEqual(list[4].algorithm, "RSA-1024")
        XCTAssertNotNil(list[4].fingerprint)
        XCTAssertEqual(list[5].policy, "PIN Match Once · Touch Never")
        XCTAssertEqual(list[6].policy, "PIN Match Always · Touch Never")
        XCTAssertEqual(list[9].algorithm, "ML-DSA")
        XCTAssertEqual(list[10].algorithm, "ML-KEM")
        XCTAssertTrue(list[2...10].allSatisfy { !$0.empty && $0.binding == nil && $0.problem != nil })
    }

    func testBrokenConnectionStopsDiscovery() async throws {
        let reader = MetadataReader(), card = try await reader.card()
        await reader.disconnect(at: .signature)
        do {
            _ = try await card.inventory()
            XCTFail("Inventory must fail after disconnect")
        } catch PIVSessionError.connectionError {}
        let commands = await reader.commands
        XCTAssertEqual(commands.map { $0[3] }, [0x9a, 0x9c])
    }

    func testAllPolicyCombinationsAndRevalidateOnlyTheSelectedKey() async throws {
        let reader = MetadataReader(), card = try await reader.card()
        let key = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let pins: [(PIV.PinPolicy, PINPolicy)] = [(.never, .never), (.once, .once), (.always, .always)]
        let touches: [(PIV.TouchPolicy, TouchPolicy)] = [(.never, .never), (.cached, .cached), (.always, .always)]
        try await card.checkPINAttempts(minimum: 1)
        for (pin, expectedPIN) in pins {
            for (touch, expectedTouch) in touches {
                await reader.install(key, in: .signature, pin: pin, touch: touch)
                let info = try await card.inspect(.signature)
                let binding = try XCTUnwrap(info.binding)
                XCTAssertEqual(binding.pin, expectedPIN)
                XCTAssertEqual(binding.touch, expectedTouch)
                _ = try await card.signingSlot(binding)

                for change in 0..<3 {
                    let replacement = change == 0 ? Curve25519.Signing.PrivateKey().publicKey.rawRepresentation : key
                    let newPIN: PIV.PinPolicy = change == 1 ? (pin == .always ? .once : .always) : pin
                    let newTouch: PIV.TouchPolicy = change == 2 ? (touch == .always ? .never : .always) : touch
                    await reader.install(replacement, in: .signature, pin: newPIN, touch: newTouch)
                    do {
                        _ = try await card.signingSlot(binding)
                        XCTFail("Accepted a changed key or policy")
                    } catch let error as SlotError {
                        XCTAssertEqual(error.slot, .signature)
                        XCTAssertEqual(error.problem, .changed)
                    }
                }
            }
        }
        let commands = await reader.commands
        XCTAssertEqual(commands.map { $0[3] }, [0x80] + Array(repeating: 0x9c, count: 45))
    }

    func testRejectedSchemeTimeoutAndInvalidSignatureNeverTriggerPINOrRetry() async throws {
        let reader = MetadataReader(), card = try await reader.card()
        let key = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        await reader.install(key, in: .authentication, pin: .never, touch: .always)
        let info = try await card.inspect(.authentication)
        let selected = try await card.signingSlot(XCTUnwrap(info.binding))
        for (index, scheme) in ["rsa-sha2-256", "ssh-ed25519", "ssh-ed25519"].enumerated() {
            if index == 2 { await reader.returnSignature(Data(repeating: 0, count: 64)) }
            do {
                _ = try await selected.sign(Data([1]), scheme: scheme)
                XCTFail("Unexpected signature")
            } catch is ServiceError {}
        }
        let commands = await reader.commands
        XCTAssertEqual(commands.map { $0[1] }, [0xf7, 0xf7, 0x87, 0x87])
    }

    func testSixHardwareAlgorithmsUseTheExpectedSlotAndSignedBytes() async throws {
        let reader = MetadataReader(), card = try await reader.card()
        let message = Data("PIV test".utf8)
        func check(_ type: PIV.KeyType, _ key: Data, _ algorithm: KeyAlgorithm, _ signature: Data, _ challenge: Data,
                   scheme: String? = nil) async throws {
            await reader.install(key, in: .retired20, type: type, pin: .never)
            await reader.returnSignature(signature)
            let info = try await card.inspect(.retired20)
            let binding = try XCTUnwrap(info.binding)
            XCTAssertEqual(binding.algorithm, algorithm)
            let selected = try await card.signingSlot(binding)
            let result = try await selected.sign(message, scheme: scheme ?? algorithm.defaultScheme)
            XCTAssertEqual(result, signature)
            let commands = await reader.commands
            let command = try XCTUnwrap(commands.last)
            XCTAssertEqual(command.prefix(4), Data([0, 0x87, type.rawValue, 0x95]))
            let expected = tlv(0x7c, tlv(0x82, Data()) + tlv(0x81, challenge))
            XCTAssertEqual(command.dropFirst(command[4] == 0 ? 7 : 5), expected)
        }
        let ed = Curve25519.Signing.PrivateKey()
        try await check(.ed25519, ed.publicKey.rawRepresentation, .ed25519, ed.signature(for: message), message)
        let p256 = P256.Signing.PrivateKey(), p384 = P384.Signing.PrivateKey()
        try await check(.ec(.secp256r1), p256.publicKey.x963Representation, .p256,
                        p256.signature(for: message).derRepresentation, Data(SHA256.hash(data: message)))
        try await check(.ec(.secp384r1), p384.publicKey.x963Representation, .p384,
                        p384.signature(for: message).derRepresentation, Data(SHA384.hash(data: message)))

        let sizes: [(RSA.KeySize, KeyAlgorithm)] = [(.bits2048, .rsa2048), (.bits3072, .rsa3072), (.bits4096, .rsa4096)]
        for (size, algorithm) in sizes {
            let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: size.bitCount]
            let secret = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
            let pub = try XCTUnwrap(SecKeyCopyPublicKey(secret))
            let data = try XCTUnwrap(SecKeyCopyExternalRepresentation(secret, nil)) as Data
            let rsa = try XCTUnwrap(RSA.PrivateKey(pkcs1: data)).publicKey
            let key = tlv(0x81, rsa.n) + tlv(0x82, rsa.e)
            let sha256 = size == .bits2048
            let alg: SecKeyAlgorithm = sha256 ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512
            let signature = try XCTUnwrap(SecKeyCreateSignature(secret, alg, message as CFData, nil))
            let challenge = try XCTUnwrap(SecKeyCreateEncryptedData(pub, .rsaEncryptionRaw, signature, nil))
            try await check(.rsa(size), key, algorithm, signature as Data, challenge as Data,
                            scheme: sha256 ? "rsa-sha2-256" : "rsa-sha2-512")
        }
    }
}
