import CryptoKit
import Foundation
import SigningShared
import XCTest
import YubiKit
@testable import Service

/// Run the real YubiKit metadata parser against a card with zero or one key.
private actor MetadataReader: SmartCardConnection {
    private var key: (slot: UInt8, bytes: Data)?
    private(set) var references: [UInt8] = []

    init() {}
    static func makeConnection() async throws(SmartCardConnectionError) -> Self { Self() }
    func close(error: Error?) {}
    func waitUntilClosed() -> Error? { nil }

    func install(_ bytes: Data, in slot: PIV.Slot) { key = (slot.rawValue, bytes) }

    func send(data: Data) throws(SmartCardConnectionError) -> Data {
        guard data.count >= 4 else { throw .connectionLost }
        let success = Data([0x90, 0x00])
        switch data[1] {
        case 0xa4: return success // Select PIV
        case 0xfd: return Data([5, 8, 0]) + success
        case 0xf7:
            let reference = data[3]
            references.append(reference)
            if reference == 0x80 { return Data([5, 1, 0, 6, 2, 3, 3]) + success } // PIN retries
            guard let key, reference == key.slot else { return Data([0x6a, 0x88]) }
            // Ed25519, PIN Once, Touch Never, generated, public key.
            return Data([1, 1, 0xe0, 2, 2, PIV.PinPolicy.once.rawValue, PIV.TouchPolicy.never.rawValue,
                         3, 1, 1, 4, 34, 0x86, 32]) + key.bytes + success
        default:
            XCTFail("Unexpected card command")
            throw .connectionLost
        }
    }
}

final class PIVCardTests: XCTestCase {
    func testPINCheckIsIndependentAndSigningOnlyReadsTheSelectedSlot() async throws {
        for slot in [KeySlot.login, .git] {
            let reader = MetadataReader()
            let session = try await PIVSession.makeSession(connection: reader)
            let identity = CardIdentity(pairing: PairedDevice(serial: 5, certificate: "test"), reader: "test")
            let card = PIVCard(session: session, identity: identity)
            try await card.checkPINAttempts(minimum: 1)
            let before = await reader.references
            XCTAssertEqual(before, [0x80])

            let key = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
            await reader.install(key, in: slot.piv)
            let selected = try await card.signingSlot(slot, expected: SSHAgentProtocol.ed25519(key))
            try await selected.checkPINConditions(minimumAttempts: 2)
            let after = await reader.references
            XCTAssertEqual(after, [0x80, slot.piv.rawValue, slot.piv.rawValue, 0x80])

            await reader.install(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, in: slot.piv)
            do {
                try await selected.checkPINConditions(minimumAttempts: 2)
                XCTFail("A replaced key allowed PIN reuse")
            } catch let error as SlotError {
                XCTAssertEqual(error.slot, slot.piv)
                XCTAssertEqual(error.problem, .changed)
            }
            let final = await reader.references
            XCTAssertEqual(final, after + [slot.piv.rawValue])
        }
    }
}
