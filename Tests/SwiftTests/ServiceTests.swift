import CryptoKit
import Foundation
import SigningShared
import XCTest
import YubiKit
@testable import Service

final class ServiceTests: XCTestCase {
    func testGitSignatureNamespaceKeyAndFields() {
        let key = Data("test key".utf8)
        let field = SSHAgentProtocol.field
        func frame(namespace: String = "git", hash: String = "sha512", size: Int = 64, reserved: Data = Data(),
                   flags: Int = 0, suffix: Data = Data()) -> (Data, Data) {
            var message = Data("SSHSIG".utf8)
            for value in [Data(namespace.utf8), reserved, Data(hash.utf8), Data(repeating: 1, count: size)] {
                message += field(value)
            }
            return (Data([13]) + field(key) + field(message) + SSHAgentProtocol.length(flags) + suffix, message)
        }
        XCTAssertEqual(SSHAgentProtocol.request(Data([11]), key: key), .identities)
        for (packet, message) in [frame(), frame(hash: "sha256", size: 32)] {
            XCTAssertEqual(SSHAgentProtocol.request(packet, key: key), .sign(message))
            XCTAssertNil(SSHAgentProtocol.request(packet, key: Data()))
            XCTAssertNil(SSHAgentProtocol.request(packet.dropLast(), key: key))
        }
        for (packet, _) in [frame(namespace: "file"), frame(size: 32), frame(hash: "other"), frame(flags: 1),
                            frame(reserved: Data([1])), frame(suffix: Data([0]))] {
            XCTAssertNil(SSHAgentProtocol.request(packet, key: key))
        }
    }

    @MainActor func testUSBPairSelectionWithoutKeys() throws {
        let record = try JSONDecoder().decode(PairedDevice.self, from: Data(#"{"serial":1,"certificate":"test"}"#.utf8))
        XCTAssertEqual(KeySlot.git.piv, .cardAuth)
        XCTAssertEqual(KeySlot.login.piv, .authentication)
        XCTAssertEqual(USBMonitor.choose(in: [10: 1, 20: 2], pairedSerial: record.serial), 10)
        XCTAssertEqual(USBMonitor.choose(in: [10: 0, 20: 2], pairedSerial: 1), 10)
        XCTAssertNil(USBMonitor.choose(in: [10: 0, 20: 0], pairedSerial: 1))
        XCTAssertNil(USBMonitor.choose(in: [10: 1, 20: 1], pairedSerial: 1))
    }

    func testPinnedTrustRejectsMissingChainAndCAAsDevice() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let resources = root.appendingPathComponent("Resources")
        let trust = try DeviceTrust(resources: resources)
        XCTAssertThrowsError(try trust.validate([]))
        let pem = try String(contentsOf: resources.appendingPathComponent("yubico-intermediate.pem"), encoding: .utf8)
        let first = try XCTUnwrap(pem.components(separatedBy: "-----END CERTIFICATE-----").first)
        let der = try XCTUnwrap(Data(base64Encoded: first.replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: ""),
                                     options: .ignoreUnknownCharacters))
        XCTAssertThrowsError(try trust.validate([X509Cert(der: der)]))
    }
}
