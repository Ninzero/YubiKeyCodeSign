import Foundation
import XCTest
@testable import Service

private struct CardFailure: Error {}
private actor Slot: SigningSlot {
    enum Response { case success, needsPIN, failure }
    private var responses: [Response]
    private let remaining: Int
    private(set) var checkedMinimum: Int?

    init(_ responses: [Response], remaining: Int = 3) {
        self.responses = responses
        self.remaining = remaining
    }

    func sign(_ message: Data) throws -> Data {
        guard !responses.isEmpty else { XCTFail("Extra signing attempt"); throw CardFailure() }
        switch responses.removeFirst() {
        case .success: return message
        case .needsPIN: throw PINRequired()
        case .failure: throw CardFailure()
        }
    }

    func checkPINConditions(minimumAttempts: Int) throws {
        checkedMinimum = minimumAttempts
        guard remaining >= minimumAttempts else { throw CardFailure() }
    }
}

final class RecoveryTests: XCTestCase {
    @MainActor func testReauthorizationOnlyAfterCardRequestsPIN() async throws {
        let message = Data([42])
        let ready = Slot([.success])
        let immediate = try await ready.signAfterReset(message, checkAttachment: {}) { XCTFail("Unexpected PIN verification") }
        XCTAssertEqual(immediate, message)
        let reset = Slot([.needsPIN, .success])
        var verifications = 0
        let signature = try await reset.signAfterReset(message, checkAttachment: {}) { verifications += 1 }
        XCTAssertEqual(signature, message)
        XCTAssertEqual(verifications, 1)
        let minimum = await reset.checkedMinimum
        XCTAssertEqual(minimum, 2)
    }

    @MainActor func testLowRetriesAndRevokedAttachmentDoNotUsePIN() async {
        for (slot, revokeDuringCheck) in [(Slot([.needsPIN], remaining: 1), false),
                                         (Slot([.needsPIN]), true), (Slot([.failure]), false)] {
            var checks = 0
            do {
                _ = try await slot.signAfterReset(Data(), checkAttachment: {
                    checks += 1
                    if revokeDuringCheck && checks > 1 { throw CardFailure() }
                }) { XCTFail("Unexpected PIN verification") }
                XCTFail("Revoked or unavailable session signed")
            } catch {}
        }
    }

    @MainActor func testWrongPINAndRepeatedCardRefusalAreNeverRetried() async {
        for wrongPIN in [true, false] {
            let slot = Slot([.needsPIN, .needsPIN])
            var verifications = 0
            do {
                _ = try await slot.signAfterReset(Data(), checkAttachment: {}) {
                    verifications += 1
                    if wrongPIN { throw CardFailure() }
                }
                XCTFail("Refusing card signed")
            } catch {}
            XCTAssertEqual(verifications, 1)
        }
    }
}
