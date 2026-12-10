import XCTest
import YubiKit
@testable import Service

@MainActor
final class CardAccessTests: XCTestCase {
    private typealias Reply = @MainActor @Sendable (Bool, Error?) -> Void

    func testExpiredSystemRequestReleasesLateGrantAndAllowsAnotherSession() async throws {
        let reader = UUID().uuidString
        var reply: Reply?
        var releases = 0
        do {
            try await CardConnection.begin(reader: reader, until: .now.advanced(by: .milliseconds(50)),
                                           start: { reply = $0 }, end: { releases += 1 })
            XCTFail("The occupied reader should time out")
        } catch SmartCardConnectionError.busy {}
        XCTAssertEqual(releases, 0)

        do {
            try await CardConnection.begin(reader: reader, until: .now.advanced(by: .seconds(2)),
                start: { _ in XCTFail("A second system request was queued") }, end: { XCTFail("No grant to end") })
            XCTFail("The first system request is still pending")
        } catch SmartCardConnectionError.busy {}
        try XCTUnwrap(reply)(true, nil)
        XCTAssertEqual(releases, 1)

        try await CardConnection.begin(reader: reader, until: .now.advanced(by: .seconds(2)),
            start: { $0(true, nil) }, end: { XCTFail("A timely grant belongs to the caller") })
    }

    func testCancelledSystemRequestReturnsBeforeReaderAndClosesLateSession() async throws {
        let reader = UUID().uuidString
        let (start, signal) = AsyncStream<Void>.makeStream()
        var reply: Reply?
        var releases = 0
        let pending = Task {
            try await CardConnection.begin(reader: reader, until: .now.advanced(by: .seconds(5)), start: {
                reply = $0
                signal.finish()
            }, end: { releases += 1 })
        }
        for await _ in start {}
        pending.cancel()
        do { try await pending.value; XCTFail("Cancelled request acquired the reader") }
        catch SmartCardConnectionError.cancelled {}
        try XCTUnwrap(reply)(true, nil)
        XCTAssertEqual(releases, 1)
    }

    func testExpiredAndCancelledClientsLeaveTheHardwareQueueUsable() async throws {
        let queue = CardAccessQueue()
        XCTAssertTrue(queue.tryAcquire())
        do {
            try await queue.acquire(until: .now.advanced(by: .milliseconds(50)))
            XCTFail("A client waited past its deadline")
        } catch is ReaderNotReady {}
        let cancelled = Task { try await queue.acquire(until: .now.advanced(by: .seconds(2))) }
        cancelled.cancel()
        do { try await cancelled.value; XCTFail("Cancelled client acquired the reader") }
        catch SmartCardConnectionError.cancelled {}
        XCTAssertFalse(queue.tryAcquire())
        let next = Task { try await queue.acquire(until: .now.advanced(by: .seconds(2))) }
        await Task.yield()
        queue.release()
        try await next.value
        XCTAssertTrue(queue.busy)
        queue.release()
        XCTAssertFalse(queue.busy)
    }
}
