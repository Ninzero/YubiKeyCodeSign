@preconcurrency import CryptoTokenKit
import Foundation
import YubiKit

/// A bounded wait for either the service's turn or a CryptoTokenKit session.
/// A late grant returns false so its owner can immediately give it back.
@MainActor
final class CardAccessWait {
    typealias Outcome = Result<Void, SmartCardConnectionError>
    private let deadline: ContinuousClock.Instant
    private var continuation: CheckedContinuation<Outcome, Never>?

    init(until deadline: ContinuousClock.Instant) { self.deadline = deadline }

    func wait(start: () -> Void) async throws(SmartCardConnectionError) {
        guard !Task.isCancelled else { throw .cancelled }
        guard ContinuousClock.now < deadline else { throw .busy }
        let timer = Task {
            try await Task.sleep(until: deadline, clock: .continuous)
            finish(.failure(.busy))
        }
        defer { timer.cancel() }
        let result = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                self.continuation = continuation
                guard !Task.isCancelled else { finish(.failure(.cancelled)); return }
                guard ContinuousClock.now < deadline else { finish(.failure(.busy)); return }
                start()
            }
        } onCancel: {
            Task { @MainActor in self.finish(.failure(.cancelled)) }
        }
        try result.get()
    }

    @discardableResult func finish(_ result: Outcome) -> Bool {
        guard let continuation else { return false }
        self.continuation = nil
        let inTime = ContinuousClock.now < deadline
        continuation.resume(returning: inTime ? result : .failure(.busy))
        return inTime
    }
}

/// Serializes our own hardware operations. Each signature's deadline includes
/// time spent behind other clients as well as time waiting for another app.
@MainActor
final class CardAccessQueue {
    private(set) var busy = false
    private var waiters: [CardAccessWait] = []

    func tryAcquire() -> Bool {
        guard !busy else { return false }
        busy = true
        return true
    }

    func acquire(until deadline: ContinuousClock.Instant) async throws {
        let waiter = CardAccessWait(until: deadline)
        defer { waiters.removeAll { $0 === waiter } }
        do {
            try await waiter.wait {
                if busy { waiters.append(waiter) }
                else { busy = waiter.finish(.success(())) }
            }
        } catch .busy { throw ReaderNotReady() }
    }

    func release() {
        while !waiters.isEmpty {
            if waiters.removeFirst().finish(.success(())) { return }
        }
        busy = false
    }
}

/// YubiKit handles the PIV and SCP protocols. Its USB transport doesn't expose
/// TKSmartCard.isSensitive or a deadline for obtaining the exclusive session.
@MainActor
final class CardConnection: SmartCardConnection {
    static let acquisitionTimeout: Duration = .seconds(3)
    private static var pendingReaders = Set<String>()
    private let card: TKSmartCard
    private let checkAttachment: @MainActor () throws -> Void
    private var closed = false
    private var closeError: Error?
    private var closeWaiters = [CheckedContinuation<Error?, Never>]()
    private var validity: NSKeyValueObservation?

    static var readers: [String] {
        TKSmartCardSlotManager.default?.slotNames.filter { $0.localizedCaseInsensitiveContains("YubiKey") } ?? []
    }

    init(reader: String, until deadline: ContinuousClock.Instant,
         checkAttachment: @escaping @MainActor () throws -> Void = {}) async throws(SmartCardConnectionError) {
        guard let card = TKSmartCardSlotManager.default?.slotNamed(reader)?.makeSmartCard() else { throw .noDevicesFound }
        self.card = card
        self.checkAttachment = checkAttachment
        card.isSensitive = true
        try await Self.begin(reader: reader, until: deadline, start: { reply in
            card.beginSession { success, error in
                Task { @MainActor in reply(success, error) }
            }
        }, end: { card.endSession() })
        validity = card.observe(\.isValid, options: [.initial, .new]) { [weak self] card, _ in
            if !card.isValid { Task { @MainActor in self?.close(error: SmartCardConnectionError.connectionLost) } }
        }
    }

    // beginSession has no cancellation API. Keep at most one outstanding system
    // request per reader. If its caller has gone away, only balance endSession.
    static func begin(reader: String, until deadline: ContinuousClock.Instant,
                      start: (@escaping @MainActor @Sendable (Bool, Error?) -> Void) -> Void,
                      end: @escaping @MainActor () -> Void) async throws(SmartCardConnectionError) {
        let waiter = CardAccessWait(until: deadline)
        try await waiter.wait {
            guard pendingReaders.insert(reader).inserted else { waiter.finish(.failure(.busy)); return }
            start { success, error in
                pendingReaders.remove(reader)
                if success {
                    if !waiter.finish(.success(())) { end() }
                } else {
                    waiter.finish(.failure(.setupFailed("Could not start smart card session", error)))
                }
            }
        }
        if Task.isCancelled {
            end()
            throw .cancelled
        }
    }

    convenience init() async throws(SmartCardConnectionError) {
        guard let reader = Self.readers.first else { throw .noDevicesFound }
        try await self.init(reader: reader, until: .now.advanced(by: Self.acquisitionTimeout))
    }

    static func makeConnection() async throws(SmartCardConnectionError) -> CardConnection { try await CardConnection() }

    func send(data: Data) async throws(SmartCardConnectionError) -> Data {
        guard !Task.isCancelled else { throw .cancelled }
        guard !closed, card.isValid else { throw .connectionLost }
        do { try checkAttachment() }
        catch { throw .connectionLost }
        do { return try await card.transmit(data) }
        catch { throw .transmitFailed("USB smart card transmission failed", error) }
    }

    func close(error: Error?) {
        guard !closed else { return }
        closed = true
        closeError = error
        validity = nil
        card.endSession()
        for waiter in closeWaiters { waiter.resume(returning: error) }
        closeWaiters.removeAll()
    }

    func waitUntilClosed() async -> Error? {
        if closed { return closeError }
        return await withCheckedContinuation { closeWaiters.append($0) }
    }
}
