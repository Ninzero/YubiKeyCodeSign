import Foundation
import SigningShared

/// An application grant for a single USB attachment. PIV VERIFY is scoped
/// to a card session, which ends whenever the reader is released.
struct SealedPIN {
    let vault: PINVault
    let ciphertext: Data

    @MainActor func verify(on card: PIVCard) async throws {
        try await vault.verify(ciphertext, on: card)
    }
}

extension PINPolicy {
    /// A failed signature (including touch timeout) is never an invitation to
    /// submit a PIN. Only a user-entered PIN may consume the last retry.
    @MainActor func authorize(check: (Int) async throws -> Void,
                              cached: () async throws -> Void,
                              entered: () async throws -> Void) async throws {
        switch self {
        case .never: return
        case .once:
            try await check(2)
            try await cached()
        case .always:
            try await check(1)
            try await entered()
        }
    }
}

/// Serializes only interactions. Requests that do not need a person may still
/// use the reader while a PIN panel is waiting for input.
@MainActor
final class InteractionGate {
    private let queue = CardAccessQueue()
    private(set) var current: UserInteraction?
    private var response: CheckedContinuation<Data, any Error>?
    private var expires: ContinuousClock.Instant?
    private var timeout: Task<Void, Never>?
    var changed: () -> Void = {}

    func perform<T>(interactive: Bool, _ body: @MainActor () async throws -> T) async throws -> T {
        guard interactive else { return try await body() }
        try await queue.acquire(until: .now.advanced(by: .seconds(60)))
        defer { queue.release() }
        try Task.checkCancellation()
        return try await body()
    }

    func submit(_ sealed: Data, id: UUID) {
        guard current?.id == id, let response, !sealed.isEmpty, sealed.count <= 512 else { return }
        // A busy main actor may receive the reply before the timer runs.
        guard let expires, .now < expires else { cancel(id: id); return }
        clear()
        response.resume(returning: sealed)
    }

    func cancel(id: UUID) {
        guard current?.id == id else { return }
        let pending = response
        clear()
        pending?.resume(throwing: CancellationError())
    }

    private func clear() {
        timeout?.cancel()
        timeout = nil
        expires = nil
        current = nil
        response = nil
        changed()
    }

    func request(_ prompt: UserInteraction, until deadline: ContinuousClock.Instant = .now.advanced(by: .seconds(60))) async throws -> Data {
        guard current == nil, prompt.sealingKey != nil else { throw CancellationError() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard !Task.isCancelled, .now < deadline else { continuation.resume(throwing: CancellationError()); return }
                response = continuation
                expires = deadline
                current = prompt
                timeout = Task { [weak self] in
                    do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
                    self?.cancel(id: prompt.id)
                }
                changed()
            }
        } onCancel: {
            Task { @MainActor in self.cancel(id: prompt.id) }
        }
    }

    /// Touch is enforced and timed out by the key. Dismissing the UI while
    /// an APDU is in flight invalidates the result, even if the card signs.
    func touching(_ prompt: UserInteraction, sign: @MainActor () async throws -> Data) async throws -> Data {
        guard current == nil, prompt.sealingKey == nil else { throw CancellationError() }
        current = prompt
        changed()
        defer { if current?.id == prompt.id { clear() } }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let signature = try await sign()
            guard current?.id == prompt.id else { throw CancellationError() }
            try Task.checkCancellation()
            return signature
        } onCancel: {
            Task { @MainActor in self.cancel(id: prompt.id) }
        }
    }
}
