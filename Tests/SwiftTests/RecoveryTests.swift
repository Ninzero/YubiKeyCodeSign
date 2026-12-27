import Foundation
import SigningShared
import XCTest
@testable import Service

@MainActor
final class RecoveryTests: XCTestCase {
    func testRevokingAndGrantingOnceNeverRestartsAPausedUse() throws {
        let key = SSHWire.field(Data("ssh-ed25519".utf8)) + SSHWire.field(Data(repeating: 1, count: 32))
        let once = try XCTUnwrap(KeyBinding(slot: .authentication, key: key, pin: .once, touch: .never))
        let bindings = KeyBindings(git: once, login: once)
        let running = PINOnceUses(bindings: bindings, git: .paired(key), ssh: .paired(key))
        XCTAssertEqual(running.running, [.git, .login])
        let paused = PINOnceUses(bindings: bindings, git: .paused, ssh: .paired(key))
        XCTAssertEqual(paused.running, [.login])
        let cleared = PINOnceUses(bindings: bindings, git: .paused, ssh: .needsPIN)
        XCTAssertEqual(cleared.waiting, [.login])
        XCTAssertEqual(cleared.verificationTarget(requested: true), .login)
        let bothPaused = PINOnceUses(bindings: bindings, git: .paused, ssh: .paused)
        XCTAssertNil(bothPaused.verificationTarget(requested: false))
        XCTAssertNotNil(bothPaused.verificationTarget(requested: true))
        XCTAssertTrue(bothPaused.running.isEmpty)
        XCTAssertTrue(bothPaused.waiting.isEmpty)
    }

    func testOnlyOnceUsesParticipateInTheSharedGrant() throws {
        let key = SSHWire.field(Data("ssh-ed25519".utf8)) + SSHWire.field(Data(repeating: 1, count: 32))
        let once = try XCTUnwrap(KeyBinding(slot: .signature, key: key, pin: .once, touch: .never))
        for policy: PINPolicy in [.never, .always] {
            let other = try XCTUnwrap(KeyBinding(slot: .authentication, key: key, pin: policy, touch: .never))
            let bindings = KeyBindings(git: once, login: other)
            let active = PINOnceUses(bindings: bindings, git: .paired(key), ssh: .paired(key))
            XCTAssertEqual(active.running, [.git])
            let cleared = PINOnceUses(bindings: bindings, git: .needsPIN, ssh: .paired(key))
            XCTAssertEqual(cleared.waiting, [.git])
            let invalid = PINOnceUses(bindings: bindings, git: .keyError("密钥已更改"), ssh: .paused)
            XCTAssertNil(invalid.verificationTarget(requested: true))
        }
    }

    func testEachPINPolicyHasOnlyOneAllowedCredentialSource() async throws {
        var attempts: [String] = []
        for policy in [PINPolicy.never, .once, .always, .always, .never] {
            try await policy.authorize(check: { attempts.append("minimum \($0)") },
                                       cached: { attempts.append("cached") },
                                       entered: { attempts.append("fresh") })
        }
        XCTAssertEqual(attempts, ["minimum 2", "cached", "minimum 1", "fresh", "minimum 1", "fresh"])
    }

    func testAttemptLimitsCancellationAndRejectionNeverResubmit() async {
        for policy in [PINPolicy.once, .always] {
            for failBeforeVerification in [true, false] {
                var verifications = 0
                func reject() throws {
                    verifications += 1
                    throw PINVault.Rejected(remaining: 1)
                }
                do {
                    try await policy.authorize(check: { minimum in
                        XCTAssertEqual(minimum, policy == .once ? 2 : 1)
                        if failBeforeVerification { throw PINUnavailable(remaining: minimum - 1) }
                    }, cached: { try reject() }, entered: { try reject() })
                    XCTFail("An unauthorized PIN operation succeeded")
                } catch {
                    XCTAssertEqual(verifications, failBeforeVerification ? 0 : 1)
                }
            }
        }
    }

    func testOnlyAnExactLivePromptAcceptsOneReply() async throws {
        let gate = InteractionGate()
        let p = UserInteraction(purpose: .git, title: "签名", detail: "9A", sealingKey: Data([1]))
        let waiting = Task { try await gate.request(p) }
        while gate.current == nil { await Task.yield() }
        gate.submit(Data([3]), id: UUID())
        gate.cancel(id: UUID())
        gate.submit(Data(), id: p.id)
        gate.submit(Data(repeating: 42, count: 513), id: p.id)
        XCTAssertEqual(gate.current, p)
        gate.submit(Data([4]), id: p.id)
        gate.submit(Data([5]), id: p.id)
        let result = try await waiting.value
        XCTAssertEqual(result, Data([4]))
        XCTAssertNil(gate.current)
    }

    func testRevokedExpiredAndDisconnectedRequestsDiscardReplies() async {
        let gate = InteractionGate()
        for mode in 0..<3 {
            let p = UserInteraction(purpose: nil, title: "PIN", detail: "", sealingKey: Data([1]))
            let request = Task {
                try await gate.request(p, until: mode == 2 ? .now : .now.advanced(by: .seconds(5)))
            }
            if mode != 2 {
                while gate.current == nil { await Task.yield() }
                if mode == 0 { gate.cancel(id: p.id) } else { request.cancel() }
            }
            do { _ = try await request.value; XCTFail("Cancelled request returned a PIN") }
            catch { XCTAssertTrue(error is CancellationError) }
            gate.submit(Data([1]), id: p.id)
            XCTAssertNil(gate.current)
        }
    }

    func testLateReplyCannotBeatDelayedTimeout() async {
        let gate = InteractionGate()
        let prompt = UserInteraction(purpose: .git, title: "PIN", detail: "", sealingKey: Data([1]))
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(15))
        var submitted = false
        gate.changed = {
            guard gate.current?.id == prompt.id else { return }
            // Simulate a blocked main actor. The timeout task cannot run here.
            Thread.sleep(forTimeInterval: 0.025)
            submitted = true
            gate.submit(Data([1]), id: prompt.id)
        }
        defer { gate.changed = {} }
        do {
            _ = try await gate.request(prompt, until: deadline)
            XCTFail("An expired reply was accepted before the timer ran")
        } catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertTrue(submitted)
        XCTAssertNil(gate.current)
    }

    func testDisconnectDismissesTouchBeforeCardReturns() async {
        let gate = InteractionGate()
        let touch = UserInteraction(purpose: .git, title: "签名", detail: "9C")
        let (started, start) = AsyncStream<Void>.makeStream()
        let (pending, complete) = AsyncStream<Void>.makeStream()
        let request = Task {
            try await gate.touching(touch) {
                start.finish()
                // Wait like a card command that cannot be interrupted by cancellation.
                await Task.detached { for await _ in pending {} }.value
                return Data([1])
            }
        }
        for await _ in started {}
        XCTAssertEqual(gate.current, touch)
        request.cancel()
        let deadline = ContinuousClock.now.advanced(by: .seconds(1))
        while gate.current != nil && .now < deadline { await Task.yield() }
        XCTAssertNil(gate.current)
        complete.finish()
        do { _ = try await request.value; XCTFail("A disconnected client received a signature") }
        catch { XCTAssertTrue(error is CancellationError) }
    }

    func testCancelledTouchDiscardsLateCardResponse() async {
        let gate = InteractionGate()
        let touch = UserInteraction(purpose: .login, title: "登录", detail: "9C")
        do {
            _ = try await gate.touching(touch) {
                gate.cancel(id: touch.id)
                return Data([1])
            }
            XCTFail("A cancelled card response was accepted")
        } catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertNil(gate.current)
    }

    func testNonInteractiveUseDoesNotWaitForAPIN() async throws {
        let gate = InteractionGate()
        let p = UserInteraction(purpose: .git, title: "PIN", detail: "9A", sealingKey: Data([1]))
        let first = Task { try await gate.perform(interactive: true) { try await gate.request(p) } }
        while gate.current == nil { await Task.yield() }
        var secondEntered = false
        let second = Task { try await gate.perform(interactive: true) { secondEntered = true } }
        try await gate.perform(interactive: false) {
            XCTAssertFalse(secondEntered)
            XCTAssertEqual(gate.current?.id, p.id)
        }
        gate.submit(Data([1]), id: p.id)
        _ = try await first.value
        try await second.value
        XCTAssertTrue(secondEntered)
    }
}
