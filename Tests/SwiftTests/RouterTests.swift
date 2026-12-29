import CryptoKit
import Darwin
import Foundation
import SigningShared
import XCTest
@testable import Service

private struct CommandFailed: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

@discardableResult
func runCommand(_ program: String, _ arguments: [String], in directory: URL, env: [String: String] = [:],
                 input: Data = Data()) throws -> Data {
    let task = Process(), stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
    task.executableURL = URL(fileURLWithPath: program)
    task.arguments = arguments
    task.currentDirectoryURL = directory
    task.environment = ["PATH": "/usr/bin:/bin", "HOME": directory.path, "GIT_CONFIG_NOSYSTEM": "1",
                        "SSH_ASKPASS_REQUIRE": "never"].merging(env) { _, value in value }
    task.standardInput = stdin
    task.standardOutput = stdout
    task.standardError = stderr
    try task.run()
    if !input.isEmpty { try stdin.fileHandleForWriting.write(contentsOf: input) }
    try stdin.fileHandleForWriting.close()
    let output = stdout.fileHandleForReading.readDataToEndOfFile()
    let error = stderr.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw CommandFailed("\(program) failed: " + String(decoding: error, as: UTF8.self)) }
    return output
}

final class TestDirectory {
    let url = URL(fileURLWithPath: "/private/tmp/yks-" + UUID().uuidString, isDirectory: true)
    private var agents: [(Process, DispatchSemaphore)] = []
    init() throws { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) }
    deinit {
        // Async tests may tear down on a different thread from Process.run().
        // waitUntilExit can stall there after the child has already exited.
        for (agent, stopped) in agents where agent.isRunning {
            agent.terminate()
            _ = stopped.wait(timeout: .now() + 2)
        }
        try? FileManager.default.removeItem(at: url)
    }

    func agent(_ socket: URL) throws -> [String: String] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-agent")
        process.arguments = ["-D", "-a", socket.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let stopped = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in stopped.signal() }
        try process.run()
        agents.append((process, stopped))
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: socket.path) { return ["SSH_AUTH_SOCK": socket.path] }
            guard process.isRunning else { break }
            Thread.sleep(forTimeInterval: 0.02)
        }
        throw CommandFailed("Could not start isolated ssh-agent.")
    }
}

final class RouterTests: XCTestCase {
    func testRouterSigningVerificationFallbackAndDiagnostics() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let root = directory.url, fm = FileManager.default
        let hardware = root.appendingPathComponent("hardware")
        let store = SigningHistory(home: root, runtime: hardware)
        try fm.createDirectory(at: hardware, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let primary = try directory.agent(hardware.appendingPathComponent("agent.sock"))
        let secondary = try directory.agent(root.appendingPathComponent("secondary.sock"))
        for name in ["key", "other"] {
            let path = root.appendingPathComponent(name).path
            try runCommand("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", path], in: root)
            try runCommand("/usr/bin/ssh-add", [path], in: root, env: secondary)
            if name == "key" { try runCommand("/usr/bin/ssh-add", [path], in: root, env: primary) }
        }
        let key = root.appendingPathComponent("key.pub"), other = root.appendingPathComponent("other.pub")
        let active = hardware.appendingPathComponent("active.pub")
        try fm.copyItem(at: key, to: active)
        let binary = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("RouterFixture")
        let fallback = root.appendingPathComponent("fallback")
        try fm.copyItem(at: binary, to: fallback)
        let global = root.appendingPathComponent("gitconfig")
        let base = secondary.merging(["ROUTER_TEST_RUNTIME": hardware.path, "GIT_CONFIG_GLOBAL": global.path]) { _, new in new }
        try runCommand("/usr/bin/git", ["config", "--global", "gpg.format", "ssh"], in: root, env: base)
        try runCommand("/usr/bin/git", ["config", "--global", "gpg.ssh.program", fallback.path], in: root, env: base)
        func router(_ args: [String], input: Data = Data(), env: [String: String] = [:]) throws -> Data {
            try runCommand(binary.path, args, in: root, env: base.merging(env) { _, value in value }, input: input)
        }
        func diagnose(_ setting: String) throws -> String {
            let config = ["GIT_CONFIG_COUNT": "3", "GIT_CONFIG_KEY_0": "user.signingkey", "GIT_CONFIG_VALUE_0": setting,
                          "GIT_CONFIG_KEY_1": "gpg.ssh.program", "GIT_CONFIG_VALUE_1": binary.path,
                          "GIT_CONFIG_KEY_2": "gpg.format", "GIT_CONFIG_VALUE_2": "ssh"]
            return try String(decoding: router(["--diagnose"], env: config), as: UTF8.self)
        }
        let pub = try String(contentsOf: key, encoding: .utf8)
        let otherPub = try String(contentsOf: other, encoding: .utf8)
        let allowed = root.appendingPathComponent("allowed")
        try ("owner namespaces=\"git\" " + pub + "owner namespaces=\"git\" " + otherPub).write(to: allowed, atomically: true, encoding: .utf8)
        XCTAssertTrue(try diagnose(key.path).contains("预计使用 YubiKey"))
        XCTAssertTrue(try diagnose("key::" + pub).contains("预计使用 YubiKey"))
        let mismatch = try diagnose(otherPub)
        XCTAssertTrue(mismatch.contains("不匹配"))
        for path in [key, other] {
            let report = try runCommand("/usr/bin/ssh-keygen", ["-lf", path.path], in: root)
            let fingerprint = try XCTUnwrap(String(decoding: report, as: UTF8.self).split(separator: " ").dropFirst().first)
            XCTAssertTrue(mismatch.contains(fingerprint))
        }
        let calls = root.appendingPathComponent("fallback.calls")
        XCTAssertFalse(fm.fileExists(atPath: calls.path))
        XCTAssertTrue(store.recent().isEmpty)
        let message = Data([0, 1, 13]) + Data("signature payload".utf8)
        let payload = root.appendingPathComponent("payload"), signature = root.appendingPathComponent("payload.sig")
        try message.write(to: payload)
        func sign(_ path: URL) -> [String] { ["-Y", "sign", "-n", "git", "-f", path.path, "-U"] }
        func verify() throws { _ = try router(["-Y", "verify", "-n", "git", "-f", allowed.path, "-I", "owner", "-s", signature.path], input: message) }
        func lastReason() -> SigningReason? { store.recent().last?.reason }
        _ = try router(sign(key) + [payload.path])
        try verify()
        XCTAssertEqual(lastReason(), .signed)
        XCTAssertFalse(fm.fileExists(atPath: calls.path))
        try router(sign(other), input: message).write(to: signature)
        try verify()
        XCTAssertEqual(lastReason(), .keyMismatch)
        XCTAssertTrue(try String(decoding: router(["--recent"]), as: UTF8.self).contains("转交原 SSH 签名程序"))
        try runCommand("/usr/bin/ssh-add", ["-d", key.path], in: root, env: primary)
        try router(sign(key), input: message).write(to: signature)
        try verify()
        XCTAssertEqual(lastReason(), .agentRefused)
        try fm.removeItem(at: active)
        try fm.removeItem(at: signature)
        _ = try router(sign(key) + [payload.path])
        try verify()
        XCTAssertEqual(lastReason(), .noSession)
        // A UNIX socket inode without a listener is reported separately.
        try fm.copyItem(at: key, to: active)
        let socketPath = hardware.appendingPathComponent("agent.sock")
        try fm.removeItem(at: socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let raw = Array(socketPath.path.utf8) + [0]
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: raw) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        close(fd)
        XCTAssertEqual(result, 0)
        try router(sign(key), input: message).write(to: signature)
        try verify()
        XCTAssertEqual(lastReason(), .agentUnreachable)
        let handoffs = try String(contentsOf: calls, encoding: .utf8).components(separatedBy: .newlines).filter { !$0.isEmpty }
        XCTAssertEqual(handoffs, Array(repeating: secondary["SSH_AUTH_SOCK"]!, count: 4))
        XCTAssertFalse(fm.fileExists(atPath: hardware.appendingPathComponent("routes.json").path))
        let history = try String(contentsOf: store.directory.appendingPathComponent("git-history.json"), encoding: .utf8)
        XCTAssertFalse(history.contains(root.path))
        XCTAssertFalse(history.contains(pub.split(separator: " ")[1]))
    }

    func testOnlyIdentityProbeTimeoutMayFallBackAfterMatchingKey() async throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let root = directory.url
        let store = SigningHistory(home: root, runtime: root)
        let socket = root.appendingPathComponent("agent.sock")
        let secondary = try directory.agent(root.appendingPathComponent("secondary.sock"))
        let key = root.appendingPathComponent("active")
        try runCommand("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f", key.path], in: root)
        try runCommand("/usr/bin/ssh-add", [key.path], in: root, env: secondary)
        let file = key.appendingPathExtension("pub")
        let line = try String(contentsOf: file, encoding: .utf8)
        let identity = try XCTUnwrap(SSHKey(line: line))
        let binary = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("RouterFixture")
        let fallback = root.appendingPathComponent("fallback"), calls = root.appendingPathComponent("fallback.calls")
        try FileManager.default.copyItem(at: binary, to: fallback)
        let env = secondary.merging(["ROUTER_TEST_RUNTIME": root.path, "GIT_CONFIG_GLOBAL": root.appendingPathComponent("gitconfig").path]) { _, new in new }
        try runCommand("/usr/bin/git", ["config", "--global", "gpg.ssh.program", fallback.path], in: root, env: env)
        let message = Data("unsigned commit".utf8)
        func sign() throws -> Data {
            try runCommand(binary.path, ["-Y", "sign", "-n", "git", "-f", file.path, "-U"], in: root, env: env, input: message)
        }

        // A matching identity is not consent. Once the agent is asked to
        // sign, cancellation or refusal must never cause a second signature.
        @MainActor final class Attempts { var count = 0 }
        let attempts = Attempts()
        let refusing = try await SSHAgentServer(path: socket.path) { frame in
            switch SSHAgentProtocol.request(frame, key: identity.blob) {
            case .identities: return SSHAgentProtocol.identity(identity.blob)
            case .sign: attempts.count += 1
            case nil: XCTFail("Unexpected request")
            }
            return SSHAgentProtocol.failure
        }
        XCTAssertThrowsError(try sign())
        await refusing.stop()
        let count = await attempts.count
        XCTAssertEqual(count, 1)
        XCTAssertEqual(store.recent().last?.reason, .hardwareFailed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: calls.path))

        // A stalled identity probe alone can hand off the untouched input.
        let stalled = try await SSHAgentServer(path: socket.path) { frame in
            XCTAssertEqual(frame, Data([11]))
            try? await Task.sleep(for: .seconds(4))
            return SSHAgentProtocol.failure
        }
        let start = ContinuousClock.now
        let signature: Data
        do { signature = try sign() } catch { await stalled.stop(); throw error }
        await stalled.stop()
        XCTAssertLessThan(start.duration(to: .now), .seconds(3))
        XCTAssertEqual(store.recent().last?.reason, .agentUnreachable)
        XCTAssertEqual(try String(contentsOf: calls, encoding: .utf8), secondary["SSH_AUTH_SOCK"]! + "\n")
        let sig = root.appendingPathComponent("signature"), allowed = root.appendingPathComponent("allowed")
        try signature.write(to: sig)
        try Data(("owner " + line).utf8).write(to: allowed)
        try runCommand("/usr/bin/ssh-keygen", ["-Y", "verify", "-I", "owner", "-n", "git", "-f",
                                              allowed.path, "-s", sig.path], in: root, input: message)
    }

    func testConcurrentHistoryIsPrivateAndBounded() async throws {
        let directory = try TestDirectory()
        let root = directory.url
        let store = SigningHistory(home: root, runtime: root)
        for count in [12, 20] {
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<12 { group.addTask { store.record(.noSession, requested: nil, active: nil) } }
            }
            let events = store.recent()
            XCTAssertEqual(events.count, count)
            XCTAssertTrue(events.allSatisfy { $0.reason == .noSession })
            let attributes = try FileManager.default.attributesOfItem(atPath: store.directory.appendingPathComponent("git-history.json").path)
            XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o600)
        }
        withExtendedLifetime(directory) {}
    }

    func testNativeSocketWithSystemSSHKeygen() async throws {
        let directory = try TestDirectory(), key = Curve25519.Signing.PrivateKey()
        let root = directory.url, socket = root.appendingPathComponent("agent.sock")
        let blob = SSHAgentProtocol.field(SSHAgentProtocol.algorithm) + SSHAgentProtocol.field(key.publicKey.rawRepresentation)
        let publicKey = "ssh-ed25519 " + blob.base64EncodedString()
        let file = root.appendingPathComponent("key.pub")
        try Data(publicKey.utf8).write(to: file)
        let server = try await SSHAgentServer(path: socket.path) { frame in
            switch SSHAgentProtocol.request(frame, key: blob) {
            case .identities: return SSHAgentProtocol.identity(blob)
            case .sign(let message, let scheme): return SSHAgentProtocol.signed(try! key.signature(for: message), scheme: scheme)
            case nil: return SSHAgentProtocol.failure
            }
        }
        do {
            let message = Data("test commit".utf8)
            let signature = try runCommand("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "git", "-U", "-f", file.path],
                                    in: root, env: ["SSH_AUTH_SOCK": socket.path], input: message)
            let sig = root.appendingPathComponent("signature"), allowed = root.appendingPathComponent("allowed")
            try signature.write(to: sig)
            try Data(("owner " + publicKey + "\n").utf8).write(to: allowed)
            try runCommand("/usr/bin/ssh-keygen", ["-Y", "verify", "-I", "owner", "-n", "git", "-f", allowed.path, "-s", sig.path], in: root, input: message)
        } catch { await server.stop(); throw error }
        await server.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: socket.path))
        withExtendedLifetime(directory) {}
    }
}
