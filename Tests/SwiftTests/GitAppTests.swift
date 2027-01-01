import Foundation
import SigningShared
import XCTest
@testable import Menu
@testable import Service

final class GitAppTests: XCTestCase {
    private func makeClient(_ name: String, in box: GitSandbox, version: String = "1", id: String = "test.GitClient") throws -> URL {
        let app = box.root.appendingPathComponent(name + ".app")
        let contents = app.appendingPathComponent("Contents")
        let bin = contents.appendingPathComponent("MacOS")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: box.helper, to: bin.appendingPathComponent("GitClient"))
        let info = ["CFBundleExecutable": "GitClient", "CFBundleIdentifier": id,
                    "CFBundlePackageType": "APPL", "CFBundleVersion": version]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: contents.appendingPathComponent("Info.plist"))
        try runCommand("/usr/bin/codesign", ["--force", "--sign", "-", app.path], in: box.root)
        return app
    }

    func testPolicyPersistsAndRejectsInvalidEditsAndDamagedFiles() throws {
        let box = try GitSandbox()
        let file = box.support.appendingPathComponent("git-apps.json")
        var policy = try GitAppPolicy.load(from: file)
        XCTAssertFalse(policy.enabled)
        XCTAssertThrowsError(try policy.apply(.update(removing: [], adding: ["test.GitClient": box.helper.path]), to: file))
        let app = try makeClient("Test Client", in: box)
        let add = GitAppEdit.update(removing: [], adding: ["test.GitClient": app.path])
        try policy.apply(add, to: file)
        XCTAssertThrowsError(try policy.apply(add, to: file))
        XCTAssertEqual(policy.status(error: nil).apps, [.init(id: "test.GitClient", name: "Test Client")])
        try policy.apply(.enable(true), to: file)
        XCTAssertEqual(try GitAppPolicy.load(from: file), policy)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
        try policy.apply(.enable(false), to: file)
        XCTAssertEqual(try GitAppPolicy.load(from: file).rules.count, 1)
        try policy.apply(.update(removing: ["test.GitClient"], adding: [:]), to: file)
        XCTAssertEqual(try GitAppPolicy.load(from: file), GitAppPolicy())
        try Data("broken".utf8).write(to: file)
        XCTAssertThrowsError(try GitAppPolicy.load(from: file))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: box.support.path)
        XCTAssertThrowsError(try policy.apply(.enable(true), to: file))
        XCTAssertFalse(policy.enabled)
    }

    func testDraftSavesOnceAndARejectedBatchPreservesEveryRule() throws {
        let box = try GitSandbox()
        let file = box.support.appendingPathComponent("git-apps.json")
        let client = try makeClient("Git Client", in: box)
        let editor = try makeClient("Editor", in: box, id: "test.Editor")
        let replacement = try makeClient("New Client", in: box, version: "2")
        var policy = GitAppPolicy(enabled: true)
        var draft = GitAppDraft(apps: [])
        try draft.add([client])
        draft.remove("test.GitClient")
        XCTAssertNil(draft.edit)
        XCTAssertThrowsError(try draft.add([client, replacement]))
        XCTAssertTrue(draft.apps.isEmpty)
        try draft.add([client, editor])
        XCTAssertEqual(draft.apps.map(\.id), ["test.Editor", "test.GitClient"])
        XCTAssertTrue(policy.rules.isEmpty)
        try policy.apply(XCTUnwrap(draft.edit), to: file)
        let saved = try GitAppPolicy.load(from: file)
        XCTAssertEqual(saved, policy)
        XCTAssertTrue(saved.enabled)

        draft = GitAppDraft(apps: saved.status(error: nil).apps)
        draft.remove("test.GitClient")
        try draft.add([replacement])
        XCTAssertEqual(try GitAppPolicy.load(from: file), saved)
        let invalid = GitAppEdit.update(removing: ["test.GitClient"], adding: ["test.WrongID": replacement.path])
        XCTAssertThrowsError(try policy.apply(invalid, to: file))
        XCTAssertEqual(policy, saved)
        XCTAssertEqual(try GitAppPolicy.load(from: file), saved)
        try policy.apply(XCTUnwrap(draft.edit), to: file)
        XCTAssertEqual(policy.rules.first, saved.rules.first)
        XCTAssertNotEqual(policy.rules.last, saved.rules.last)
        XCTAssertEqual(policy.rules.last?.app.name, "New Client")
        XCTAssertEqual(try GitAppPolicy.load(from: file), policy)
    }

    func testApplicationRoutingThroughGitAndSystemSigner() async throws {
        let box = try GitSandbox()
        let child = try makeClient("Approved Client.app/Contents/Frameworks/Child", in: box)
        let client = try makeClient("Approved Client", in: box)
        let other = try makeClient("Same ID", in: box, version: "2")
        let orphan = try makeClient("Absent.app/Contents/Frameworks/Child", in: box)
        let file = box.support.appendingPathComponent("git-apps.json")
        let active = box.runtime.appendingPathComponent("active.pub")
        let allowed = box.root.appendingPathComponent("allowed")
        let signer = try TestSigner(.ed25519)
        try Data(signer.key.line.utf8).write(to: active)
        try Data(("tester namespaces=\"git\" " + signer.key.line + "\n").utf8).write(to: allowed)
        let fallback = box.root.appendingPathComponent("fallback")
        let calls = box.root.appendingPathComponent("fallback.calls")
        let secondary = box.root.appendingPathComponent("secondary.sock")
        try FileManager.default.copyItem(at: box.helper, to: fallback)
        box.env["TMPDIR"] = box.root.path
        box.env["SSH_AUTH_SOCK"] = secondary.path
        try box.git(["init", "--bare", "--template=", "-q"])
        try box.git(["config", "--global", "gpg.ssh.program", fallback.path])
        try box.git(["config", "gpg.format", "ssh"])
        try box.git(["config", "user.signingkey", active.path])
        try box.git(["config", "gpg.ssh.allowedSignersFile", allowed.path])
        try box.activate()
        let tree = try box.git(["mktree"])
        func commit(from app: URL, via: URL? = nil, reason: SigningReason, name: String?) throws {
            let launch = via.map { ["--launch", $0.appendingPathComponent("Contents/MacOS/GitClient").path] } ?? []
            let result = try runCommand(app.appendingPathComponent("Contents/MacOS/GitClient").path,
                                        launch + ["commit-tree", "-S", tree, "-m", "test"], in: box.root, env: box.env)
            let commit = String(decoding: result, as: UTF8.self).trimmingCharacters(in: .newlines)
            try box.git(["verify-commit", commit])
            let event = try XCTUnwrap(box.history.recent().last)
            XCTAssertEqual(event.reason, reason)
            XCTAssertEqual(event.application, name)
            let item = HistoryItem(git: event)
            XCTAssertEqual(item.title, name ?? reason.action)
            if reason == .appNotAllowed {
                XCTAssertEqual(item.reason, "来源应用不在白名单中")
            }
        }
        func diagnose() throws -> String {
            let result = try runCommand(client.appendingPathComponent("Contents/MacOS/GitClient").path,
                                        ["--launch", box.helper.path, "--diagnose"], in: box.root, env: box.env)
            return String(decoding: result, as: UTF8.self)
        }
        let original = try await SSHAgentServer(path: secondary.path) { frame in
            switch SSHAgentProtocol.request(frame, key: signer.key.blob) {
            case .identities: return SSHAgentProtocol.identity(signer.key.blob)
            case .sign(let message, let scheme):
                return SSHAgentProtocol.signed(try! signer.sign(message, scheme), scheme: scheme)
            case nil: return SSHAgentProtocol.failure
            }
        }
        var policy = GitAppPolicy(enabled: true)
        let socket = box.runtime.appendingPathComponent("agent.sock")
        @MainActor final class Attempts { var count = 0 }
        let attempts = Attempts()
        let server = try await GitAgent(path: socket.path, helper: box.helper, key: signer.key.blob,
                                        policy: policy, available: { true }) { message, scheme in
            attempts.count += 1
            return SSHAgentProtocol.signed(try! signer.sign(message, scheme), scheme: scheme)
        }
        do {
            XCTAssertTrue(try diagnose().contains("不在白名单"))
            XCTAssertTrue(box.history.recent().isEmpty)
            try commit(from: client, reason: .appNotAllowed, name: "Approved Client")
            try policy.apply(.update(removing: [], adding: ["test.GitClient": client.path]), to: file)
            await server.update(policy)
            let report = try diagnose()
            XCTAssertTrue(report.contains("Approved Client"))
            XCTAssertTrue(report.contains("预计使用 YubiKey"))
            try commit(from: client, reason: .signed, name: "Approved Client")
            try commit(from: client, via: child, reason: .signed, name: "Approved Client")
            try commit(from: client, via: other, reason: .appNotAllowed, name: "Same ID")
            try commit(from: other, reason: .appNotAllowed, name: "Same ID")
            try commit(from: orphan, reason: .unknownApp, name: nil)
            XCTAssertThrowsError(try runCommand("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "git", "-U", "-f", active.path],
                                                in: box.root, env: ["SSH_AUTH_SOCK": socket.path], input: Data("test".utf8)))
            try policy.apply(.update(removing: ["test.GitClient"], adding: [:]), to: file)
            await server.update(policy)
            try commit(from: client, reason: .appNotAllowed, name: "Approved Client")
            try policy.apply(.enable(false), to: file)
            await server.update(policy)
            try commit(from: client, reason: .signed, name: nil)
            let signed = await attempts.count
            XCTAssertEqual(signed, 3)
            XCTAssertEqual(try String(contentsOf: calls, encoding: .utf8), String(repeating: secondary.path + "\n", count: 5))
        } catch {
            await server.stop()
            await original.stop()
            throw error
        }
        await server.stop()
        await original.stop()
        try box.withdraw()
    }
}
