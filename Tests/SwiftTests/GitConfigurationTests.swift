import Darwin
import Foundation
import SigningShared
import XCTest

final class GitSandbox {
    let directory: TestDirectory
    let root: URL
    let global: URL
    let helper: URL
    let bridge: URL
    var history: SigningHistory { SigningHistory(home: root, runtime: runtime) }
    var support: URL { root.appendingPathComponent("Library/Application Support/YubiKeyCodeSign") }
    var legacyProfile: URL { support.appendingPathComponent("git-session.config") }
    let runtime: URL
    let takeover: GitSigningConfiguration
    var env: [String: String]
    private var owner: Int32?

    init(useInstalledPath: Bool = false) throws {
        directory = try TestDirectory()
        root = directory.url
        global = root.appendingPathComponent(".gitconfig")
        runtime = root.appendingPathComponent("service")
        try FileManager.default.createDirectory(at: runtime, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let fixture = Bundle(for: GitConfigurationTests.self).bundleURL.deletingLastPathComponent().appendingPathComponent("RouterFixture")
        let bundle = root.appendingPathComponent("My \"Signing\" App.app/Contents")
        let bin = bundle.appendingPathComponent("MacOS")
        let resources = bundle.appendingPathComponent("Resources")
        for dir in [bin, resources] { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
        helper = bin.appendingPathComponent("git-ssh-sign")
        try FileManager.default.copyItem(at: fixture, to: helper)
        bridge = resources.appendingPathComponent("git-signing.inc")
        let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        try FileManager.default.copyItem(at: project.appendingPathComponent("Resources/git-signing.inc"), to: bridge)
        env = ["HOME": root.path, "GIT_CONFIG_GLOBAL": global.path, "GIT_CONFIG_NOSYSTEM": "1",
               "PATH": "/usr/bin:/bin", "ROUTER_TEST_RUNTIME": runtime.path,
               "GIT_AUTHOR_NAME": "Tester", "GIT_COMMITTER_NAME": "Tester",
               "GIT_AUTHOR_EMAIL": "test@example.org", "GIT_COMMITTER_EMAIL": "test@example.org"]
        takeover = GitSigningConfiguration(runtime: runtime, environment: env)
        if !useInstalledPath {
            try git(["config", "--file", bridge.path, "gpg.ssh.program", helper.path])
        }
    }

    @discardableResult
    func git(_ args: [String], in dir: URL? = nil, input: Data = Data()) throws -> String {
        try String(decoding: runCommand("/usr/bin/git", args, in: dir ?? root, env: env, input: input), as: UTF8.self)
            .trimmingCharacters(in: .newlines)
    }

    func activate() throws { try takeover.activate(helper: helper, holding: serviceLock()) }
    func withdraw() throws { try takeover.withdraw(holding: serviceLock()) }

    func serviceLock() throws -> Int32 {
        if let owner { return owner }
        let fd = try XCTUnwrap(takeover.acquireServiceLock())
        owner = fd
        return fd
    }

    func stopOwner() {
        if let owner { close(owner) }
        owner = nil
    }

    deinit { stopOwner() }
}

final class GitConfigurationTests: XCTestCase {
    func testBundledIncludeAndWrongInstallationPath() throws {
        let box = try GitSandbox(useInstalledPath: true)
        let config = ["config", "--file", box.bridge.path, "--no-includes"]
        XCTAssertEqual(try box.git(config + ["--name-only", "--list"]), "gpg.ssh.program")
        XCTAssertEqual(try box.git(config + ["gpg.ssh.program"]), "/Applications/YubiKeyCodeSign.app/Contents/MacOS/git-ssh-sign")
        XCTAssertThrowsError(try box.activate()) { XCTAssertTrue($0.localizedDescription.contains("/Applications/")) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.global.path))
    }

    func testStatusDoesNotReadPrivateSession() throws {
        let box = try GitSandbox()
        try box.git(["init", "-q"])
        try box.activate()
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.legacyProfile.path))
        // Git must not even parse a leftover session file.
        try Data("[invalid".utf8).write(to: box.legacyProfile)
        try box.git(["status", "--porcelain"])
        let origin = try box.git(["config", "--null", "--show-origin", "gpg.ssh.program"])
        XCTAssertEqual(origin, "file:\(box.bridge.path)\0\(box.helper.path)\0")
        try box.withdraw()
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.legacyProfile.path))
    }

    func testGlobalSessionAndRepositoryPrecedence() throws {
        let box = try GitSandbox()
        let work = box.root.appendingPathComponent("work")
        let own = box.root.appendingPathComponent("personal")
        try box.git(["init", "-q", work.path])
        try box.git(["init", "-q", own.path])
        let team = box.root.appendingPathComponent("team.inc")
        try box.git(["config", "--file", team.path, "gpg.format", "ssh"])
        try box.git(["config", "--file", team.path, "user.signingkey", "TEAM"])
        try box.git(["config", "--file", team.path, "gpg.ssh.program", "team-signer"])
        try box.git(["config", "--global", "include.path", "user-owned.inc"])
        try box.git(["config", "--global", "gpg.format", "openpgp"])
        try box.git(["config", "--global", "user.signingkey", "ORIGINAL"])
        try box.git(["config", "--global", "gpg.ssh.program", "global-signer"])
        try box.git(["config", "--global", "includeIf.gitdir:\(work.path)/.path", team.path])

        try box.activate()
        XCTAssertEqual(try box.git(["config", "gpg.format"], in: own), "openpgp")
        XCTAssertEqual(try box.git(["config", "user.signingkey"], in: own), "ORIGINAL")
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"], in: own), box.helper.path)
        XCTAssertEqual(try box.git(["config", "gpg.format"], in: work), "ssh")
        XCTAssertEqual(try box.git(["config", "user.signingkey"], in: work), "TEAM")
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"], in: work), "team-signer")
        try box.git(["config", "--local", "user.signingkey", "LOCAL"], in: own)
        try box.git(["config", "--local", "gpg.ssh.program", "local-signer"], in: own)
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"], in: own), "local-signer")
        XCTAssertEqual(try box.git(["config", "user.signingkey"], in: own), "LOCAL")

        try box.git(["config", "--global", "gpg.format", "x509"])
        try box.git(["config", "--global", "user.signingkey", "CHANGED"])
        try box.git(["config", "--global", "gpg.ssh.program", "updated-signer"])
        XCTAssertEqual(try box.git(["config", "gpg.format"], in: own), "x509")
        XCTAssertEqual(try box.git(["config", "user.signingkey"]), "CHANGED")
        try box.git(["config", "--global", "test.unrelated", "also changed"])
        try box.git(["config", "--global", "--add", "include.path", "added-by-user.inc"])
        try box.withdraw()
        try box.withdraw()
        XCTAssertEqual(try box.git(["config", "gpg.format"]), "x509")
        XCTAssertEqual(try box.git(["config", "user.signingkey"]), "CHANGED")
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), "updated-signer")
        XCTAssertEqual(try box.git(["config", "test.unrelated"]), "also changed")
        XCTAssertEqual(try box.git(["config", "--global", "--get-all", "include.path"]), "user-owned.inc\nadded-by-user.inc")
    }

    func testInterruptedCleanupAndMigration() throws {
        let box = try GitSandbox()
        try box.activate()
        XCTAssertThrowsError(try box.git(["config", "--get", "gpg.format"]))
        XCTAssertThrowsError(try box.git(["config", "--get", "user.signingkey"]))
        let lock = box.global.appendingPathExtension("lock")
        try Data("other git operation".utf8).write(to: lock)
        XCTAssertThrowsError(try box.withdraw())
        // The static include stays in effect until cleanup can take the Git lock.
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), box.helper.path)
        XCTAssertEqual(try String(contentsOf: lock, encoding: .utf8), "other git operation")
        try FileManager.default.removeItem(at: lock)
        // A kill in the middle of our own atomic update can also leave a lock.
        let journal = box.support.appendingPathComponent("git-include.json")
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: journal)) as? [String: Any])
        let transaction = try XCTUnwrap(fields["transaction"] as? String)
        let temp = box.root.appendingPathComponent(".yksign-" + transaction)
        try Data("partial update".utf8).write(to: temp)
        try FileManager.default.linkItem(at: temp, to: lock)
        box.stopOwner()
        XCTAssertTrue(try box.takeover.recoverIfAbandoned())
        XCTAssertFalse(try box.takeover.recoverIfAbandoned())
        XCTAssertFalse(FileManager.default.fileExists(atPath: lock.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: temp.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.global.path))
        XCTAssertThrowsError(try box.git(["config", "--global", "--get", "include.path"]))

        try box.git(["config", "--global", "gpg.ssh.program", box.helper.path])
        XCTAssertThrowsError(try box.activate()) { XCTAssertTrue($0.localizedDescription.contains("旧版")) }
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), box.helper.path)
    }

    func testExistingIncludeAndMovedBundle() throws {
        let box = try GitSandbox()
        try box.git(["config", "--global", "gpg.ssh.program", "original-signer"])
        try box.git(["config", "--global", "include.path", box.bridge.path])
        try box.activate()
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), box.helper.path)
        let moved = box.bridge.deletingLastPathComponent().appendingPathComponent("moved.inc")
        try FileManager.default.moveItem(at: box.bridge, to: moved)
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), "original-signer")
        try box.withdraw()
        // This reference belonged to the user before the App was enabled.
        XCTAssertEqual(try box.git(["config", "--global", "include.path"]), box.bridge.path)
    }

    func testXDGGlobalSymlinkAndLaterDefaults() throws {
        let box = try GitSandbox()
        box.env.removeValue(forKey: "GIT_CONFIG_GLOBAL")
        let xdg = box.root.appendingPathComponent("xdg")
        box.env["XDG_CONFIG_HOME"] = xdg.path
        let gitDir = xdg.appendingPathComponent("git")
        try FileManager.default.createDirectory(at: gitDir, withIntermediateDirectories: true)
        let dotfiles = box.root.appendingPathComponent("versioned-config")
        let original = "[includeIf \"gitdir:does-not-match/\"]\n\tpath = other\n[include]\n\tpath = defaults.inc\n"
        try Data("[gpg \"ssh\"]\n\tprogram = default-signer\n".utf8).write(to: gitDir.appendingPathComponent("defaults.inc"))
        try Data(original.utf8).write(to: dotfiles)
        let symlink = gitDir.appendingPathComponent("config")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: dotfiles)
        let config = GitSigningConfiguration(runtime: box.runtime, environment: box.env)
        let fd = try box.serviceLock()
        try config.activate(helper: box.helper, holding: fd)
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), box.helper.path)
        try config.withdraw(holding: fd)
        XCTAssertEqual(try box.git(["config", "gpg.ssh.program"]), "default-signer")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: symlink.path), dotfiles.path)
        XCTAssertEqual(try String(contentsOf: dotfiles, encoding: .utf8), original)
        XCTAssertFalse(FileManager.default.fileExists(atPath: box.global.path))
    }

    func testGitUsesSelectedFormatAndKeyAndRecoversAnOldProfile() throws {
        let box = try GitSandbox()
        let fm = FileManager.default
        try box.git(["init", "-q"])
        let pgp = box.root.appendingPathComponent("original-gpg")
        // A recording GPG endpoint makes backend and key selection observable.
        try Data("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/pgp.calls\"\nexit 1\n".utf8).write(to: pgp)
        XCTAssertEqual(chmod(pgp.path, 0o700), 0)
        try box.git(["config", "--global", "gpg.program", pgp.path])
        try box.git(["config", "--global", "user.signingkey", "PGP-A"])
        let tree = try box.git(["mktree"])
        let commit = ["commit-tree", "-S", tree, "-m", "test"]
        let calls = box.root.appendingPathComponent("pgp.calls")

        let agent = try box.directory.agent(box.runtime.appendingPathComponent("agent.sock"))
        let key = box.root.appendingPathComponent("hardware-key").path
        try runCommand("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key], in: box.root)
        try runCommand("/usr/bin/ssh-add", [key], in: box.root, env: agent)
        let keyData = try Data(contentsOf: URL(fileURLWithPath: key + ".pub"))
        let active = box.runtime.appendingPathComponent("active.pub")
        try keyData.write(to: active)
        let allowed = box.root.appendingPathComponent("allowed")
        try (Data("test@example.org ".utf8) + keyData).write(to: allowed)
        try box.git(["config", "gpg.ssh.allowedSignersFile", allowed.path])
        try box.activate()
        XCTAssertFalse(try box.takeover.recoverIfAbandoned())
        XCTAssertThrowsError(try box.git(commit))
        XCTAssertTrue(try String(contentsOf: calls, encoding: .utf8).contains("PGP-A"))
        try fm.removeItem(at: calls)

        let ssh = ["-c", "gpg.format=ssh", "-c", "user.signingkey=\(key).pub"]
        let oid = try box.git(ssh + commit)
        XCTAssertTrue(try box.git(["cat-file", "-p", oid]).contains("BEGIN SSH SIGNATURE"))
        try box.git(["verify-commit", oid])
        XCTAssertEqual(box.history.recent().last?.reason, .signed)
        XCTAssertFalse(fm.fileExists(atPath: calls.path))

        try box.git(["config", "--global", "user.signingkey", "PGP-B"])
        // Simulate an older bundle with a nested include that also selected the format and key.
        try box.git(["config", "--file", box.bridge.path, "--unset", "gpg.ssh.program"])
        try box.git(["config", "--file", box.bridge.path, "include.path", box.legacyProfile.path])
        try box.git(["config", "--file", box.legacyProfile.path, "gpg.ssh.program", box.helper.path])
        try box.git(["config", "--file", box.legacyProfile.path, "gpg.format", "ssh"])
        try box.git(["config", "--file", box.legacyProfile.path, "user.signingkey", active.path])
        box.stopOwner()
        // The first Git already selected SSH. Even a leftover working socket
        // may not sign after its owning service died.
        XCTAssertThrowsError(try box.git(commit)) { XCTAssertTrue($0.localizedDescription.contains("重新执行")) }
        XCTAssertFalse(fm.fileExists(atPath: calls.path))
        XCTAssertThrowsError(try box.git(commit))
        XCTAssertTrue(try String(contentsOf: calls, encoding: .utf8).contains("PGP-B"))
        XCTAssertThrowsError(try box.git(["config", "--global", "--get", "include.path"]))
    }

    func testFallbackUsesOriginalSSHProgramAndOriginalKey() throws {
        let box = try GitSandbox()
        let agent = try box.directory.agent(box.root.appendingPathComponent("normal.sock"))
        box.env.merge(agent) { _, new in new }
        let original = box.root.appendingPathComponent("normal-key").path
        try runCommand("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", original], in: box.root)
        try runCommand("/usr/bin/ssh-add", [original], in: box.root, env: agent)
        try box.git(["init", "-q"])
        let fallback = box.root.appendingPathComponent("fallback")
        try FileManager.default.copyItem(at: box.helper, to: fallback)
        try box.git(["config", "--global", "gpg.format", "ssh"])
        try box.git(["config", "--global", "gpg.ssh.program", fallback.path])
        let pub = try String(contentsOfFile: original + ".pub", encoding: .utf8).trimmingCharacters(in: .newlines)
        let allowed = box.root.appendingPathComponent("allowed")
        try Data(("tester " + pub + "\n").utf8).write(to: allowed)
        try box.git(["config", "gpg.ssh.allowedSignersFile", allowed.path])
        try box.git(["config", "--global", "user.signingkey", original + ".pub"])
        try box.activate()
        let tree = try box.git(["mktree"])
        // Git resolves each key before invoking the helper.
        for setting in ["~/normal-key.pub", "key::" + pub, "dynamic"] {
            if setting == "dynamic" {
                try box.git(["config", "--global", "--unset", "user.signingkey"])
                try box.git(["config", "--global", "gpg.ssh.defaultKeyCommand", "/usr/bin/ssh-add -L"])
                XCTAssertThrowsError(try box.git(["config", "--get", "user.signingkey"]))
            } else {
                try box.git(["config", "--global", "user.signingkey", setting])
                XCTAssertEqual(try box.git(["config", "user.signingkey"]), setting)
            }
            let oid = try box.git(["commit-tree", "-S", tree, "-m", setting])
            try box.git(["verify-commit", oid])
        }

        // Even an explicit request for active.pub belongs to Git.
        let selected = box.runtime.appendingPathComponent("active.pub")
        try Data(pub.utf8).write(to: selected)
        try box.git(["config", "--global", "user.signingkey", "unavailable.pub"])
        let oid = try box.git(["commit-tree", "-S" + selected.path, tree, "-m", "explicit key"])
        try box.git(["verify-commit", oid])
        let calls = try String(contentsOf: box.root.appendingPathComponent("fallback.calls"), encoding: .utf8)
        XCTAssertEqual(calls.components(separatedBy: .newlines).filter { !$0.isEmpty }.count, 4)
    }
}
