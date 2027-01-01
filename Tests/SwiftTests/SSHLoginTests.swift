import CryptoKit
import Darwin
import SigningShared
import XCTest
@testable import Service

private let field = SSHAgentProtocol.field

private struct LoginFixture {
    let login = Curve25519.Signing.PrivateKey()
    let server = Curve25519.Signing.PrivateKey()
    let session = Data(repeating: 42, count: 32)
    var key: Data { SSHAgentProtocol.ed25519(login.publicKey.rawRepresentation) }
    var host: Data { SSHAgentProtocol.ed25519(server.publicKey.rawRepresentation) }

    func binding(forward: Bool = false, invalid: Bool = false) throws -> Data {
        let signature = try server.signature(for: invalid ? Data([0]) : session)
        var frame = Data([27]) + field(Data("session-bind@openssh.com".utf8))
        frame += field(host) + field(session) + field(field(SSHAgentProtocol.algorithm) + field(signature))
        frame.append(forward ? 1 : 0)
        return frame
    }

    func message(sessionID: Data? = nil, serverKey: Data? = nil, user: String = "git",
                 service: String = "ssh-connection", signed: UInt8 = 1, identity: Data? = nil) -> Data {
        var data = field(sessionID ?? session) + Data([50])
        data += field(Data(user.utf8)) + field(Data(service.utf8))
        data += field(Data((serverKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com").utf8))
        data += Data([signed]) + field(SSHAgentProtocol.algorithm) + field(identity ?? key)
        if let serverKey { data += field(serverKey) }
        return data
    }

    func packet(_ message: Data, outerKey: Data? = nil, flags: Int = 0) -> Data {
        Data([13]) + field(outerKey ?? key) + field(message) + SSHAgentProtocol.length(flags)
    }
}

private extension SSHLoginProtocol.Action {
    var reply: Data? {
        if case .reply(let value) = self { return value }
        return nil
    }
}

final class SSHLoginTests: XCTestCase {
    func testOnlyDirectVerifiedSessionsCanAuthenticateWithTheirOwnKey() throws {
        let f = LoginFixture()
        var client = SSHLoginProtocol(key: f.key, originalHost: "github.com")
        let failure = SSHAgentProtocol.failure
        XCTAssertEqual(client.request(Data([11])).reply, SSHLoginProtocol.identity(f.key))
        XCTAssertEqual(client.request(f.packet(f.message())).reply, failure)
        XCTAssertEqual(try client.request(f.binding()).reply, Data([6]))
        for message in [f.message(), f.message(serverKey: f.host)] {
            let packet = f.packet(message)
            XCTAssertNil(SSHAgentProtocol.request(packet, key: f.key))
            guard case .sign(let auth) = client.request(packet) else { return XCTFail("Valid userauth rejected") }
            XCTAssertEqual(auth.message, message)
            XCTAssertEqual(auth.username, "git")
            XCTAssertEqual(auth.originalHost, "github.com")
            XCTAssertNil(auth.hostFingerprint)
            XCTAssertEqual(auth.prompt, "git@github.com")
        }
        var git = Data("SSHSIG".utf8)
        git += field(Data("git".utf8)) + field(Data()) + field(Data("sha256".utf8)) + field(f.session)
        XCTAssertEqual(SSHAgentProtocol.request(f.packet(git), key: f.key), .sign(git, scheme: "ssh-ed25519"))
        for data in [git, Data(), f.message(sessionID: f.key), f.message(user: ""), f.message(user: "git\n"),
                     f.message(service: "other"), f.message(signed: 0), f.message(serverKey: f.key),
                     f.message(identity: f.host), f.message() + Data([0]), f.message().dropLast()] {
            XCTAssertEqual(client.request(f.packet(data)).reply, failure)
        }
        for frame in [f.packet(f.message(), outerKey: f.host), f.packet(f.message(), flags: 1),
                      f.packet(f.message()) + Data([0]), Data([17]), Data([11, 1])] {
            XCTAssertEqual(client.request(frame).reply, failure)
        }
        XCTAssertEqual(try client.request(f.binding()).reply, Data([28]))
        XCTAssertEqual(client.request(f.packet(f.message())).reply, failure)
    }

    func testAllHostsIdentifiesTheVerifiedServerWithoutTrustingAnAlias() throws {
        let f = LoginFixture()
        var client = SSHLoginProtocol(key: f.key, originalHost: nil)
        XCTAssertEqual(client.request(f.packet(f.message())).reply, SSHAgentProtocol.failure)
        XCTAssertEqual(try client.request(f.binding()).reply, Data([6]))
        XCTAssertEqual(client.request(f.packet(f.message(serverKey: f.key))).reply, SSHAgentProtocol.failure)
        for message in [f.message(), f.message(serverKey: f.host)] {
            guard case .sign(let auth) = client.request(f.packet(message)) else { return XCTFail("Valid userauth rejected") }
            XCTAssertNil(auth.originalHost)
            XCTAssertEqual(auth.target, "git")
            XCTAssertEqual(auth.hostFingerprint, LoginSettings.fingerprint(f.host))
            XCTAssertTrue(auth.prompt.contains(LoginSettings.fingerprint(f.host)))
        }
        var forwarded = SSHLoginProtocol(key: f.key, originalHost: nil)
        XCTAssertEqual(try forwarded.request(f.binding(forward: true)).reply, Data([28]))
        XCTAssertEqual(forwarded.request(f.packet(f.message())).reply, SSHAgentProtocol.failure)
    }

    func testInvalidSessionProofsAndForwardingAreDenied() throws {
        let f = LoginFixture()
        for binding in try [f.binding(forward: true), f.binding(invalid: true), f.binding() + Data([0]), f.binding().dropLast()] {
            var client = SSHLoginProtocol(key: f.key, originalHost: "example")
            XCTAssertEqual(client.request(binding).reply, Data([28]))
            XCTAssertEqual(client.request(f.packet(f.message())).reply, SSHAgentProtocol.failure)
        }
    }

    @MainActor func testConfirmedBindingsCanShareKeysAndRequireFreshSelection() async throws {
        let f = LoginFixture(), temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("paired-device.json")
        let device = PairedDevice(serial: 5, certificate: "cert")
        let key = try XCTUnwrap(KeyBinding(slot: .retired9, key: f.key, pin: .always, touch: .cached))
        let item = SlotInfo(slot: key.slot, binding: key, generated: true)
        let inventory = SlotInventory(slots: [item])
        let original = KeyBindings(git: key)
        let shared = KeyBindings(git: key, login: key)
        try Pairing(device: device, bindings: original).save(to: file)
        var reads = 0
        try await inventory.confirm(shared, replacing: .init(), id: inventory.id) { slot in
            XCTAssertEqual(slot, key.slot)
            reads += 1
            return item
        }
        XCTAssertEqual(reads, 1)
        for (id, other) in [(UUID(), key),
                            (inventory.id, try XCTUnwrap(KeyBinding(slot: key.slot, key: f.host, pin: .always, touch: .cached))),
                            (inventory.id, try XCTUnwrap(KeyBinding(slot: key.slot, key: f.key, pin: .never, touch: .cached)))] {
            do {
                try await inventory.confirm(shared, replacing: original, id: id) { SlotInfo(slot: $0, binding: other) }
                XCTFail("An expired selection, changed key or changed policy was accepted")
            } catch is ServiceError {}
        }
        XCTAssertEqual(Pairing.load(from: file)?.bindings, original)
        try Pairing(device: device, bindings: shared).save(to: file)
        XCTAssertEqual(Pairing.load(from: file)?.bindings, shared)
        try await inventory.confirm(original, replacing: shared, id: inventory.id) { _ in
            XCTFail("Unbinding should not require the other slot to be readable")
            throw CancellationError()
        }
        try Pairing(device: device, bindings: original).save(to: file)
        XCTAssertEqual(Pairing.load(from: file)?.bindings, original)
    }

    func testInvalidationUsesTheFullConfirmedBinding() throws {
        let f = LoginFixture()
        let old = try XCTUnwrap(KeyBinding(slot: .signature, key: f.key, pin: .once, touch: .never))
        var pair = KeyBindings(git: old, login: old)
        XCTAssertEqual(pair.purposes(using: old), [.git, .login])
        for replacement in [
            KeyBinding(slot: .signature, key: f.host, pin: .once, touch: .never),
            KeyBinding(slot: .signature, key: f.key, pin: .always, touch: .never),
            KeyBinding(slot: .signature, key: f.key, pin: .once, touch: .always),
            KeyBinding(slot: .retired1, key: f.key, pin: .once, touch: .never)
        ] {
            pair.git = try XCTUnwrap(replacement)
            XCTAssertEqual(pair.purposes(using: old), [.login])
        }
    }

    func testPreviousFormatOnlyMigratesExplicitEd25519Bindings() throws {
        let f = LoginFixture(), temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("paired-device.json")
        struct Previous: Encodable { let device: PairedDevice; let git: Data?; let login: Data? }
        let device = PairedDevice(serial: 3, certificate: "device")
        for (git, login) in [(f.key, f.host), (nil, f.host), (f.key, nil), (nil, nil)] as [(Data?, Data?)] {
            try JSONEncoder().encode(Previous(device: device, git: git, login: login)).write(to: file)
            let migrated = try XCTUnwrap(Pairing.load(from: file))
            XCTAssertEqual(migrated.device, device)
            XCTAssertEqual(migrated.bindings.git, git.flatMap { KeyBinding(slot: .cardAuth, key: $0, pin: .once, touch: .never) })
            XCTAssertEqual(migrated.bindings.login, login.flatMap { KeyBinding(slot: .authentication, key: $0, pin: .once, touch: .never) })
        }
        try JSONEncoder().encode(Previous(device: device, git: f.key, login: f.key)).write(to: file)
        XCTAssertNil(Pairing.load(from: file))
    }

    func testLegacyRecordsOnlyImportMatchingDeviceAndKeepSSHAcrossGitRotation() throws {
        let f = LoginFixture(), temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("paired-device.json")
        let login = temp.url.appendingPathComponent("paired-login.json")
        let old = #"{"serial":5,"certificate":"cert","public":"ssh-ed25519 \#(f.host.base64EncodedString())"}"#
        try Data(old.utf8).write(to: file)
        XCTAssertEqual(Pairing.load(from: file)?.bindings.git?.key, f.host)
        XCTAssertNil(Pairing.load(from: file)?.bindings.login?.key)
        for device in [old.replacingOccurrences(of: ":5,", with: ":6,"),
                       old.replacingOccurrences(of: #""cert""#, with: #""other""#), old] {
            let record = #"{"device":\#(device),"key":"\#(f.key.base64EncodedString())"}"#
            try Data(record.utf8).write(to: login)
            XCTAssertEqual(Pairing.load(from: file)?.bindings.login?.key, device == old ? f.key : nil)
        }
        let migrated = try XCTUnwrap(Pairing.load(from: file))
        let replacement = LoginFixture().host
        var changed = migrated.bindings
        changed.git = KeyBinding(slot: .retired20, key: replacement, pin: .never, touch: .always)
        try Pairing(device: migrated.device, bindings: changed).save(to: file)
        XCTAssertEqual(Pairing.load(from: file)?.bindings.login?.key, f.key)
        XCTAssertEqual(Pairing.load(from: file)?.bindings.git?.key, replacement)
        try Pairing(device: PairedDevice(serial: 6, certificate: "new")).save(to: file)
        XCTAssertNil(Pairing.load(from: file)?.bindings.git?.key)
        XCTAssertNil(Pairing.load(from: file)?.bindings.login?.key)
    }

    func testPreferencesCannotInstallHostsAndLargestEditFitsControlChannel() throws {
        let settings = LoginSettings()
        XCTAssertFalse(settings.enabled)
        XCTAssertTrue(settings.allowLocked)
        let fp = LoginSettings.fingerprint(LoginFixture().host)
        let old = Data(#"{"enabled":false,"allowLocked":false,"scope":"all","hostFingerprints":["\#(fp)"]}"#.utf8)
        let decoded = try JSONDecoder().decode(LoginSettings.self, from: old)
        XCTAssertFalse(decoded.enabled)
        XCTAssertFalse(decoded.allowLocked)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(decoded), as: UTF8.self).contains("hostFingerprints"))
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(decoded), as: UTF8.self).contains("scope"))

        let entries = (0..<LoginHostList.limit).map { "\(String(repeating: "a", count: 253))\(String(format: "%02d", $0))" }
        let hosts = try LoginHostList(entries.joined(separator: "\n"))
        let edit = LoginHostEdit(session: UUID(), text: hosts.text, scope: .all)
        let command = Control(.setLoginHosts, token: UUID().uuidString, loginHostEdit: edit)
        let data = try JSONEncoder().encode(command)
        XCTAssertLessThan(data.count, Control.maxFrame)
        XCTAssertEqual(try JSONDecoder().decode(Control.self, from: data).loginHostEdit, edit)
        XCTAssertThrowsError(try LoginHostList(hosts.text + "\nextra"))
    }

    func testHostListOnlyAcceptsExactNames() throws {
        let key = LoginSettings.fingerprint(LoginFixture().key)
        for invalid in ["*", "*.example", "foo%h", "host;bad", "example.com\nForwardAgent=yes", "!bad", "a,b",
                        "hi/there", "foo bar", "host\"", "foo#bar", String(repeating: "a", count: 256),
                        "foo\nFOO", "foo \(key)", "SHA256:abc", key, "git@github.com", "https://github.com"] {
            XCTAssertThrowsError(try LoginHostList(invalid))
        }
        XCTAssertEqual(try LoginHostList("  \n").snippet(fingerprint: key), "")
        XCTAssertThrowsError(try LoginHostList("*", scope: .all))
        let list = try LoginHostList("  Foo\t\nBar\n\nGitHub.COM ")
        XCTAssertEqual(list.text, "bar\nfoo\ngithub.com")
        XCTAssertEqual(try LoginHostList(list.text), list)
        XCTAssertNotEqual(list.routes[0].id, list.routes[1].id)
        XCTAssertThrowsError(try list.snippet(fingerprint: "x && false"))
        XCTAssertEqual(try list.snippet(fingerprint: key).components(separatedBy: "Match originalhost foo ").count, 2)
    }

    @MainActor func testLegacySignedHostsAreOnlyADraftUntilUnlockedSave() async throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("ssh-login.conf")
        // Include the mistaken client fingerprint and two old pins for the same alias.
        let entries = [LoginSettings.fingerprint(f.key), LoginSettings.fingerprint(f.host)].sorted()
            .map { "github.com \($0)" }
        let payload = Data("YubiKeyCodeSign SSH server allowlist v1\0".utf8)
            + Data(SHA256.hash(data: Data(entries.joined(separator: "\n").utf8)))
        let signature = try f.login.signature(for: payload).base64EncodedString()
        let old = "# YubiKeyCodeSign SSH v1 \(signature)\n" + entries.map { "# " + $0 }.joined(separator: "\n")
            + "\n\n# Old directives are never activated\n"
        try Data(old.utf8).write(to: file)
        let names = try LoginHostList("github.com")
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .pendingConfirmation(names))
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), old)
        XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.host))
        try Data(old.replacingOccurrences(of: "github.com", with: "other.invalid").utf8).write(to: file)
        XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.key))
        try Data(old.utf8).write(to: file)
        let edit = LoginHostEdit(session: UUID(), text: names.text)
        try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { edit.session }) { try f.login.signature(for: $0) }
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(names))
        let current = try String(contentsOf: file, encoding: .utf8)
        XCTAssertTrue(current.contains("\n# github.com\n\n"))
        XCTAssertFalse(current.contains(LoginSettings.fingerprint(f.host)))
        XCTAssertFalse(current.contains("Old directives"))
    }

    @MainActor func testSignedBatchModeHostsStayActiveUntilExplicitSave() async throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("ssh-login.conf")
        let hosts = try LoginHostList("github.com\ngitlab.com")
        let payload = Data("YubiKeyCodeSign SSH server allowlist v2\0".utf8)
            + Data(SHA256.hash(data: Data(hosts.text.utf8)))
        let signature = try f.login.signature(for: payload).base64EncodedString()
        let helper = "/Applications/YubiKeyCodeSign.app/Contents/MacOS/yksign-agent"
        let path = "/private/tmp/io.ninzero.YubiKeyCodeSign.%i"
        let old = "# YubiKeyCodeSign SSH v2 \(signature)\n# github.com\n# gitlab.com\n\n" + hosts.routes.map { route in
            """
            Match originalhost \(route.pattern) exec "test -x \(helper) && exec \(helper) --login-ready \(LoginSettings.fingerprint(f.key)) \(route.id)"
                IdentityAgent \(path)/login-\(route.id).sock
                IdentityFile \(path)/login.pub
                IdentitiesOnly yes
                AddKeysToAgent no
                ForwardAgent no
                BatchMode yes
            Match all

            """
        }.joined()
        let first = try XCTUnwrap(old.range(of: "BatchMode yes"))
        for changed in [old.replacingCharacters(in: first, with: "PreferredAuthentications publickey"),
                        old.replacingOccurrences(of: "BatchMode yes", with: "BatchMode no"),
                        old.replacingOccurrences(of: "github.com", with: "other.invalid")] {
            try Data(changed.utf8).write(to: file)
            XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.key))
        }
        try Data(old.utf8).write(to: file)
        XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.host))
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(hosts, needsConfigUpdate: true))
        XCTAssertEqual(try Data(contentsOf: file), Data(old.utf8))

        let v2 = old.replacingOccurrences(of: "BatchMode yes", with: "PreferredAuthentications publickey")
        try Data(v2.utf8).write(to: file)
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(hosts))
        XCTAssertEqual(try Data(contentsOf: file), Data(v2.utf8))
        try Data(old.utf8).write(to: file)
        let edit = LoginHostEdit(session: UUID(), text: hosts.text)
        try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { edit.session }) { try f.login.signature(for: $0) }
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(hosts))
        let saved = try String(contentsOf: file, encoding: .utf8)
        XCTAssertFalse(saved.contains("BatchMode"))
        XCTAssertTrue(saved.contains("PreferredAuthentications publickey"))
    }

    @MainActor func testOnlyAPairedUnlockedKeyOnAnUnlockedConsoleGrantsEdits() throws {
        var access = LoginHostAccess()
        for (unlocked, paired, console) in [(false, true, true), (true, false, true), (true, true, false)] {
            let session = try XCTUnwrap(access.update(unlocked: true, paired: true, consoleUnlocked: true))
            XCTAssertEqual(access.update(unlocked: true, paired: true, consoleUnlocked: true), session)
            XCTAssertNil(access.update(unlocked: unlocked, paired: paired, consoleUnlocked: console))
            let fresh = try XCTUnwrap(access.update(unlocked: true, paired: true, consoleUnlocked: true))
            XCTAssertNotEqual(session, fresh)
        }
    }

    @MainActor func testLockedStaleOrRevokedHostEditsCannotChangeFile() async throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("ssh-login.conf")
        let session = UUID(), edit = LoginHostEdit(session: session, text: "host", scope: .all)
        let previous = Data("unchanged".utf8)
        try previous.write(to: file)
        for grant in [nil, UUID()] {
            do {
                try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { grant }) { _ in
                    XCTFail("A locked or stale edit reached the card")
                    return Data()
                }
                XCTFail("Accepted a stale grant")
            } catch is CancellationError {}
            XCTAssertEqual(try Data(contentsOf: file), previous)
        }
        for grant in [nil, UUID()] {
            var current: UUID? = session
            do {
                try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { current }) { message in
                    current = grant // A lock or unlock with a new session while the card was busy.
                    return try f.login.signature(for: message)
                }
                XCTFail("Saved after revocation")
            } catch is CancellationError {}
            XCTAssertEqual(try Data(contentsOf: file), previous)
        }
    }

    @MainActor func testSignedHostListRejectsChangedNamesRulesAndKeys() async throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("ssh-login.conf")
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(try LoginHostList("")))
        let edit = LoginHostEdit(session: UUID(), text: "primary\nbackup")
        try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { edit.session }) { message in
            XCTAssertTrue(message.starts(with: "YubiKeyCodeSign SSH server allowlist v3\0".utf8))
            return try f.login.signature(for: message)
        }
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(try LoginHostList(edit.text)))
        XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.host))
        let original = try String(contentsOf: file, encoding: .utf8)
        for changed in [original.replacingOccurrences(of: "# backup", with: "# other"),
                        original.replacingOccurrences(of: "primary", with: "changed"),
                        original.replacingOccurrences(of: "ForwardAgent no", with: "ForwardAgent yes"),
                        original + "\nHost *\n", ""] {
            try Data(changed.utf8).write(to: file)
            XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.key))
        }
        let clear = LoginHostEdit(session: edit.session, text: "")
        try await LoginHostFile.save(clear, to: file, key: f.key, authorize: { edit.session }) { try f.login.signature(for: $0) }
        XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(try LoginHostList("")))
        XCTAssertFalse(try String(contentsOf: file, encoding: .utf8).contains("IdentityAgent"))
    }

    @MainActor func testSignedScopeSurvivesEditsAndCannotBeChangedWithoutSigning() async throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let file = temp.url.appendingPathComponent("ssh-login.conf")
        let session = UUID()
        func save(_ edit: LoginHostEdit) async throws -> String {
            try await LoginHostFile.save(edit, to: file, key: f.key, authorize: { session }) {
                try f.login.signature(for: $0)
            }
            return try String(contentsOf: file, encoding: .utf8)
        }
        for text in ["", "backup\nprimary"] {
            var edit = LoginHostEdit(session: session, text: text)
            XCTAssertEqual(edit.scope, .listed)
            let listed = try await save(edit)
            let restricted = try LoginHostList(text)
            XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(restricted))
            XCTAssertFalse(listed.contains("Match originalhost *"))
            edit.scope = .all
            let all = try await save(edit)
            let policy = try LoginHostList(text, scope: .all)
            XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(policy))
            XCTAssertEqual(policy.text, text)
            XCTAssertEqual(policy.routes.count, 1)
            XCTAssertNil(policy.routes[0].host)
            XCTAssertTrue(all.contains("Match originalhost * exec "))
            XCTAssertFalse(all.contains("Match originalhost primary"))
            XCTAssertFalse(all.contains("%n"))
            XCTAssertFalse(all.contains("%h"))
            XCTAssertEqual(try LoginHostFile.load(from: file, key: f.host, previousKey: f.key), .pendingConfirmation(restricted))
            // Replace the entire body with the other valid template. File
            // comparison alone cannot detect this without signing the scope.
            let listedHeader = try XCTUnwrap(listed.split(separator: "\n").first)
            let allHeader = try XCTUnwrap(all.split(separator: "\n").first)
            for tampered in [all.replacingOccurrences(of: allHeader, with: listedHeader),
                             listed.replacingOccurrences(of: listedHeader, with: allHeader),
                             all.replacingOccurrences(of: "scope all", with: "scope unknown"),
                             all.replacingOccurrences(of: "PreferredAuthentications publickey", with: "BatchMode yes"),
                             all.replacingOccurrences(of: "scope all", with: "scope all\n# changed")] {
                try Data(tampered.utf8).write(to: file)
                XCTAssertThrowsError(try LoginHostFile.load(from: file, key: f.key))
            }
            edit.scope = .listed
            _ = try await save(edit)
            XCTAssertEqual(try LoginHostFile.load(from: file, key: f.key), .active(restricted))
        }
    }

    func testConfigRoutesOnlySelectedHostsWhenReady() throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let root = temp.url
        let fp = LoginSettings.fingerprint(f.key)
        let list = try LoginHostList("primary\nbackup")
        let template = try list.snippet(fingerprint: fp)
        let all = try LoginHostList("", scope: .all)
        let allTemplate = try all.snippet(fingerprint: fp)
        let include = root.appendingPathComponent("Library/Application Support/YubiKeyCodeSign/ssh-login.conf")
        try FileManager.default.createDirectory(at: include.deletingLastPathComponent(), withIntermediateDirectories: true)
        let original = """
        Host primary
            HostName git.example.invalid
            Port 443
            User git
            IdentityAgent "/tmp/original agent.sock"
        Host backup
            IdentityAgent /tmp/other.sock
            BatchMode yes
            StrictHostKeyChecking yes
        Host unrelated
            IdentityFile /tmp/original-key
        Host *
            AddKeysToAgent yes
        """
        let helper = "/Applications/YubiKeyCodeSign.app/Contents/MacOS/yksign-agent"
        func effective(_ host: String, _ executable: String?, allHosts: Bool = false) throws -> String {
            var prefix = ""
            if let executable {
                let rules = allHosts ? allTemplate : template
                try Data(rules.replacingOccurrences(of: helper, with: executable).utf8).write(to: include)
                // runCommand sets HOME to the test directory, including for Include's glob expansion.
                prefix = LoginHostList.include + "\n"
            }
            let path = root.appendingPathComponent("config")
            try Data((prefix + original).utf8).write(to: path)
            let output = try runCommand("/usr/bin/ssh", ["-G", "-T", "-F", path.path, host], in: root)
            return String(decoding: output, as: UTF8.self)
        }
        for host in ["primary", "backup", "unrelated"] {
            let baseline = try effective(host, nil)
            XCTAssertEqual(try effective(host, "/usr/bin/false", allHosts: true), baseline)
            let universal = try effective(host, "/usr/bin/true", allHosts: true)
            XCTAssertTrue(universal.contains("identityagent /private/tmp/io.ninzero.YubiKeyCodeSign.\(getuid())/login-\(all.routes[0].id).sock"))
            XCTAssertTrue(universal.contains("identitiesonly yes"))
            XCTAssertTrue(universal.contains("forwardagent no"))
            XCTAssertTrue(universal.split(separator: "\n").contains("preferredauthentications publickey"))
            XCTAssertEqual(try effective(host, "/usr/bin/false"), baseline)
            XCTAssertEqual(try effective(host, "/no-such-app/service"), baseline)
            let selected = try effective(host, "/usr/bin/true")
            if host == "unrelated" { XCTAssertEqual(selected, baseline); continue }
            let route = try XCTUnwrap(list.routes.first { $0.host == host })
            XCTAssertTrue(selected.contains("identityagent /private/tmp/io.ninzero.YubiKeyCodeSign.\(getuid())/login-\(route.id).sock"))
            XCTAssertTrue(selected.contains("identitiesonly yes"))
            XCTAssertTrue(selected.split(separator: "\n").contains("preferredauthentications publickey"))
            XCTAssertTrue(selected.contains("forwardagent no"))
            if host == "primary" {
                XCTAssertTrue(selected.contains("port 443"))
                XCTAssertTrue(selected.contains("hostname git.example.invalid"))
                XCTAssertTrue(selected.contains("batchmode no"))
                XCTAssertTrue(selected.contains("stricthostkeychecking ask"))
            } else {
                XCTAssertTrue(selected.contains("batchmode yes"))
                let strict = try XCTUnwrap(baseline.split(separator: "\n").first { $0.hasPrefix("stricthostkeychecking ") })
                XCTAssertTrue(selected.split(separator: "\n").contains(strict))
            }
        }
    }

    func testProbeRequiresLiveAgentExpectedIdentityAndAccess() async throws {
        let f = LoginFixture(), temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        let root = temp.url
        let fp = LoginSettings.fingerprint(f.key)
        let hosts = try LoginHostList("example")
        let route = hosts.routes[0].id
        let parent = try XCTUnwrap(AgentProcess(pid: getppid()))
        let agent = await LoginAgent(runtime: root, clientPath: parent.path)
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        try await agent.start(key: f.key, hosts: hosts, available: { true }, probeRejected: { _ in
            XCTFail("Neither a successful probe nor an unrelated request is a fallback")
        }, sign: { _ in
            XCTFail("Readiness checks must never sign")
            return SSHAgentProtocol.failure
        })
        XCTAssertTrue(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: LoginSettings.fingerprint(f.host), route: route))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: "../login"))
        let changed = try LoginHostList("changed").routes[0].id
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: changed))
        let file = root.appendingPathComponent("login.pub")
        let key = try runCommand("/usr/bin/ssh-keygen", ["-lf", file.path], in: root)
        XCTAssertTrue(String(decoding: key, as: UTF8.self).contains(fp))
        let env = ["SSH_AUTH_SOCK": root.appendingPathComponent("login-\(route).sock").path]
        XCTAssertThrowsError(try runCommand("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "git", "-U", "-f", file.path],
                                            in: root, env: env, input: Data("git".utf8)))
        let all = try LoginHostList("example", scope: .all)
        let wildcard = all.routes[0].id
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: wildcard))
        try await agent.start(key: f.key, hosts: all, available: { true }) { _ in
            XCTFail("A probe cannot sign")
            return SSHAgentProtocol.failure
        }
        XCTAssertTrue(LoginAgent.ready(in: root, fingerprint: fp, route: wildcard))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        let declined = expectation(description: "One declined probe for the verified alias")
        try await agent.start(key: f.key, hosts: hosts, available: { false }, probeRejected: { host in
            XCTAssertEqual(host, "example")
            declined.fulfill()
        }, sign: { _ in
            XCTFail("A declined probe cannot sign")
            return SSHAgentProtocol.failure
        })
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: wildcard))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: changed))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        await fulfillment(of: [declined], timeout: 1)
        try await agent.start(key: f.key, hosts: LoginHostList(""), available: { true }, sign: { _ in SSHAgentProtocol.failure })
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        await agent.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: env["SSH_AUTH_SOCK"]!))
    }

    func testStaleAndUnresponsiveSocketsCannotTakeOver() throws {
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let root = temp.url
        let pub = root.appendingPathComponent("login.pub")
        let fp = LoginSettings.fingerprint(f.key)
        let hosts = try LoginHostList("example")
        let route = hosts.routes[0].id
        let socketPath = root.appendingPathComponent("login-\(route).sock").path
        try Data(("ssh-ed25519 " + f.key.base64EncodedString()).utf8).write(to: pub)
        XCTAssertEqual(chmod(pub.path, 0o600), 0)
        var address = try SSHAgentServer.address(for: socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(chmod(socketPath, 0o600), 0)
        XCTAssertEqual(listen(fd, 1), 0)
        let start = ContinuousClock.now
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))
        close(fd)
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fp, route: route))
    }

    /// Set YKSIGN_TEST_NODE to a node executable with ssh2 on NODE_PATH to
    /// exercise the platform client without contacting any network service.
    func testOpenSSHWithIsolatedPeer() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let node = env["YKSIGN_TEST_NODE"], let modules = env["NODE_PATH"] else {
            throw XCTSkip("Optional SSH peer needs YKSIGN_TEST_NODE and NODE_PATH.")
        }
        let temp = try TestDirectory(), f = LoginFixture()
        defer { withExtendedLifetime(temp) {} }
        let root = temp.url
        let peer = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("SSHPeer.cjs")
        try FileManager.default.copyItem(at: peer, to: root.appendingPathComponent("peer.cjs"))
        let backup = try temp.agent(root.appendingPathComponent("original.sock"))
        try runCommand("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", "backup"], in: root)
        try runCommand("/usr/bin/ssh-add", ["backup"], in: root, env: backup)
        // Leave only the public key available to ssh itself.
        try FileManager.default.removeItem(at: root.appendingPathComponent("backup"))
        // The installed helper uses the real runtime directory. Substitute a
        // list-identities request in this isolated directory, preserving exec
        // and the actual parent/peer process relationship.
        let probe = root.appendingPathComponent("probe")
        let script = """
        #!/bin/sh
        export SSH_AUTH_SOCK="\(root.path)/login-$3.sock"
        exec /usr/bin/ssh-add -l >/dev/null 2>&1
        """
        try Data(script.utf8).write(to: probe)
        XCTAssertEqual(chmod(probe.path, 0o700), 0)
        func connect(_ hosts: LoginHostList, expect file: String, bypassProbe: Bool = false,
                     loginKey: Data? = nil, askpass: URL? = nil) throws {
            let fp = LoginSettings.fingerprint(loginKey ?? f.key)
            let override = try hosts.snippet(fingerprint: fp)
                .replacingOccurrences(of: "/private/tmp/io.ninzero.YubiKeyCodeSign.%i", with: root.path)
                .replacingOccurrences(of: "/Applications/YubiKeyCodeSign.app/Contents/MacOS/yksign-agent",
                                      with: bypassProbe ? "/usr/bin/true" : probe.path)
            let config = override + """
            Host login.invalid
                User fixture
                IdentityAgent \(root.path)/original.sock
                IdentitiesOnly yes
                \(askpass == nil ? "BatchMode yes" : "")
                UserKnownHostsFile \(root.path)/known
                GlobalKnownHostsFile none
                StrictHostKeyChecking \(askpass == nil ? "yes" : "ask")
                UpdateHostKeys no
                ProxyCommand "\(node)" \(root.path)/peer.cjs \(root.path)/host \(root.path)/\(file)
            """
            // Explicit public file to avoid even probing the user's defaults.
            let configFile = root.appendingPathComponent("config")
            try Data((config + "\n    IdentityFile \(root.path)/backup.pub\n").utf8).write(to: configFile)
            var environment = ["NODE_PATH": modules]
            if let askpass {
                environment["SSH_ASKPASS_REQUIRE"] = "force"
                environment["SSH_ASKPASS"] = askpass.path
            }
            let data = try runCommand("/usr/bin/ssh", ["-T", "-F", configFile.path, "login.invalid", "test"],
                                      in: root, env: environment)
            XCTAssertEqual(String(decoding: data, as: UTF8.self), "verified")
        }
        let agent = await LoginAgent(runtime: root, probePath: "/usr/bin/ssh-add")
        let hosts = try LoginHostList("login.invalid")
        // Change the server key five times while keeping the same application
        // allowlist and agent. Only the OpenSSH known_hosts fixture changes.
        try await agent.start(key: f.key, hosts: hosts, available: { true }) { request in
            XCTAssertEqual(request.originalHost, "login.invalid")
            guard let signature = try? f.login.signature(for: request.message) else { return SSHAgentProtocol.failure }
            return SSHAgentProtocol.signed(signature, scheme: request.scheme)
        }
        for options in [["-t", "ed25519"], ["-t", "ecdsa", "-b", "256"], ["-t", "ecdsa", "-b", "384"],
                        ["-t", "ecdsa", "-b", "521"], ["-t", "rsa", "-b", "2048"]] {
            let host = root.appendingPathComponent("host")
            try runCommand("/usr/bin/ssh-keygen", options + ["-q", "-N", "", "-f", host.path], in: root)
            let pub = try String(contentsOf: host.appendingPathExtension("pub"), encoding: .utf8)
            let known = root.appendingPathComponent("known")
            if options == ["-t", "ed25519"] {
                // First contact must ask about the isolated peer before the agent signs.
                let askpass = root.appendingPathComponent("confirm-host")
                let fingerprint = LoginSettings.fingerprint(try XCTUnwrap(SSHKey(line: pub)).blob)
                let confirm = """
                #!/bin/sh
                case "$1" in
                    *"\(fingerprint)"*) echo yes ;;
                    *) exit 1 ;;
                esac
                """
                try Data(confirm.utf8).write(to: askpass)
                XCTAssertEqual(chmod(askpass.path, 0o700), 0)
                XCTAssertThrowsError(try connect(hosts, expect: "login.pub"))
                try connect(hosts, expect: "login.pub", askpass: askpass)
                let trusted = try runCommand("/usr/bin/ssh-keygen", ["-F", "login.invalid", "-lf", known.path], in: root)
                XCTAssertTrue(String(decoding: trusted, as: UTF8.self).contains(fingerprint))
                // Direct access to the right socket from another ssh process must fail.
                XCTAssertThrowsError(try connect(hosts, expect: "login.pub", bypassProbe: true))
                try connect(LoginHostList("other.invalid"), expect: "backup.pub")
            } else if options == ["-t", "ecdsa", "-b", "256"] {
                // OpenSSH still rejects a host key it hasn't been told to trust.
                XCTAssertThrowsError(try connect(hosts, expect: "login.pub"))
            }
            try Data(("login.invalid " + pub).utf8).write(to: known)
            do { try connect(hosts, expect: "login.pub") }
            catch { await agent.stop(); throw error }
            if options.firstIndex(of: "rsa") != nil {
                // The retained list has no matching alias. The wildcard still
                // requires a probe from this ssh process and a verified binding.
                let all = try LoginHostList("other.invalid", scope: .all)
                let server = LoginSettings.fingerprint(try XCTUnwrap(SSHKey(line: pub)).blob)
                try await agent.start(key: f.key, hosts: all, available: { true }) { request in
                    XCTAssertNil(request.originalHost)
                    XCTAssertEqual(request.hostFingerprint, server)
                    XCTAssertEqual(request.target, "fixture")
                    guard let signature = try? f.login.signature(for: request.message) else { return SSHAgentProtocol.failure }
                    return SSHAgentProtocol.signed(signature, scheme: request.scheme)
                }
                try connect(all, expect: "login.pub")
                XCTAssertThrowsError(try connect(all, expect: "login.pub", bypassProbe: true))
                let skipped = expectation(description: "All-hosts probe declined without exposing an alias")
                try await agent.start(key: f.key, hosts: all, available: { false }, probeRejected: { alias in
                    XCTAssertNil(alias)
                    skipped.fulfill()
                }) { _ in
                    XCTFail("A failed all-hosts probe must use the original agent")
                    return SSHAgentProtocol.failure
                }
                try connect(all, expect: "backup.pub")
                await fulfillment(of: [skipped], timeout: 1)
                // Vary the user key independently of the server key and verify
                // actual OpenSSH agent flags and signature encoding on the peer.
                for algorithm in KeyAlgorithm.allCases where algorithm != .ed25519 {
                    let signer = try TestSigner(algorithm)
                    try await agent.start(key: signer.key.blob, hosts: hosts, available: { true }) { request in
                        guard let raw = try? signer.sign(request.message, request.scheme) else { return SSHAgentProtocol.failure }
                        return SSHAgentProtocol.signed(raw, scheme: request.scheme)
                    }
                    do { try connect(hosts, expect: "login.pub", loginKey: signer.key.blob) }
                    catch { await agent.stop(); throw error }
                }
                let rejected = expectation(description: "OpenSSH used its original agent after a declined probe")
                try await agent.start(key: f.key, hosts: hosts, available: { false }, probeRejected: { alias in
                    XCTAssertEqual(alias, "login.invalid")
                    rejected.fulfill()
                }) { _ in
                    XCTFail("The original agent should sign")
                    return SSHAgentProtocol.failure
                }
                try connect(hosts, expect: "backup.pub")
                await fulfillment(of: [rejected], timeout: 1)
                await agent.stop()
                try connect(hosts, expect: "backup.pub")
            }
            try FileManager.default.removeItem(at: host)
            try FileManager.default.removeItem(at: host.appendingPathExtension("pub"))
        }
    }
}
