import CryptoKit
import Darwin
import Foundation
import Security
import SigningShared
import XCTest
import YubiKit
@testable import Service

/// Ephemeral software keys produce exactly the DER (ECDSA) and raw
/// (Ed25519, RSA) signatures returned by the PIV applet.
struct TestSigner: Sendable {
    let key: SSHKey
    let sign: @Sendable (Data, String) throws -> Data

    init(_ algorithm: KeyAlgorithm) throws {
        let publicKey: YubiKit.PublicKey
        switch algorithm {
        case .ed25519:
            let privateKey = Curve25519.Signing.PrivateKey()
            publicKey = .ed25519(try XCTUnwrap(Ed25519.PublicKey(keyData: privateKey.publicKey.rawRepresentation)))
            sign = { data, _ in try privateKey.signature(for: data) }
        case .p256:
            let privateKey = P256.Signing.PrivateKey()
            publicKey = .ec(try XCTUnwrap(EC.PublicKey(x963: privateKey.publicKey.x963Representation, curve: .secp256r1)))
            sign = { data, _ in try privateKey.signature(for: data).derRepresentation }
        case .p384:
            let privateKey = P384.Signing.PrivateKey()
            publicKey = .ec(try XCTUnwrap(EC.PublicKey(x963: privateKey.publicKey.x963Representation, curve: .secp384r1)))
            sign = { data, _ in try privateKey.signature(for: data).derRepresentation }
        case .rsa2048, .rsa3072, .rsa4096:
            let bits = algorithm == .rsa2048 ? 2048 : algorithm == .rsa3072 ? 3072 : 4096
            let options: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits]
            let privateKey = try XCTUnwrap(SecKeyCreateRandomKey(options as CFDictionary, nil))
            let pkcs1 = try XCTUnwrap(SecKeyCopyExternalRepresentation(privateKey, nil)) as Data
            publicKey = .rsa(try XCTUnwrap(RSA.PrivateKey(pkcs1: pkcs1)).publicKey)
            sign = { data, scheme in
                let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary
                let key = try XCTUnwrap(SecKeyCreateWithData(pkcs1 as CFData, attrs, nil))
                let hash: SecKeyAlgorithm = scheme == "rsa-sha2-256" ? .rsaSignatureMessagePKCS1v15SHA256
                    : .rsaSignatureMessagePKCS1v15SHA512
                return try XCTUnwrap(SecKeyCreateSignature(key, hash, data as CFData, nil)) as Data
            }
        }
        key = try XCTUnwrap(SSHKey(publicKey))
        XCTAssertEqual(key.algorithm, algorithm)
    }
}

final class SSHAlgorithmTests: XCTestCase {
    func testCanonicalPublicKeyAndMPInts() throws {
        let field = SSHWire.field
        let p256 = try TestSigner(.p256).key
        XCTAssertEqual(SSHKey(line: p256.line + " comment\n"), p256)
        XCTAssertNil(SSHKey(line: p256.line + "\n" + p256.line))
        XCTAssertNil(SSHKey(line: "ssh-rsa " + p256.blob.base64EncodedString()))
        XCTAssertNil(SSHKey(blob: p256.blob + Data([0])))
        XCTAssertNil(SSHKey(blob: field(Data("ecdsa-sha2-nistp384".utf8)) + field(Data("nistp256".utf8)) +
                            field(p256.blob.suffix(65))))
        XCTAssertNil(SSHKey(blob: field(Data("ecdsa-sha2-nistp256".utf8)) + field(Data("nistp256".utf8)) +
                            field(Data([4]) + Data(repeating: 0, count: 64))))
        let rsa = field(Data("ssh-rsa".utf8)) + SSHWire.mpint(Data([1, 0, 1]))
        let modulus = Data(repeating: 255, count: 256)
        XCTAssertNil(SSHKey(blob: rsa + field(modulus))) // negative
        XCTAssertNil(SSHKey(blob: rsa + field(Data([0, 0]) + modulus))) // redundant sign octet
        XCTAssertNil(SSHKey(blob: rsa + SSHWire.mpint(modulus.prefix(128)))) // RSA-1024
        XCTAssertNil(SSHKey(blob: rsa + SSHWire.mpint(Data([127]) + modulus.dropFirst()))) // only 2047 bits
        XCTAssertEqual(SSHWire.mpint(Data([0, 0, 128])), field(Data([0, 128])))
        XCTAssertEqual(SSHWire.mpint(Data([0, 0, 127])), field(Data([127])))
        XCTAssertEqual(SSHAgentProtocol.signed(Data([1]), scheme: "ecdsa-sha2-nistp256"), SSHAgentProtocol.failure)
    }

    func testAllSigningAlgorithms() async throws {
        let temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        for algorithm in KeyAlgorithm.allCases {
            let signer = try TestSigner(algorithm)
            try checkSignaturesAndLogin(signer)
            try await checkHostListAndProbe(signer, in: temp.url)
            try await checkSSHSIG(signer, in: temp.url)
        }
    }

    func testGitRoutesSignedCommitsAndTagsForEveryAlgorithm() async throws {
        let temp = try TestDirectory()
        defer { withExtendedLifetime(temp) {} }
        let root = temp.url, active = root.appendingPathComponent("active.pub"), allowed = root.appendingPathComponent("allowed")
        let fixture = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("RouterFixture")
        let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let env = ["HOME": root.path, "TMPDIR": root.path, "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": root.appendingPathComponent(".gitconfig").path, "ROUTER_TEST_RUNTIME": root.path,
                   "GIT_AUTHOR_NAME": "Tester", "GIT_COMMITTER_NAME": "Tester",
                   "GIT_AUTHOR_EMAIL": "test@example.org", "GIT_COMMITTER_EMAIL": "test@example.org"]
        @discardableResult func git(_ args: [String]) throws -> String {
            try String(decoding: runCommand("/usr/bin/git", args, in: root, env: env), as: UTF8.self)
                .trimmingCharacters(in: .newlines)
        }
        // A bare repo needs no worktree or index. No fallback signer or ambient
        // SSH agent can supply a signature if the hardware route breaks.
        try git(["init", "--bare", "--template=", "-q"])
        try git(["config", "--global", "gpg.ssh.program", "/usr/bin/false"])
        try git(["config", "gpg.format", "ssh"])
        try git(["config", "gpg.ssh.allowedSignersFile", allowed.path])
        let config = GitSigningConfiguration(runtime: root, environment: env)
        let lock = try XCTUnwrap(config.acquireServiceLock())
        defer { close(lock) }
        try config.activate(helper: fixture, include: project.appendingPathComponent("Resources/git-signing.inc"), holding: lock)
        let tree = try git(["mktree"])
        for (index, algorithm) in KeyAlgorithm.allCases.enumerated() {
            let signer = try TestSigner(algorithm), tag = "signed-" + algorithm.rawValue
            try Data(signer.key.line.utf8).write(to: active)
            try Data(("tester namespaces=\"git\" " + signer.key.line + "\n").utf8).write(to: allowed)
            let server = try await gitAgent(signer, socket: root.appendingPathComponent("agent.sock"))
            let commit: String
            do {
                commit = try git(["-c", "user.signingkey=" + active.path, "commit-tree", "-S", tree, "-m", tag])
                try git(["-c", "user.signingkey=key::" + signer.key.line, "tag", "-s", tag, commit, "-m", tag])
            } catch { await server.stop(); throw error }
            await server.stop()
            try git(["verify-commit", commit])
            try git(["verify-tag", tag])
            XCTAssertEqual(SigningHistory.recent(in: root).map(\.reason), Array(repeating: .signed, count: 2 * (index + 1)))
        }
        try config.withdraw(holding: lock)
    }

    private func checkSignaturesAndLogin(_ signer: TestSigner) throws {
        let field = SSHWire.field, key = signer.key.blob
        let session = Data(repeating: 7, count: 32)
        let schemes = signer.key.algorithm.defaultScheme == "rsa-sha2-512"
            ? [2: "rsa-sha2-256", 4: "rsa-sha2-512"] : [0: signer.key.algorithm.defaultScheme]
        for flags in 0...7 { XCTAssertEqual(signer.key.scheme(flags: flags), schemes[flags]) }

        for (flags, scheme) in schemes {
            let signature = try signer.sign(session, scheme)
            XCTAssertTrue(SSHSignature.verify(signature, message: session, key: key, scheme: scheme))
            XCTAssertFalse(SSHSignature.verify(signature, message: Data([1]), key: key, scheme: scheme))
            XCTAssertFalse(SSHSignature.verify(signature, message: session, key: key, scheme: "ssh-rsa"))
            let encoded = try SSHSignature.encode(signature, scheme: scheme)
            var binding = Data([27]) + field(Data("session-bind@openssh.com".utf8))
            binding += field(key) + field(session) + field(encoded) + Data([0])
            var client = SSHLoginProtocol(key: key, originalHost: "test.invalid")
            guard case .reply(Data([6])) = client.request(binding) else { return XCTFail("Rejected \(scheme) binding") }

            func packet(_ message: Data, _ flags: Int) -> Data {
                Data([13]) + field(key) + field(message) + SSHWire.length(flags)
            }
            var message = field(session) + Data([50]) + field(Data("git".utf8)) + field(Data("ssh-connection".utf8))
            message += field(Data("publickey".utf8)) + Data([1]) + field(Data(scheme.utf8)) + field(key)
            let frame = packet(message, flags)
            guard case .sign(let request) = client.request(frame) else { return XCTFail("Login rejected") }
            XCTAssertEqual(request.scheme, scheme)
            XCTAssertNil(SSHAgentProtocol.request(frame, key: key))
            for wrong in [0, 1, 2, 4, 6] where wrong != flags {
                guard case .reply(SSHAgentProtocol.failure) = client.request(packet(message, wrong))
                else { return XCTFail("Flags do not match the signed authentication algorithm") }
            }
            var git = Data("SSHSIG".utf8) + field(Data("git".utf8)) + field(Data())
            git += field(Data("sha256".utf8)) + field(session)
            let gitFrame = packet(git, flags)
            XCTAssertEqual(SSHAgentProtocol.request(gitFrame, key: key), .sign(git, scheme: scheme))
            guard case .reply(SSHAgentProtocol.failure) = client.request(gitFrame) else { return XCTFail("Cross-use") }
        }
    }

    private func checkHostListAndProbe(_ signer: TestSigner, in root: URL) async throws {
        let key = signer.key.blob, hosts = try LoginHostList("test.invalid")
        let file = root.appendingPathComponent("ssh-login.conf")
        let edit = LoginHostEdit(session: UUID(), text: hosts.text)
        try await LoginHostFile.save(edit, to: file, key: key, authorize: { edit.session }) { message in
            try signer.sign(message, signer.key.algorithm.defaultScheme)
        }
        XCTAssertEqual(try LoginHostFile.load(from: file, key: key), .active(hosts))
        let parent = try XCTUnwrap(LoginProcess(pid: getppid()))
        let agent = await LoginAgent(runtime: root, clientPath: parent.path)
        try await agent.start(key: key, hosts: hosts, available: { true }) { _ in
            XCTFail("The readiness probe must never sign")
            return SSHAgentProtocol.failure
        }
        let fingerprint = LoginSettings.fingerprint(key), route = hosts.routes[0].id
        XCTAssertTrue(LoginAgent.ready(in: root, fingerprint: fingerprint, route: route))
        try Data((signer.key.line + " extra").utf8).write(to: root.appendingPathComponent("login.pub"))
        XCTAssertFalse(LoginAgent.ready(in: root, fingerprint: fingerprint, route: route))
        await agent.stop()
    }

    private func gitAgent(_ signer: TestSigner, socket: URL) async throws -> SSHAgentServer {
        try await SSHAgentServer(path: socket.path) { frame in
            switch SSHAgentProtocol.request(frame, key: signer.key.blob) {
            case .identities: return SSHAgentProtocol.identity(signer.key.blob)
            case .sign(let message, let scheme):
                guard let raw = try? signer.sign(message, scheme) else { return SSHAgentProtocol.failure }
                return SSHAgentProtocol.signed(raw, scheme: scheme)
            case nil: return SSHAgentProtocol.failure
            }
        }
    }

    private func checkSSHSIG(_ signer: TestSigner, in root: URL) async throws {
        let socket = root.appendingPathComponent("agent.sock"), file = root.appendingPathComponent("key.pub")
        try Data(signer.key.line.utf8).write(to: file)
        let server = try await gitAgent(signer, socket: socket)
        do {
            let message = Data("payload".utf8)
            let signature = try runCommand("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "git", "-U", "-f", file.path],
                                           in: root, env: ["SSH_AUTH_SOCK": socket.path], input: message)
            let sig = root.appendingPathComponent("signature"), allowed = root.appendingPathComponent("allowed")
            try signature.write(to: sig)
            try Data(("owner " + signer.key.line + "\n").utf8).write(to: allowed)
            try runCommand("/usr/bin/ssh-keygen", ["-Y", "verify", "-I", "owner", "-n", "git", "-f",
                                                  allowed.path, "-s", sig.path], in: root, input: message)
        } catch { await server.stop(); throw error }
        await server.stop()
    }
}
