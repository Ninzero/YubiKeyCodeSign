import Darwin
import Foundation
import Security
import SigningShared

@MainActor
final class GitAgent {
    private var server: SSHAgentServer?
    private let helper: URL
    private var policy: GitAppPolicy
    private var grants = AgentGrants()
    private lazy var helperRequirement = GitAppRule.signingRequirement(at: helper)
    private lazy var signerRequirement = GitAppRule.signingRequirement(at: URL(fileURLWithPath: "/usr/bin/ssh-keygen"))

    init(path: String, helper: URL, key: Data, policy: GitAppPolicy,
         available: @escaping @MainActor () -> Bool,
         sign: @escaping @MainActor (Data, String) async -> Data) throws {
        self.helper = helper.resolvingSymlinksInPath()
        self.policy = policy
        server = try SSHAgentServer(path: path, idleTimeout: 2) { [weak self] fd in
            let denied: SSHAgentServer.Responder = { _ in SSHAgentProtocol.failure }
            guard let self else { return denied }
            var signer: AgentProcess?
            if self.policy.enabled {
                guard let peer = AgentProcess.peer(fd) else { return denied }
                if URL(fileURLWithPath: peer.path).resolvingSymlinksInPath() == self.helper {
                    guard Self.verify(fd, against: self.helperRequirement) else { return denied }
                    return { frame in
                        guard frame == Data([11]), available(), AgentProcess(pid: peer.pid) == peer else {
                            return SSHAgentProtocol.failure
                        }
                        let probe = self.policy.check(sourceOf: peer, key: key)
                        if probe.key != nil && !self.grants.issue(to: peer) { return SSHAgentProtocol.failure }
                        return (try? JSONEncoder().encode(probe)) ?? SSHAgentProtocol.failure
                    }
                }
                // The signer is a child of the helper that passed preflight.
                // An independent ssh-keygen cannot inherit that permission.
                guard peer.path == "/usr/bin/ssh-keygen", let parent = AgentProcess(pid: peer.parent),
                      self.grants.consume(parent), Self.verify(fd, against: self.signerRequirement) else { return denied }
                signer = peer
            }
            var used = false
            return { frame in
                guard available(), let request = SSHAgentProtocol.request(frame, key: key) else { return SSHAgentProtocol.failure }
                switch request {
                case .identities: return SSHAgentProtocol.identity(key)
                case .sign(let message, let scheme):
                    if let signer {
                        guard !used, AgentProcess(pid: signer.pid) == signer else { return SSHAgentProtocol.failure }
                        used = true
                    }
                    return await sign(message, scheme)
                }
            }
        }
    }

    private static func verify(_ fd: Int32, against requirement: SecRequirement?) -> Bool {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout.size(ofValue: token))
        guard let requirement, getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0,
              size == MemoryLayout.size(ofValue: token) else { return false }
        let data = withUnsafeBytes(of: token) { Data($0) }
        let attributes = [kSecGuestAttributeAudit: data] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    func update(_ next: GitAppPolicy) {
        guard policy != next else { return }
        let affectsAccess = policy.enabled || next.enabled
        policy = next
        guard affectsAccess else { return }
        grants = AgentGrants()
        server?.disconnectClients()
    }

    func stop() { server?.stop() }
}
