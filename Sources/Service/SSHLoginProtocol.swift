import Foundation
import SigningShared

/// One OpenSSH client connection, never shared between socket clients.
/// Require a direct session-bind@openssh.com even for RFC 4252 publickey
/// requests, which don't carry the host key inside the signed message.
struct SSHLoginProtocol {
    private typealias Reader = SSHAgentProtocol.Reader
    private let key: Data
    private let originalHost: String?
    private var binding: Binding?
    private var attemptedBind = false

    init(key: Data, originalHost: String?) {
        self.key = key
        self.originalHost = originalHost
    }

    struct Authentication {
        let message: Data
        let scheme: String
        let username: String
        let originalHost: String?
        let hostFingerprint: String?

        var target: String { originalHost.map { "\(username)@\($0)" } ?? username }
        var prompt: String { hostFingerprint.map { "\(username) · 主机指纹 \($0)" } ?? target }
    }

    enum Action {
        case reply(Data)
        case sign(Authentication)
    }

    static func identity(_ key: Data) -> Data {
        SSHAgentProtocol.identity(key, comment: "YubiKey PIV SSH")
    }

    mutating func request(_ frame: Data) -> Action {
        if frame == Data([11]) { return .reply(Self.identity(key)) }
        if frame.first == 27 {
            var request = Reader(bytes: frame.dropFirst())
            guard request.field() == Data("session-bind@openssh.com".utf8) else { return .reply(SSHAgentProtocol.failure) }
            binding = nil
            guard !attemptedBind else { return .reply(Data([28])) }
            attemptedBind = true
            guard let checked = Binding(request) else { return .reply(Data([28])) }
            binding = checked
            return .reply(Data([6]))
        }

        guard let binding, let (message, scheme) = SSHAgentProtocol.signMessage(frame, key: key),
              let authentication = binding.authentication(message, key: key, scheme: scheme, originalHost: originalHost)
        else { return .reply(SSHAgentProtocol.failure) }
        return .sign(authentication)
    }

    private struct Binding {
        let session: Data
        let host: Data

        init?(_ fields: Reader) {
            var fields = fields
            guard let host = fields.field(), let session = fields.field(), [32, 48, 64].contains(session.count),
                  let signature = fields.field(), fields.bytes == Data([0]) else { return nil } // no forwarding
            // Verify proof of this session only. OpenSSH owns the server trust decision.
            guard SSHSignature.verifyHost(host, signature: signature, message: session) else { return nil }
            self.session = session
            self.host = host
        }

        func authentication(_ message: Data, key: Data, scheme: String, originalHost: String?) -> Authentication? {
            var data = Reader(bytes: message)
            guard data.field() == session, data.bytes.popFirst() == 50, // SSH_MSG_USERAUTH_REQUEST
                  let user = data.field(), (1...255).contains(user.count),
                  let username = String(data: user, encoding: .utf8),
                  username.rangeOfCharacter(from: .controlCharacters) == nil,
                  data.field() == Data("ssh-connection".utf8), let method = data.field(),
                  data.bytes.popFirst() == 1, data.field() == Data(scheme.utf8),
                  data.field() == key else { return nil }
            if method == Data("publickey-hostbound-v00@openssh.com".utf8) {
                guard data.field() == host else { return nil }
            } else if method != Data("publickey".utf8) { return nil }
            guard data.bytes.isEmpty else { return nil }
            // The catch-all probe has no alias. Identify the server by the key
            // in the verified binding instead of interpolating %n into a shell.
            return Authentication(message: message, scheme: scheme, username: username, originalHost: originalHost,
                                  hostFingerprint: originalHost == nil ? LoginSettings.fingerprint(host) : nil)
        }
    }
}
