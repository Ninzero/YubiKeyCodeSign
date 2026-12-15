import CryptoKit
import Foundation
import Security
import SigningShared
import YubiKit

/// One OpenSSH client connection, never shared between socket clients.
/// Require a direct session-bind@openssh.com even for RFC 4252 publickey
/// requests, which don't carry the host key inside the signed message.
struct SSHLoginProtocol {
    private typealias Reader = SSHAgentProtocol.Reader
    private let key: Data
    private let originalHost: String
    private var binding: Binding?
    private var attemptedBind = false

    init(key: Data, originalHost: String) {
        self.key = key
        self.originalHost = originalHost
    }

    struct Authentication {
        let message: Data
        let username: String
        let originalHost: String
    }

    enum Action {
        case reply(Data)
        case sign(Authentication)
    }

    static func identity(_ key: Data) -> Data {
        SSHAgentProtocol.identity(key, comment: "YubiKey PIV 9A")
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

        guard let binding, let message = SSHAgentProtocol.signMessage(frame, key: key),
              let authentication = binding.authentication(message, key: key, originalHost: originalHost) else { return .reply(SSHAgentProtocol.failure) }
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
            guard verifyHostSignature(host: host, signature: signature, message: session) else { return nil }
            self.session = session
            self.host = host
        }

        func authentication(_ message: Data, key: Data, originalHost: String) -> Authentication? {
            var data = Reader(bytes: message)
            guard data.field() == session, data.bytes.popFirst() == 50, // SSH_MSG_USERAUTH_REQUEST
                  let user = data.field(), (1...255).contains(user.count),
                  let username = String(data: user, encoding: .utf8),
                  username.rangeOfCharacter(from: .controlCharacters) == nil,
                  data.field() == Data("ssh-connection".utf8), let method = data.field(),
                  data.bytes.popFirst() == 1, data.field() == SSHAgentProtocol.algorithm,
                  data.field() == key else { return nil }
            if method == Data("publickey-hostbound-v00@openssh.com".utf8) {
                guard data.field() == host else { return nil }
            } else if method != Data("publickey".utf8) { return nil }
            guard data.bytes.isEmpty else { return nil }
            return Authentication(message: message, username: username, originalHost: originalHost)
        }
    }
}

private extension SSHAgentProtocol.Reader {
    /// SSH positive mpint, stripped of its optional sign octet.
    mutating func positiveInteger(maxBytes: Int) -> Data? {
        guard var value = field(), let first = value.first, first < 128 else { return nil }
        if first == 0 {
            value.removeFirst()
            guard let next = value.first, next >= 128 else { return nil }
        }
        guard value.count <= maxBytes else { return nil }
        return Data(value)
    }
}

// The SSH exchange hash is signed as a message. Choose the verification
// algorithm from the negotiated host signature, never from the login key.
private func verifyHostSignature(host: Data, signature: Data, message: Data) -> Bool {
    var key = SSHAgentProtocol.Reader(bytes: host), sig = SSHAgentProtocol.Reader(bytes: signature)
    guard let type = key.field(), let algorithm = sig.field(), let raw = sig.field(), sig.bytes.isEmpty else { return false }
    if type == Data("ssh-rsa".utf8) {
        let scheme: SecKeyAlgorithm
        switch String(decoding: algorithm, as: UTF8.self) {
        case "rsa-sha2-256": scheme = .rsaSignatureMessagePKCS1v15SHA256
        case "rsa-sha2-512": scheme = .rsaSignatureMessagePKCS1v15SHA512
        default: return false
        }
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary
        guard let e = key.positiveInteger(maxBytes: 8), let n = key.positiveInteger(maxBytes: 512),
              n.count >= 256, key.bytes.isEmpty, let rsa = RSA.PublicKey(n: n, e: e),
              let pub = SecKeyCreateWithData(rsa.pkcs1 as CFData, attributes, nil) else { return false }
        return SecKeyVerifySignature(pub, scheme, message as CFData, raw as CFData, nil)
    }
    guard type == algorithm else { return false }
    if type == SSHAgentProtocol.algorithm {
        guard let bytes = key.field(), key.bytes.isEmpty,
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: bytes) else { return false }
        return pub.isValidSignature(raw, for: message)
    }
    guard let curve = key.field(), type == Data("ecdsa-sha2-".utf8) + curve,
          let point = key.field(), key.bytes.isEmpty else { return false }
    func components(_ size: Int) throws -> Data {
        var sig = SSHAgentProtocol.Reader(bytes: raw)
        guard let r = sig.positiveInteger(maxBytes: size), let s = sig.positiveInteger(maxBytes: size),
              sig.bytes.isEmpty else { throw ServiceError("服务器签名格式无效。") }
        return Data(repeating: 0, count: size - r.count) + r + Data(repeating: 0, count: size - s.count) + s
    }
    do {
        switch String(decoding: curve, as: UTF8.self) {
        case "nistp256":
            return try P256.Signing.PublicKey(x963Representation: point)
                .isValidSignature(P256.Signing.ECDSASignature(rawRepresentation: components(32)), for: message)
        case "nistp384":
            return try P384.Signing.PublicKey(x963Representation: point)
                .isValidSignature(P384.Signing.ECDSASignature(rawRepresentation: components(48)), for: message)
        case "nistp521":
            return try P521.Signing.PublicKey(x963Representation: point)
                .isValidSignature(P521.Signing.ECDSASignature(rawRepresentation: components(66)), for: message)
        default: return false
        }
    } catch { return false }
}
