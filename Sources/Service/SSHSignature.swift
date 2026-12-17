import CryptoKit
import Foundation
import Security
import SigningShared
import YubiKit

extension SSHKey {
    /// Generate canonical SSH bytes for display, including weak RSA keys
    /// whose fingerprints are useful but which cannot become an SSHKey.
    static func blob(for key: YubiKit.PublicKey) -> Data? {
        let field = SSHWire.field
        switch key {
        case .ed25519(let key):
            return SSHAgentProtocol.ed25519(key.keyData)
        case .ec(let key):
            let curve = key.curve == .secp256r1 ? "nistp256" : "nistp384"
            return field(Data("ecdsa-sha2-\(curve)".utf8)) + field(Data(curve.utf8)) + field(key.x963)
        case .rsa(let key):
            return field(Data("ssh-rsa".utf8)) + SSHWire.mpint(key.e) + SSHWire.mpint(key.n)
        default: return nil
        }
    }

    init?(_ key: YubiKit.PublicKey) {
        guard let blob = Self.blob(for: key) else { return nil }
        self.init(blob: blob)
    }
}

enum SSHSignature {
    /// YubiKit returns DER ECDSA signatures. OpenSSH expects two positive mpints.
    /// Ed25519 and RSA already use the same bytes on both sides.
    static func encode(_ signature: Data, scheme: String) throws -> Data {
        let invalid = ServiceError("签名格式无效。")
        let payload: Data
        switch scheme {
        case "ssh-ed25519":
            guard signature.count == 64 else { throw invalid }
            payload = signature
        case "rsa-sha2-256", "rsa-sha2-512":
            guard [256, 384, 512].contains(signature.count) else { throw invalid }
            payload = signature
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384":
            let raw = scheme == "ecdsa-sha2-nistp256"
                ? try P256.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation
                : try P384.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation
            let r = raw.prefix(raw.count / 2), s = raw.suffix(raw.count / 2)
            guard r.contains(where: { $0 != 0 }), s.contains(where: { $0 != 0 }) else { throw invalid }
            payload = SSHWire.mpint(r) + SSHWire.mpint(s)
        default: throw invalid
        }
        return SSHWire.field(Data(scheme.utf8)) + SSHWire.field(payload)
    }

    static func verify(_ signature: Data, message: Data, key: Data, scheme: String) -> Bool {
        guard let key = SSHKey(blob: key) else { return false }
        return verify(signature, message: message, key: key, scheme: scheme)
    }

    static func verify(_ signature: Data, message: Data, key: SSHKey, scheme: String) -> Bool {
        guard key.supports(scheme: scheme) else { return false }
        switch key.material {
        case .ed25519(let publicKey):
            return publicKey.isValidSignature(signature, for: message)
        case .p256(let publicKey):
            guard let value = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            return publicKey.isValidSignature(value, for: message)
        case .p384(let publicKey):
            guard let value = try? P384.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            return publicKey.isValidSignature(value, for: message)
        case .rsa(let n, let e):
            let algorithm: SecKeyAlgorithm = scheme == "rsa-sha2-256" ? .rsaSignatureMessagePKCS1v15SHA256
                : .rsaSignatureMessagePKCS1v15SHA512
            let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary
            guard signature.count == n.count, let rsa = RSA.PublicKey(n: n, e: e),
                  let pub = SecKeyCreateWithData(rsa.pkcs1 as CFData, attrs, nil) else { return false }
            return SecKeyVerifySignature(pub, algorithm, message as CFData, signature as CFData, nil)
        }
    }

    /// A server signs the exchange hash as a message with its own negotiated
    /// algorithm. P-521 is permitted here even though it isn't a PIV login key.
    static func verifyHost(_ host: Data, signature: Data, message: Data) -> Bool {
        var sig = SSHWire.Reader(bytes: signature)
        guard let name = sig.field(), let scheme = String(data: name, encoding: .ascii),
              let payload = sig.field(), sig.bytes.isEmpty else { return false }
        func components(_ size: Int) throws -> Data {
            var fields = SSHWire.Reader(bytes: payload)
            guard let r = fields.positiveInteger(maxBytes: size), let s = fields.positiveInteger(maxBytes: size),
                  fields.bytes.isEmpty else { throw ServiceError("服务器签名格式无效。") }
            return Data(repeating: 0, count: size - r.count) + r + Data(repeating: 0, count: size - s.count) + s
        }
        do {
            let raw: Data
            switch scheme {
            case "ecdsa-sha2-nistp256":
                raw = try P256.Signing.ECDSASignature(rawRepresentation: components(32)).derRepresentation
            case "ecdsa-sha2-nistp384":
                raw = try P384.Signing.ECDSASignature(rawRepresentation: components(48)).derRepresentation
            case "ecdsa-sha2-nistp521":
                var reader = SSHWire.Reader(bytes: host)
                guard reader.field() == name, reader.field() == Data("nistp521".utf8),
                      let point = reader.field(), reader.bytes.isEmpty else { return false }
                return try P521.Signing.PublicKey(x963Representation: point)
                    .isValidSignature(P521.Signing.ECDSASignature(rawRepresentation: components(66)), for: message)
            default: raw = payload
            }
            return verify(raw, message: message, key: host, scheme: scheme)
        } catch { return false }
    }
}
