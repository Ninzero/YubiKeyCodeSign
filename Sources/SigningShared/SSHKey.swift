import CryptoKit
import Foundation

/// SSH strings are byte-counted. An mpint is signed, so a positive value
/// whose high bit is set needs exactly one leading zero byte (RFC 4251).
package enum SSHWire {
    package static func length(_ value: Int) -> Data {
        var word = UInt32(value).bigEndian
        return withUnsafeBytes(of: &word) { Data($0) }
    }

    package static func field(_ bytes: Data) -> Data { length(bytes.count) + bytes }

    package static func mpint(_ magnitude: Data) -> Data {
        let bytes = magnitude.drop(while: { $0 == 0 })
        return field((bytes.first ?? 0) >= 128 ? Data([0]) + bytes : bytes)
    }

    package struct Reader {
        package var bytes: Data
        package init(bytes: Data) { self.bytes = bytes }

        package mutating func word() -> Int? {
            guard bytes.count >= 4 else { return nil }
            let value = bytes.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            bytes.removeFirst(4)
            return value
        }

        package mutating func field() -> Data? {
            guard let size = word(), size <= bytes.count else { return nil }
            let result = bytes.prefix(size)
            bytes.removeFirst(size)
            return result
        }

        package mutating func positiveInteger(maxBytes: Int) -> Data? {
            guard var value = field(), let first = value.first, first < 128 else { return nil }
            if first == 0 {
                value.removeFirst()
                guard let next = value.first, next >= 128 else { return nil }
            }
            guard value.count <= maxBytes else { return nil }
            return Data(value)
        }
    }
}

/// The public identity checked by the Git router, both agents and the
/// allowlist verifier. Key types and signature schemes differ for RSA.
package struct SSHKey: Equatable, Sendable {
    package enum Material: Sendable {
        case ed25519(Curve25519.Signing.PublicKey)
        case p256(P256.Signing.PublicKey)
        case p384(P384.Signing.PublicKey)
        case rsa(n: Data, e: Data)
    }

    package let blob: Data
    package let algorithm: KeyAlgorithm
    package let material: Material
    private let type: String
    package var line: String { type + " " + blob.base64EncodedString() }

    package static func == (lhs: Self, rhs: Self) -> Bool { lhs.blob == rhs.blob }

    package init?(line: String) {
        let line = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.contains(where: \.isNewline) else { return nil }
        let words = line.split(maxSplits: 2, whereSeparator: { $0 == " " || $0 == "\t" })
        guard words.count >= 2, words[1].utf8.count <= 1024,
              let blob = Data(base64Encoded: String(words[1])),
              blob.base64EncodedString() == words[1] else { return nil }
        self.init(blob: blob)
        guard type == words[0] else { return nil }
    }

    package init?(blob: Data) {
        var reader = SSHWire.Reader(bytes: blob)
        guard let name = reader.field(), let type = String(data: name, encoding: .ascii) else { return nil }
        switch type {
        case "ssh-ed25519":
            guard let bytes = reader.field(), bytes.count == 32,
                  let key = try? Curve25519.Signing.PublicKey(rawRepresentation: bytes) else { return nil }
            material = .ed25519(key)
            algorithm = .ed25519
        case "ecdsa-sha2-nistp256":
            guard reader.field() == Data("nistp256".utf8), let point = reader.field(),
                  point.count == 65, point.first == 4,
                  let key = try? P256.Signing.PublicKey(x963Representation: point) else { return nil }
            material = .p256(key)
            algorithm = .p256
        case "ecdsa-sha2-nistp384":
            guard reader.field() == Data("nistp384".utf8), let point = reader.field(),
                  point.count == 97, point.first == 4,
                  let key = try? P384.Signing.PublicKey(x963Representation: point) else { return nil }
            material = .p384(key)
            algorithm = .p384
        case "ssh-rsa":
            guard let e = reader.positiveInteger(maxBytes: 8), e != Data([1]), (e.last ?? 0) & 1 == 1,
                  let n = reader.positiveInteger(maxBytes: 512), (n.first ?? 0) >= 128,
                  (n.last ?? 0) & 1 == 1 else { return nil }
            switch n.count {
            case 256: algorithm = .rsa2048
            case 384: algorithm = .rsa3072
            case 512: algorithm = .rsa4096
            default: return nil
            }
            material = .rsa(n: n, e: e)
        default: return nil
        }
        guard reader.bytes.isEmpty else { return nil }
        self.blob = blob
        self.type = type
    }

    /// RFC 9987 §5.6.1. No flags on RSA would select legacy SHA-1.
    package func scheme(flags: Int) -> String? {
        if case .rsa = material {
            switch flags {
            case 2: return "rsa-sha2-256"
            case 4: return "rsa-sha2-512"
            default: return nil
            }
        }
        return flags == 0 ? algorithm.defaultScheme : nil
    }

    package func supports(scheme: String) -> Bool {
        if case .rsa = material { return scheme == "rsa-sha2-256" || scheme == "rsa-sha2-512" }
        return scheme == algorithm.defaultScheme
    }
}
