import Foundation

enum SSHAgentProtocol {
    static let algorithm = Data("ssh-ed25519".utf8)
    static let maxFrame = 16_384
    static let failure = Data([5])

    static func length(_ value: Int) -> Data {
        var word = UInt32(value).bigEndian
        return withUnsafeBytes(of: &word) { Data($0) }
    }

    static func field(_ bytes: Data) -> Data { length(bytes.count) + bytes }
    static func ed25519(_ raw: Data) -> Data { field(algorithm) + field(raw) }

    struct Reader {
        var bytes: Data

        mutating func word() -> Int? {
            guard bytes.count >= 4 else { return nil }
            let value = bytes.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            bytes.removeFirst(4)
            return value
        }

        mutating func field() -> Data? {
            guard let size = word(), size <= bytes.count else { return nil }
            let result = bytes.prefix(size)
            bytes.removeFirst(size)
            return result
        }
    }

    enum Request: Equatable {
        case identities
        case sign(Data)
    }

    static func signMessage(_ frame: Data, key: Data) -> Data? {
        guard frame.first == 13 else { return nil }
        var request = Reader(bytes: frame.dropFirst())
        guard request.field() == key, let message = request.field(),
              request.word() == 0, request.bytes.isEmpty else { return nil }
        return message
    }

    static func request(_ frame: Data, key: Data) -> Request? {
        if frame == Data([11]) { return .identities }
        guard let message = signMessage(frame, key: key), message.starts(with: Data("SSHSIG".utf8)) else { return nil }
        var payload = Reader(bytes: message.dropFirst(6))
        guard payload.field() == Data("git".utf8), payload.field() == Data(),
              let hash = payload.field(), let digest = payload.field(), payload.bytes.isEmpty,
              (hash == Data("sha256".utf8) && digest.count == 32) ||
              (hash == Data("sha512".utf8) && digest.count == 64) else { return nil }
        return .sign(message)
    }

    static func identity(_ key: Data, comment: String = "YubiKey PIV 9E") -> Data {
        Data([12]) + length(1) + field(key) + field(Data(comment.utf8))
    }

    static func signed(_ signature: Data) -> Data {
        Data([14]) + field(field(algorithm) + field(signature))
    }
}
