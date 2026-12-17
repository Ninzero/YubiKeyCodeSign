import Foundation
import SigningShared

enum SSHAgentProtocol {
    static let algorithm = Data("ssh-ed25519".utf8)
    static let maxFrame = 16_384
    static let failure = Data([5])

    typealias Reader = SSHWire.Reader
    static func length(_ value: Int) -> Data { SSHWire.length(value) }
    static func field(_ bytes: Data) -> Data { SSHWire.field(bytes) }
    static func ed25519(_ raw: Data) -> Data { field(algorithm) + field(raw) }

    enum Request: Equatable {
        case identities
        case sign(Data, scheme: String)
    }

    static func signMessage(_ frame: Data, key: Data) -> (Data, String)? {
        guard frame.first == 13 else { return nil }
        var request = Reader(bytes: frame.dropFirst())
        guard request.field() == key, let message = request.field(),
              let flags = request.word(), request.bytes.isEmpty,
              let scheme = SSHKey(blob: key)?.scheme(flags: flags) else { return nil }
        return (message, scheme)
    }

    static func request(_ frame: Data, key: Data) -> Request? {
        if frame == Data([11]) { return .identities }
        guard let (message, scheme) = signMessage(frame, key: key), message.starts(with: Data("SSHSIG".utf8)) else { return nil }
        var payload = Reader(bytes: message.dropFirst(6))
        guard payload.field() == Data("git".utf8), payload.field() == Data(),
              let hash = payload.field(), let digest = payload.field(), payload.bytes.isEmpty,
              (hash == Data("sha256".utf8) && digest.count == 32) ||
              (hash == Data("sha512".utf8) && digest.count == 64) else { return nil }
        return .sign(message, scheme: scheme)
    }

    static func identity(_ key: Data, comment: String = "YubiKey PIV Git") -> Data {
        Data([12]) + length(1) + field(key) + field(Data(comment.utf8))
    }

    static func signed(_ signature: Data, scheme: String) -> Data {
        guard let blob = try? SSHSignature.encode(signature, scheme: scheme) else { return failure }
        return Data([14]) + field(blob)
    }
}
