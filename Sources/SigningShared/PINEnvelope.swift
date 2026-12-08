import Darwin
import Foundation
import Security

package enum PINEnvelope {
    package static let algorithm = SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM

    package static func publicKey(_ representation: Data) throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                                          kSecAttrKeyClass: kSecAttrKeyClassPublic,
                                          kSecAttrKeySizeInBits: 256]
        guard let key = SecKeyCreateWithData(representation as CFData, attributes as CFDictionary, nil) else {
            throw ServiceError("签名服务的临时公钥无效。")
        }
        return key
    }

    /// Only the ciphertext may escape into the UI's asynchronous writer or the control pipe.
    package static func seal(_ input: String, to key: SecKey) throws -> Data {
        guard (6...8).contains(input.utf8.count) else { throw ServiceError("PIN 长度应为 6–8 字节。") }
        var bytes = Array(input.utf8)
        return try bytes.withUnsafeMutableBufferPointer { buffer in
            let start = buffer.baseAddress!
            defer { _ = memset_s(start, buffer.count, 0, buffer.count) }
            guard let plain = CFDataCreateWithBytesNoCopy(nil, start, buffer.count, kCFAllocatorNull),
                  let encrypted = SecKeyCreateEncryptedData(key, algorithm, plain, nil) else {
                throw ServiceError("无法加密本次 PIN。")
            }
            return encrypted as Data
        }
    }
}
