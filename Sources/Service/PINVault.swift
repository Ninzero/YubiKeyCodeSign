import Foundation
import Security
import SigningShared
import YubiKit

/// One ephemeral Secure Enclave key per USB attachment/authorization attempt.
@MainActor struct PINVault {
    struct Rejected: LocalizedError {
        let remaining: Int
        var errorDescription: String? { remaining > 0 ? "PIN 错误，剩余 \(remaining) 次。" : "PIV PIN 已锁定。" }
    }

    private let key: SecKey
    let publicRepresentation: Data

    init() throws {
        let failure = ServiceError("Secure Enclave 无法保护本次 PIN。")
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                                           .privateKeyUsage, nil) else { throw failure }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false, kSecAttrAccessControl: access] as [CFString: Any]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
              let pub = SecKeyCopyPublicKey(key), let bytes = SecKeyCopyExternalRepresentation(pub, nil) else { throw failure }
        self.key = key
        publicRepresentation = bytes as Data
    }

    // The SDK accepts a String. Keep the decrypted CFData inside a synchronous scope
    // and pass the short-lived String directly into the one authenticated VERIFY.
    private func pinForSDK(_ ciphertext: Data) throws -> String {
        try autoreleasepool {
            guard let plain = SecKeyCreateDecryptedData(key, PINEnvelope.algorithm, ciphertext as CFData, nil),
                  (6...8).contains(CFDataGetLength(plain)),
                  let bytes = CFDataGetBytePtr(plain),
                  let value = String(bytes: UnsafeBufferPointer(start: bytes, count: CFDataGetLength(plain)), encoding: .utf8)
            else { throw ServiceError("本次 PIN 授权已失效。") }
            return value
        }
    }

    func verify(_ ciphertext: Data, on card: PIVCard) async throws {
        switch try await card.session.verifyPin(pinForSDK(ciphertext)) {
        case .success: return
        case .fail(let remaining): throw Rejected(remaining: Int(remaining))
        case .pinLocked: throw Rejected(remaining: 0)
        }
    }
}
