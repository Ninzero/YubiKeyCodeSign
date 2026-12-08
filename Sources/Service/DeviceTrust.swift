import CryptoKit
import Foundation
import Security
import SigningShared
import YubiKit

struct DeviceTrust {
    private let root: SecCertificate
    private let authorities: [SecCertificate]
    private let securityDomainCAs: Set<Data>

    init(resources: URL) throws {
        func certificates(_ name: String) throws -> [SecCertificate] {
            let pem = try String(contentsOf: resources.appendingPathComponent(name), encoding: .utf8)
            return try pem.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().map { part in
                guard let end = part.range(of: "-----END CERTIFICATE-----"),
                      let der = Data(base64Encoded: part[..<end.lowerBound].filter { !$0.isWhitespace }),
                      let cert = SecCertificateCreateWithData(nil, der as CFData) else {
                    throw ServiceError("设备信任证书格式无效。")
                }
                return cert
            }
        }
        let roots = try certificates("yubico-root.pem")
        guard roots.count == 1, Self.digest(SecCertificateCopyData(roots[0]) as Data)
                == "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8" else {
            throw ServiceError("设备信任根无效。")
        }
        root = roots[0]
        authorities = try certificates("yubico-intermediate.pem")
        securityDomainCAs = Set(authorities.compactMap { ca in
            var name: CFString?
            guard SecCertificateCopyCommonName(ca, &name) == errSecSuccess,
                  (name as String?)?.hasPrefix("Yubico SD Attestation ") == true else { return nil }
            return SecCertificateCopyData(ca) as Data
        })
        guard !securityDomainCAs.isEmpty else { throw ServiceError("缺少设备安全域颁发者证书。") }
    }

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// YubiKit returns the card's bundle in issuer-to-leaf order.
    func validate(_ bundle: [X509Cert]) throws -> (EC.PublicKey, String) {
        let rejected = ServiceError("无法验证 YubiKey 安全域设备证书。")
        guard let leaf = bundle.last, case let .ec(key) = leaf.publicKey,
              bundle.count <= 8 else { throw rejected }
        let supplied = bundle.reversed().compactMap { SecCertificateCreateWithData(nil, $0.der as CFData) }
        var trust: SecTrust?
        guard supplied.count == bundle.count,
              !authorities.contains(where: { SecCertificateCopyData($0) as Data == leaf.der }),
              SecTrustCreateWithCertificates((supplied + authorities) as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust,
              SecTrustSetAnchorCertificates(trust, [root] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              chain.dropFirst().contains(where: { securityDomainCAs.contains(SecCertificateCopyData($0) as Data) }) else {
            throw rejected
        }
        return (key, Self.digest(leaf.der))
    }
}
