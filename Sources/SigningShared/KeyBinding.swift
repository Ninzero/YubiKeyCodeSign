import Foundation

package enum KeyPurpose: String, Codable, CaseIterable, Sendable {
    case git, login

    package var title: String { self == .git ? "Git 签名" : "SSH 登录" }
}

/// Only slots capable of general-purpose signatures, in presentation order.
package enum PIVSlot: UInt8, Codable, CaseIterable, Sendable {
    case authentication = 0x9A, signature = 0x9C, keyManagement = 0x9D, cardAuth = 0x9E
    case retired1 = 0x82, retired2, retired3, retired4, retired5, retired6, retired7, retired8, retired9, retired10
    case retired11, retired12, retired13, retired14, retired15, retired16, retired17, retired18, retired19, retired20

    package var name: String { String(rawValue, radix: 16, uppercase: true) }
}

package enum KeyAlgorithm: String, Codable, CaseIterable, Sendable {
    case ed25519, p256, p384, rsa2048, rsa3072, rsa4096

    package var title: String {
        switch self {
        case .ed25519: "Ed25519"
        case .p256: "ECDSA P-256"
        case .p384: "ECDSA P-384"
        case .rsa2048: "RSA-2048"
        case .rsa3072: "RSA-3072"
        case .rsa4096: "RSA-4096"
        }
    }

    package var defaultScheme: String {
        switch self {
        case .ed25519: "ssh-ed25519"
        case .p256: "ecdsa-sha2-nistp256"
        case .p384: "ecdsa-sha2-nistp384"
        case .rsa2048, .rsa3072, .rsa4096: "rsa-sha2-512"
        }
    }
}

package enum PINPolicy: String, Codable, CaseIterable, Sendable {
    case never = "Never", once = "Once", always = "Always"
}

package enum TouchPolicy: String, Codable, CaseIterable, Sendable {
    case never = "Never", cached = "Cached", always = "Always"
}

/// Snapshot explicitly accepted by the user. Never infer a policy from a slot number.
package struct KeyBinding: Codable, Equatable, Sendable {
    package let slot: PIVSlot
    package let key: Data
    package let pin: PINPolicy
    package let touch: TouchPolicy
    package let algorithm: KeyAlgorithm
    package let publicKey: String

    package init?(slot: PIVSlot, key: Data, pin: PINPolicy, touch: TouchPolicy) {
        guard let ssh = SSHKey(blob: key) else { return nil }
        self.slot = slot
        self.key = key
        self.pin = pin
        self.touch = touch
        algorithm = ssh.algorithm
        publicKey = ssh.line
    }

    private enum CodingKeys: CodingKey { case slot, key, pin, touch }

    package init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        guard let binding = try Self(slot: fields.decode(PIVSlot.self, forKey: .slot),
                                     key: fields.decode(Data.self, forKey: .key),
                                     pin: fields.decode(PINPolicy.self, forKey: .pin),
                                     touch: fields.decode(TouchPolicy.self, forKey: .touch)) else {
            throw DecodingError.dataCorruptedError(forKey: .key, in: fields, debugDescription: "无效的 SSH 公钥")
        }
        self = binding
    }

    package var fingerprint: String { LoginSettings.fingerprint(key) }
    /// Applies only to existing grants. Editing, pairing and granting a new
    /// session always require an unlocked console.
    package func allowsLockedUse(for purpose: KeyPurpose, git: GitSettings, login: LoginSettings) -> Bool {
        pin != .always && (purpose == .git ? git.allowLocked : login.allowLocked)
    }

    package var policy: String { "PIN \(pin.rawValue) · Touch \(touch.rawValue)" }
    package var interaction: String {
        var steps: [String] = []
        switch pin {
        case .never: break
        case .once: steps.append("本次授权输入一次 PIN")
        case .always: steps.append("每次输入 PIN")
        }
        switch touch {
        case .never: break
        case .cached: steps.append("按钥匙提示触摸（缓存约 15 秒）")
        case .always: steps.append("每次触摸")
        }
        return steps.isEmpty ? "无需 PIN 或触摸" : steps.joined(separator: "，")
    }
}

package struct KeyBindings: Codable, Equatable, Sendable {
    package var git: KeyBinding?
    package var login: KeyBinding?

    package init(git: KeyBinding? = nil, login: KeyBinding? = nil) {
        self.git = git
        self.login = login
    }

    package subscript(_ purpose: KeyPurpose) -> KeyBinding? {
        get { purpose == .git ? git : login }
        set { if purpose == .git { git = newValue } else { login = newValue } }
    }
}

package struct SlotInfo: Codable, Equatable, Sendable {
    package let slot: PIVSlot
    package let binding: KeyBinding?
    package let algorithm: String?
    package let generated: Bool?
    package let problem: String?
    package let policy: String?
    package let fingerprint: String?
    package var empty: Bool { binding == nil && problem == nil && algorithm == nil }

    package init(slot: PIVSlot, binding: KeyBinding? = nil, algorithm: String? = nil, generated: Bool? = nil,
                 problem: String? = nil, policy: String? = nil, fingerprint: String? = nil) {
        self.slot = slot
        self.binding = binding
        self.algorithm = binding?.algorithm.title ?? algorithm
        self.generated = generated
        self.problem = problem
        self.policy = binding?.policy ?? policy
        self.fingerprint = binding?.fingerprint ?? fingerprint
    }
}
